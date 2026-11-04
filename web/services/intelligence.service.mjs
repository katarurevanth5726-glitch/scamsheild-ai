/**
 * ScamShield AI - Intelligence Engine Service (Exact-Match & Normalization)
 * 
 * Reuses existing validators to normalize identifiers across all 5 scanner modules:
 * - PAYMENT: Normalizes VPAs (lowercase) and extracts payee addresses from UPI URIs.
 * - URL: Normalizes hostnames (lowercase, stripped www) and canonical URL paths.
 * - MESSAGE: Computes SHA-256 hash of normalized text and detects embedded links.
 * - QR_CODE: Classifies payload into URL/UPI and applies corresponding normalizer.
 * - IMAGE: Computes SHA-256 of text or hash metadata.
 * 
 * Interacts with MongoDB threat_records collection and fails open if DB is unavailable.
 */

import crypto from 'node:crypto';
import { getThreatCollection, isMongoConnected } from '../db/mongo.mjs';
import { validateThreatRecord, sanitizeThreatRecord } from '../db/threat.schema.mjs';
import { computeRubricScore } from '../risk.mjs';
import { validateUrl } from '../validators/url.validator.mjs';
import { validateUpiVpa, validateUpiUri } from '../validators/upi.validator.mjs';
import { classifyQrPayload, QR_PAYLOAD_TYPES } from '../validators/qr.validator.mjs';
import { validateMessage } from '../validators/message.validator.mjs';

/**
 * Computes a standardized SHA-256 hash formatted as sha256:<hex>.
 * @param {string} text
 * @returns {string}
 */
export function sha256(text) {
  return `sha256:${crypto.createHash('sha256').update(String(text).trim()).digest('hex')}`;
}

/**
 * Normalizes input content based on the scanner type.
 * Returns primary and alternate candidate keys for exact database lookup.
 * 
 * @param {string} rawType - PAYMENT | URL | MESSAGE | QR_CODE | IMAGE
 * @param {string} rawContent - The raw text, URL, VPA or decoded QR payload
 * @returns {{ primaryKey: string | null, alternateKeys: string[], routedType: string }}
 */
export function normalizeThreatKey(rawType, rawContent) {
  const type = String(rawType || '').toUpperCase().trim();
  const content = String(rawContent || '').trim();

  if (!content) {
    return { primaryKey: null, alternateKeys: [], routedType: type };
  }

  // 1. PAYMENT MODULE
  if (type === 'PAYMENT') {
    if (/^upi:\/\//i.test(content)) {
      const uriCheck = validateUpiUri(content);
      const pa = uriCheck.details?.payeeVpa || uriCheck.details?.pa;
      if (uriCheck.valid && pa) {
        const primaryKey = pa.toLowerCase().trim();
        const cleanUri = `upi://pay?pa=${encodeURIComponent(primaryKey)}`;
        return {
          primaryKey,
          alternateKeys: [cleanUri, content.toLowerCase()],
          routedType: 'PAYMENT'
        };
      }
    }

    const vpaCheck = validateUpiVpa(content);
    if (vpaCheck.valid && vpaCheck.vpa) {
      const primaryKey = vpaCheck.vpa.toLowerCase().trim();
      return {
        primaryKey,
        alternateKeys: [],
        routedType: 'PAYMENT'
      };
    }

    // Fallback: clean lowercase string
    const fallbackKey = content.toLowerCase();
    return { primaryKey: fallbackKey, alternateKeys: [], routedType: 'PAYMENT' };
  }

  // 2. URL MODULE
  if (type === 'URL') {
    const urlCheck = validateUrl(content);
    if (urlCheck.valid && urlCheck.url) {
      const hostname = urlCheck.url.hostname.toLowerCase().replace(/^www\./, '');
      const pathname = urlCheck.url.pathname && urlCheck.url.pathname !== '/'
        ? urlCheck.url.pathname.replace(/\/+$/, '')
        : '';
      const canonicalUrl = `${urlCheck.url.protocol}//${hostname}${pathname}`;

      return {
        primaryKey: hostname,
        alternateKeys: canonicalUrl !== hostname ? [canonicalUrl] : [],
        routedType: 'URL'
      };
    }

    const fallbackDomain = content.toLowerCase().replace(/^https?:\/\//i, '').split('/')[0].replace(/^www\./, '');
    return { primaryKey: fallbackDomain, alternateKeys: [], routedType: 'URL' };
  }

  // 3. QR_CODE MODULE
  if (type === 'QR_CODE') {
    const qrClassification = classifyQrPayload(content);
    if (qrClassification.isValid) {
      if (qrClassification.type === QR_PAYLOAD_TYPES.UPI_URI || qrClassification.type === QR_PAYLOAD_TYPES.UPI_VPA) {
        const paymentKeys = normalizeThreatKey('PAYMENT', qrClassification.sanitizedPayload);
        paymentKeys.alternateKeys.push(content.trim());
        return paymentKeys;
      }
      if (qrClassification.type === QR_PAYLOAD_TYPES.URL) {
        const urlKeys = normalizeThreatKey('URL', qrClassification.sanitizedPayload);
        urlKeys.alternateKeys.push(content.trim());
        return urlKeys;
      }
    }

    // Generic QR payload
    const hash = sha256(content);
    return {
      primaryKey: content.trim(),
      alternateKeys: [hash],
      routedType: 'QR_CODE'
    };
  }

  // 4. MESSAGE MODULE
  if (type === 'MESSAGE') {
    const msgCheck = validateMessage(content);
    const cleanText = msgCheck.valid ? msgCheck.content : content;
    const normalized = cleanText.toLowerCase().replace(/\s+/g, ' ').trim();
    const hash = sha256(normalized);

    const alternateKeys = [hash];

    // Extract embedded links if any
    const linkMatch = cleanText.match(/https?:\/\/[^\s]+/i);
    if (linkMatch) {
      try {
        const embeddedHost = new URL(linkMatch[0]).hostname.toLowerCase().replace(/^www\./, '');
        alternateKeys.push(`domain:${embeddedHost}`);
      } catch {}
    }

    // Extract embedded UPI VPAs if any
    const vpaMatch = cleanText.match(/\b[a-zA-Z0-9.\-_]{2,256}@[a-zA-Z]{2,64}\b/i);
    if (vpaMatch) {
      alternateKeys.push(`upi:${vpaMatch[0].toLowerCase()}`);
    }

    return {
      primaryKey: hash,
      alternateKeys,
      routedType: 'MESSAGE'
    };
  }

  // 5. IMAGE MODULE
  if (type === 'IMAGE') {
    const hash = sha256(content);
    return {
      primaryKey: hash,
      alternateKeys: [],
      routedType: 'IMAGE'
    };
  }

  return { primaryKey: content.toLowerCase().trim(), alternateKeys: [], routedType: type };
}

/**
 * Queries the ScamShield Intelligence Database for an exact match.
 * FAILS OPEN: Returns { matched: false } if MongoDB is offline or unconfigured.
 * 
 * @param {string} rawType
 * @param {string} rawContent
 * @returns {Promise<{ matched: boolean, threat: Record<string, any> | null, matchedKey?: string, source: string, queryKeys?: string[] }>}
 */
export async function lookupThreat(rawType, rawContent) {
  const { primaryKey, alternateKeys, routedType } = normalizeThreatKey(rawType, rawContent);

  if (!primaryKey) {
    return { matched: false, threat: null, source: 'invalid_input' };
  }

  const queryKeys = [primaryKey, ...alternateKeys];

  // Fail-open: check MongoDB status
  const collection = getThreatCollection();
  if (!collection || !isMongoConnected()) {
    return {
      matched: false,
      threat: null,
      source: 'database_offline',
      queryKeys
    };
  }

  try {
    const threat = await collection.findOne({
      type: routedType,
      key: { $in: queryKeys },
      status: 'ACTIVE'
    });

    if (threat) {
      return {
        matched: true,
        threat,
        matchedKey: threat.key,
        source: 'database',
        queryKeys
      };
    }

    return {
      matched: false,
      threat: null,
      source: 'database',
      queryKeys
    };
  } catch (err) {
    // Fail-open: MongoDB query error does not break user scan
    if (process.env.NODE_ENV !== 'test') {
      console.warn('ScamShield intelligence lookup error (failing open):', err.message);
    }
    return {
      matched: false,
      threat: null,
      source: 'database_error',
      queryKeys
    };
  }
}

/**
 * Registers or upserts a verified threat record into threat_records.
 * 
 * @param {Record<string, any>} threatDoc
 * @returns {Promise<{ success: boolean, record?: Record<string, any>, errors?: string[] }>}
 */
export async function registerThreatRecord(threatDoc) {
  const validation = validateThreatRecord(threatDoc);
  if (!validation.valid) {
    return { success: false, errors: validation.errors };
  }

  const collection = getThreatCollection();
  if (!collection || !isMongoConnected()) {
    return { success: false, errors: ['Database is not connected.'] };
  }

  const sanitized = sanitizeThreatRecord(threatDoc);

  try {
    await collection.updateOne(
      { type: sanitized.type, key: sanitized.key },
      { $set: sanitized },
      { upsert: true }
    );
    return { success: true, record: sanitized };
  } catch (err) {
    return { success: false, errors: [err.message] };
  }
}

/**
 * Builds a standardized assessment response from a matched threat record.
 * Conforms to the ScamShield unified schema.
 * 
 * @param {Record<string, any>} threat
 * @param {string} scanType
 * @param {string} matchedKey
 * @returns {Record<string, any>}
 */
export function buildThreatAssessment(threat, scanType, matchedKey) {
  const riskScore = typeof threat.riskScore === 'number' ? threat.riskScore : 5;
  const riskLevel = threat.riskLevel || 'HIGH_RISK';

  const labelMap = {
    0: '0/5 - No Warning Indicators',
    1: '1/5 - Single Weak Indicator',
    2: '2/5 - Suspicious / Multiple Weak Indicators',
    3: '3/5 - Suspicious with Coercion / Advance Payment',
    4: '4/5 - Direct Credential or Control Request',
    5: '5/5 - Verified Scam Database Match'
  };

  const signals = [
    {
      code: 'KNOWN_SCAM_DATABASE_MATCH',
      title: threat.title || 'Verified Scam Intelligence Match',
      description: threat.description || 'This identifier was verified as fraudulent in the ScamShield Intelligence Database.',
      severity: 'CRITICAL',
      evidence: String(matchedKey).slice(0, 500)
    }
  ];

  const technicalDetails = {
    'Intelligence Match': 'Confirmed Active Threat',
    'Category': threat.category || 'General Fraud',
    'Source': threat.source || 'Verified Threat Repository',
    'Matched Key': String(matchedKey).slice(0, 160)
  };

  if (threat.tags && threat.tags.length > 0) {
    technicalDetails['Threat Tags'] = threat.tags.join(', ');
  }

  return {
    scanType,
    riskScore,
    scoreMax: 5,
    scoringVersion: 'rubric-v1',
    riskLevel,
    scoreLabel: labelMap[riskScore] || `${riskScore}/5 - High Threat Match`,
    scoreReason: `Level ${riskScore} applied: verified match in ScamShield Intelligence Database (${threat.title}).`,
    signals,
    technicalDetails,
    explanation: `This ${scanType.toLowerCase()} matches a verified fraudulent entry in the ScamShield Intelligence Database. ${threat.description}`,
    recommendations: [
      'Do not proceed with this transaction or transfer any funds.',
      'Never enter your UPI PIN, passwords, or one-time passcodes (OTPs).',
      'Report this threat immediately to the National Cyber Crime Portal at https://cybercrime.gov.in or dial 1930.'
    ],
    analysisEngine: 'ScamShield Intelligence Database',
    assessed: true
  };
}
