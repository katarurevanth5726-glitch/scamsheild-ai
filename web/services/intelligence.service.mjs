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
  const isVerified = threat.verified !== false;
  const signal = isVerified
    ? {
        code: 'KNOWN_SCAM_DATABASE_MATCH',
        title: threat.title || 'Verified Scam Intelligence Match',
        description: threat.description || 'This identifier was verified as fraudulent in the ScamShield Intelligence Database.',
        severity: 'CRITICAL',
        evidence: String(matchedKey).slice(0, 500)
      }
    : {
        code: 'SUSPICIOUS_DATABASE_REPORT',
        title: threat.title || 'Historical scam report on file',
        description: threat.description || 'Matches an unverified or community-reported threat pattern under active review.',
        severity: 'WARNING',
        evidence: String(matchedKey).slice(0, 500)
      };

  const signals = [signal];
  const rubric = computeRubricScore(signals);

  const technicalDetails = {
    'Intelligence Match': isVerified ? 'Confirmed Active Threat' : 'Suspicious Report Under Review',
    'Category': threat.category || 'General Fraud',
    'Source': threat.source || (isVerified ? 'Verified Threat Repository' : 'Community Threat Report'),
    'Matched Key': String(matchedKey).slice(0, 160)
  };

  if (threat.tags && threat.tags.length > 0) {
    technicalDetails['Threat Tags'] = threat.tags.join(', ');
  }

  const recommendations = isVerified
    ? [
        'Do not proceed with this transaction or transfer any funds.',
        'Never enter your UPI PIN, passwords, or one-time passcodes (OTPs).',
        'Report this threat immediately to the National Cyber Crime Portal at https://cybercrime.gov.in or dial 1930.'
      ]
    : [
        'Exercise caution: this pattern has been reported by users but is not independently verified.',
        'Verify the recipient or destination independently before proceeding.',
        'Never share OTPs, UPI PINs, or confidential credentials.'
      ];

  const explanation = isVerified
    ? `This ${scanType.toLowerCase()} matches a verified fraudulent entry in the ScamShield Intelligence Database. ${threat.description}`
    : `This ${scanType.toLowerCase()} matches an unverified threat report in the ScamShield Intelligence Database. ${threat.description}`;

  return {
    scanType,
    riskScore: rubric.riskScore,
    scoreMax: rubric.scoreMax,
    scoringVersion: rubric.scoringVersion,
    riskLevel: rubric.riskLevel,
    scoreLabel: rubric.scoreLabel,
    scoreReason: rubric.scoreReason,
    signals,
    technicalDetails,
    explanation,
    recommendations,
    analysisEngine: 'ScamShield Intelligence Database',
    assessed: true
  };
}

/**
 * Merges Gemini AI contextual assessment with MongoDB threat intelligence.
 * Fuses database signals, Gemini signals, source attribution, and computes unified rubric score.
 * 
 * Guarantees:
 * - A database match alone cannot independently inflate the score to Level 5.
 * - An unverified report cannot inflate to Level 4 or 5 without critical indicators.
 * - Source attribution is explicit and transparent.
 * - Existing API response fields are completely preserved.
 * 
 * @param {Record<string, any>} aiResult - Result from normalizeAI or fallback assess
 * @param {Record<string, any> | null} intelMatch - Result from lookupThreat
 * @param {string} scanType - Scan type
 * @returns {Record<string, any>} Unified assessment
 */
export function mergeIntelligenceAssessment(aiResult, intelMatch, scanType) {
  if (!intelMatch || !intelMatch.matched || !intelMatch.threat) {
    return aiResult;
  }

  const threat = intelMatch.threat;
  const isVerified = threat.verified !== false;
  const matchedKey = intelMatch.matchedKey || threat.key;

  // 1. Construct database signal
  const dbSignal = isVerified
    ? {
        code: 'KNOWN_SCAM_DATABASE_MATCH',
        title: threat.title || 'Verified Scam Intelligence Match',
        description: threat.description || 'This identifier was verified as fraudulent in the ScamShield Intelligence Database.',
        severity: 'CRITICAL',
        evidence: String(matchedKey).slice(0, 500)
      }
    : {
        code: 'SUSPICIOUS_DATABASE_REPORT',
        title: threat.title || 'Historical scam report on file',
        description: threat.description || 'Matches an unverified or community-reported threat pattern under active review.',
        severity: 'WARNING',
        evidence: String(matchedKey).slice(0, 500)
      };

  // 2. Deduplicate signals: DB signal at the front
  const existingSignals = Array.isArray(aiResult.signals) ? aiResult.signals : [];
  const existingCodes = new Set(existingSignals.map(s => s.code));
  const mergedSignals = [...existingSignals];

  if (!existingCodes.has(dbSignal.code)) {
    mergedSignals.unshift(dbSignal);
  }

  // 3. Compute unified rubric score
  const rubric = computeRubricScore(mergedSignals);

  // 4. Source attribution in technicalDetails
  const technicalDetails = {
    ...(aiResult.technicalDetails || {}),
    'Intelligence Match': isVerified ? 'Confirmed Active Threat' : 'Suspicious Report Under Review',
    'Threat Category': threat.category || 'General Fraud',
    'Matched Key': String(matchedKey).slice(0, 160)
  };
  if (threat.source) {
    technicalDetails['Intelligence Source'] = String(threat.source).slice(0, 100);
  }
  if (Array.isArray(threat.tags) && threat.tags.length > 0) {
    technicalDetails['Threat Tags'] = threat.tags.slice(0, 5).join(', ');
  }

  // 5. Deduplicate recommendations
  const baseRecs = Array.isArray(aiResult.recommendations) ? aiResult.recommendations : [];
  const dbRecs = isVerified
    ? [
        'Do not proceed with this transaction or transfer any funds.',
        'Never enter your UPI PIN, passwords, or one-time passcodes (OTPs).',
        'Report this threat immediately to the National Cyber Crime Portal at https://cybercrime.gov.in or dial 1930.'
      ]
    : [
        'Exercise caution: this pattern has been reported by users but is not independently verified.',
        'Verify the recipient or destination independently before proceeding.',
        'Never share OTPs, UPI PINs, or confidential credentials.'
      ];
  const combinedRecommendations = Array.from(new Set([...baseRecs, ...dbRecs])).slice(0, 8);

  // 6. Source attribution in analysisEngine
  const isAIEngine = aiResult.analysisEngine && aiResult.analysisEngine.toLowerCase().includes('gemini');
  const analysisEngine = isAIEngine
    ? 'ScamShield Hybrid Intelligence Engine (Database + Gemini AI)'
    : 'ScamShield Intelligence Database';

  // 7. Contextual explanation
  let explanation = aiResult.explanation || '';
  if (isVerified) {
    explanation = `Intelligence Alert: Verified match in ScamShield Intelligence Database (${threat.title}). ${explanation}`.trim();
  } else {
    explanation = `Intelligence Notice: Unverified report on file (${threat.title}). ${explanation}`.trim();
  }

  return {
    ...aiResult,
    scanType,
    riskScore: rubric.riskScore,
    scoreMax: rubric.scoreMax,
    scoringVersion: rubric.scoringVersion,
    riskLevel: rubric.riskLevel,
    scoreLabel: rubric.scoreLabel,
    scoreReason: rubric.scoreReason,
    signals: mergedSignals.slice(0, 12),
    technicalDetails,
    explanation,
    recommendations: combinedRecommendations,
    analysisEngine,
    assessed: true
  };
}
