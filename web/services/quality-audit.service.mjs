/**
 * ScamShield AI - Threat Intelligence Quality Audit Service
 * 
 * Performs scheduled and on-demand quality audits across the threat intelligence store:
 * - Detects malformed indicators, invalid confidence values, missing provenance.
 * - Flags conflicting verification statuses and timestamp gaps.
 * - Operates in safe READ-ONLY dry-run mode by default.
 * - Supports controlled, approved remediation of repairable metadata discrepancies.
 */

import { getThreatCollection } from '../db/mongo.mjs';
import { normalizeUrl, normalizeDomain, normalizeIpv4, normalizeIpv6, normalizeCidr, normalizeSha256 } from './indicator-normalizer.mjs';
import { THREAT_CATEGORIES } from '../db/threat.schema.mjs';

/**
 * Validates indicator syntax against canonical normalizers.
 * @param {string} type
 * @param {string} key
 * @returns {boolean}
 */
function validateIndicatorSyntax(type, key) {
  if (!key || typeof key !== 'string') return false;
  const cleanKey = key.trim();
  switch (String(type).toUpperCase()) {
    case 'URL':
      return normalizeUrl(cleanKey).valid;
    case 'DOMAIN':
      return normalizeDomain(cleanKey).valid;
    case 'IPV4':
      return normalizeIpv4(cleanKey).valid;
    case 'IPV6':
      return normalizeIpv6(cleanKey).valid;
    case 'CIDR':
      return normalizeCidr(cleanKey).valid;
    case 'SHA256':
      return normalizeSha256(cleanKey).valid;
    case 'PAYMENT':
      return cleanKey.includes('@') || cleanKey.startsWith('upi://');
    default:
      return cleanKey.length > 0;
  }
}

/**
 * Executes a comprehensive quality audit on threat records.
 * 
 * @param {import('mongodb').Db} [customDb]
 * @param {Object} [options]
 * @param {boolean} [options.dryRun=true]
 * @param {boolean} [options.remediate=false]
 * @param {number} [options.limit=1000]
 * @returns {Promise<{
 *   auditTimestamp: Date,
 *   totalAudited: number,
 *   healthyCount: number,
 *   issuesFound: number,
 *   remediatedCount: number,
 *   dryRun: boolean,
 *   findings: {
 *     malformedIndicators: number,
 *     missingProvenance: number,
 *     invalidConfidence: number,
 *     missingTimestamps: number,
 *     conflictingStatus: number,
 *     staleIndicators: number,
 *     invalidCategory: number
 *   },
 *   samples: Array<Record<string, any>>
 * }>}
 */
export async function runThreatQualityAudit(customDb, options = {}) {
  const isDryRun = options.remediate !== true;
  const limit = Math.min(2000, Number(options.limit) || 1000);
  const now = new Date();

  const findings = {
    malformedIndicators: 0,
    missingProvenance: 0,
    invalidConfidence: 0,
    missingTimestamps: 0,
    conflictingStatus: 0,
    staleIndicators: 0,
    invalidCategory: 0
  };

  const samples = [];
  let totalAudited = 0;
  let remediatedCount = 0;

  const collection = getThreatCollection(customDb);
  if (!collection) {
    return {
      auditTimestamp: now,
      totalAudited: 0,
      healthyCount: 0,
      issuesFound: 0,
      remediatedCount: 0,
      dryRun: isDryRun,
      findings,
      samples: []
    };
  }

  // Iterate records with cursor/limit to avoid memory spikes
  const cursor = collection.find({}).limit(limit);
  const staleThresholdDate = new Date(now.getTime() - (30 * 24 * 60 * 60 * 1000));

  while (await cursor.hasNext()) {
    const doc = await cursor.next();
    if (!doc) break;
    totalAudited++;

    let recordHasIssue = false;
    const recordIssues = [];
    const updatesToApply = {};

    // 1. Check syntax
    if (!validateIndicatorSyntax(doc.type, doc.key)) {
      findings.malformedIndicators++;
      recordHasIssue = true;
      recordIssues.push('malformed_syntax');
    }

    // 2. Check provenance
    if (!Array.isArray(doc.sources) || doc.sources.length === 0) {
      findings.missingProvenance++;
      recordHasIssue = true;
      recordIssues.push('missing_provenance');
      if (!isDryRun) {
        updatesToApply.sources = [{
          source: doc.source || 'unspecified_historical',
          confidence: doc.confidence || 0.5,
          lastSeen: doc.lastSeen || now
        }];
      }
    }

    // 3. Check confidence bounds (0 to 1)
    if (typeof doc.confidence !== 'number' || doc.confidence < 0 || doc.confidence > 1) {
      findings.invalidConfidence++;
      recordHasIssue = true;
      recordIssues.push('invalid_confidence');
      if (!isDryRun) {
        updatesToApply.confidence = typeof doc.confidence === 'number'
          ? Math.max(0, Math.min(1, doc.confidence))
          : (doc.verified ? 0.9 : 0.4);
      }
    }

    // 4. Check timestamps
    if (!doc.createdAt || !doc.lastSeen) {
      findings.missingTimestamps++;
      recordHasIssue = true;
      recordIssues.push('missing_timestamps');
      if (!isDryRun) {
        if (!doc.createdAt) updatesToApply.createdAt = now;
        if (!doc.lastSeen) updatesToApply.lastSeen = now;
      }
    }

    // 5. Check conflicting verification status
    if (doc.verified === true && (doc.verificationStatus === 'REJECTED' || doc.verificationStatus === 'FALSE_POSITIVE')) {
      findings.conflictingStatus++;
      recordHasIssue = true;
      recordIssues.push('conflicting_verification_status');
      if (!isDryRun) {
        updatesToApply.verified = false;
      }
    }

    // 6. Check staleness
    if (doc.lastSeen && new Date(doc.lastSeen) < staleThresholdDate && doc.status === 'ACTIVE') {
      findings.staleIndicators++;
      recordHasIssue = true;
      recordIssues.push('stale_indicator');
      if (!isDryRun) {
        updatesToApply.status = 'STALE';
      }
    }

    // 7. Check valid category
    const validCategories = Object.values(THREAT_CATEGORIES);
    if (!doc.category || !validCategories.includes(doc.category)) {
      findings.invalidCategory++;
      recordHasIssue = true;
      recordIssues.push('invalid_category');
      if (!isDryRun) {
        updatesToApply.category = 'PHISHING_DOMAIN';
      }
    }

    if (recordHasIssue) {
      if (samples.length < 20) {
        samples.push({
          id: String(doc._id || doc.key),
          key: doc.key,
          type: doc.type,
          issues: recordIssues
        });
      }

      // Apply non-destructive remediation if enabled
      if (!isDryRun && Object.keys(updatesToApply).length > 0) {
        updatesToApply.updatedAt = now;
        await collection.updateOne(
          { _id: doc._id },
          { $set: updatesToApply }
        );
        remediatedCount++;
      }
    }
  }

  const issuesFound = Object.values(findings).reduce((acc, v) => acc + v, 0);
  const healthyCount = Math.max(0, totalAudited - samples.length);

  return {
    auditTimestamp: now,
    totalAudited,
    healthyCount,
    issuesFound,
    remediatedCount,
    dryRun: isDryRun,
    findings,
    samples
  };
}

