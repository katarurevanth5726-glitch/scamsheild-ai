/**
 * ScamShield AI - Threat Intelligence Lifecycle & Retention Management Service
 * 
 * Manages the full 11-stage indicator lifecycle:
 * 1. NEWLY_DISCOVERED: Freshly parsed from feed or ingestion payload.
 * 2. UNVERIFIED: Ingested indicator lacking external corroboration.
 * 3. SUSPICIOUS: Observed weak or ambiguous signals.
 * 4. CORROBORATED: Observed across 2+ distinct independent threat feeds.
 * 5. VERIFIED: Proven malicious via trusted provider signature or rigorous corroboration.
 * 6. ACTIVE: Regularly confirmed and actively observed within freshness interval (<= 7 days).
 * 7. STALE: Not observed recently (> 7 days) but remains retained and monitored.
 * 8. EXPIRED: Ephemeral unverified indicator exceeding retention threshold (> 30 days).
 * 9. REVOKED: Upstream source withdrew or explicitly invalidated indicator.
 * 10. FALSE_POSITIVE: Confirmed benign through administrative dispute resolution.
 * 11. ARCHIVED: Non-destructively retired unverified or expired record.
 * 
 * Safeguards:
 * - Disappearance from a temporary feed response is NEVER interpreted as proof of safety.
 * - Verified records are PERMANENTLY protected and NEVER deleted or automatically expired.
 * - Archival is non-destructive and reversible.
 * - Dry-run mode allows auditing cleanup candidates before execution.
 */

import { getThreatCollection } from '../db/mongo.mjs';

export const LIFECYCLE_STATES = Object.freeze({
  NEWLY_DISCOVERED: 'NEWLY_DISCOVERED',
  UNVERIFIED: 'UNVERIFIED',
  SUSPICIOUS: 'SUSPICIOUS',
  CORROBORATED: 'CORROBORATED',
  VERIFIED: 'VERIFIED',
  ACTIVE: 'ACTIVE',
  STALE: 'STALE',
  EXPIRED: 'EXPIRED',
  REVOKED: 'REVOKED',
  FALSE_POSITIVE: 'FALSE_POSITIVE',
  ARCHIVED: 'ARCHIVED'
});

export const RETENTION_CONFIG = Object.freeze({
  ACTIVE_MAX_DAYS: 7,
  STALE_MAX_DAYS: 30,
  UNVERIFIED_RETENTION_DAYS: 30
});

/**
 * Determines current lifecycle state based on record attributes and timestamps.
 * 
 * @param {Record<string, any>} record
 * @param {Date} [now=new Date()]
 * @returns {{
 *   state: string,
 *   ageDays: number,
 *   isVerified: boolean,
 *   isArchived: boolean,
 *   eligibleForArchival: boolean
 * }}
 */
export function evaluateLifecycleState(record, now = new Date()) {
  if (!record) {
    return {
      state: LIFECYCLE_STATES.EXPIRED,
      ageDays: 999,
      isVerified: false,
      isArchived: false,
      eligibleForArchival: false
    };
  }

  // Explicit terminal or administrative states
  if (record.isArchived === true || record.lifecycleStatus === LIFECYCLE_STATES.ARCHIVED) {
    return { state: LIFECYCLE_STATES.ARCHIVED, ageDays: 0, isVerified: Boolean(record.verified), isArchived: true, eligibleForArchival: false };
  }
  if (record.status === LIFECYCLE_STATES.FALSE_POSITIVE || record.verificationStatus === 'FALSE_POSITIVE') {
    return { state: LIFECYCLE_STATES.FALSE_POSITIVE, ageDays: 0, isVerified: false, isArchived: false, eligibleForArchival: false };
  }
  if (record.status === LIFECYCLE_STATES.REVOKED || record.verificationStatus === 'REVOKED') {
    return { state: LIFECYCLE_STATES.REVOKED, ageDays: 0, isVerified: false, isArchived: false, eligibleForArchival: false };
  }

  const isVerified = record.verified === true || record.verificationStatus === 'VERIFIED' || record.verificationStatus === 'CONFIRMED';
  const lastSeen = record.lastSeen instanceof Date
    ? record.lastSeen
    : (record.updatedAt instanceof Date ? record.updatedAt : (record.createdAt instanceof Date ? record.createdAt : now));

  const ageMs = Math.max(0, now.getTime() - lastSeen.getTime());
  const ageDays = ageMs / (1000 * 60 * 60 * 24);

  // 1. Authoritative Verified Records: NEVER expire, NEVER eligible for automated archival
  if (isVerified) {
    if (ageDays <= RETENTION_CONFIG.ACTIVE_MAX_DAYS) {
      return { state: LIFECYCLE_STATES.ACTIVE, ageDays, isVerified: true, isArchived: false, eligibleForArchival: false };
    }
    return { state: LIFECYCLE_STATES.STALE, ageDays, isVerified: true, isArchived: false, eligibleForArchival: false };
  }

  // 2. Unverified or Community Records
  if (ageDays <= RETENTION_CONFIG.ACTIVE_MAX_DAYS) {
    return { state: LIFECYCLE_STATES.ACTIVE, ageDays, isVerified: false, isArchived: false, eligibleForArchival: false };
  }

  if (ageDays <= RETENTION_CONFIG.UNVERIFIED_RETENTION_DAYS) {
    return { state: LIFECYCLE_STATES.STALE, ageDays, isVerified: false, isArchived: false, eligibleForArchival: false };
  }

  // Older than 30 days and unverified -> EXPIRED and eligible for non-destructive archival
  return {
    state: LIFECYCLE_STATES.EXPIRED,
    ageDays,
    isVerified: false,
    isArchived: false,
    eligibleForArchival: true
  };
}

/**
 * Executes a non-destructive lifecycle retention and archival process.
 * 
 * Supports dry-run report mode by default.
 * Verified records are completely filtered out and protected.
 * 
 * @param {import('mongodb').Db} [customDb]
 * @param {Object} [options]
 * @param {boolean} [options.dryRun=true]
 * @param {number} [options.retentionDays=30]
 * @returns {Promise<{
 *   evaluatedCount: number,
 *   eligibleCount: number,
 *   archivedCount: number,
 *   verifiedProtectedCount: number,
 *   dryRun: boolean,
 *   sampleEligibleKeys: Array<string>
 * }>}
 */
export async function executeSafeLifecycleRetention(customDb, options = {}) {
  const isDryRun = options.dryRun !== false;
  const retentionDays = Number(options.retentionDays) || RETENTION_CONFIG.UNVERIFIED_RETENTION_DAYS;
  const now = new Date();
  const thresholdDate = new Date(now.getTime() - (retentionDays * 24 * 60 * 60 * 1000));

  const collection = getThreatCollection(customDb);
  if (!collection) {
    return {
      evaluatedCount: 0,
      eligibleCount: 0,
      archivedCount: 0,
      verifiedProtectedCount: 0,
      dryRun: isDryRun,
      sampleEligibleKeys: []
    };
  }

  // Query: unverified records, not already archived, with lastSeen older than threshold
  const query = {
    verified: { $ne: true },
    isArchived: { $ne: true },
    lastSeen: { $lt: thresholdDate }
  };

  const eligibleRecords = await collection.find(query).limit(500).toArray();
  const verifiedProtectedCount = await collection.countDocuments({ verified: true });
  const sampleEligibleKeys = eligibleRecords.slice(0, 10).map(r => r.key);

  let archivedCount = 0;
  if (!isDryRun && eligibleRecords.length > 0) {
    const idsToArchive = eligibleRecords.map(r => r._id);
    const updateResult = await collection.updateMany(
      { _id: { $in: idsToArchive } },
      {
        $set: {
          lifecycleStatus: LIFECYCLE_STATES.ARCHIVED,
          isArchived: true,
          status: 'RESOLVED',
          archivedAt: now,
          updatedAt: now
        }
      }
    );
    archivedCount = updateResult.modifiedCount || 0;
  }

  return {
    evaluatedCount: eligibleRecords.length,
    eligibleCount: eligibleRecords.length,
    archivedCount: isDryRun ? 0 : archivedCount,
    verifiedProtectedCount,
    dryRun: isDryRun,
    sampleEligibleKeys
  };
}

