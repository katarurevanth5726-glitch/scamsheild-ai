/**
 * ScamShield AI - Intelligence Freshness & Retention Service
 * 
 * Manages the lifecycle, freshness, and safe retention of threat indicators:
 * 1. Lifecycle Classification: ACTIVE, STALE, EXPIRED, REVOKED, FALSE_POSITIVE.
 * 2. Multi-Feed Aging: Not seen recently does not imply an indicator is safe.
 * 3. Safeguard 1: Protected status for verified records (NEVER automatically purged).
 * 4. Safe Non-Destructive Expiration for ephemeral, unverified citizen reports.
 * 5. Feed Freshness Metrics: FRESH, DEGRADED, STALE, OFFLINE based on schedule intervals.
 */

import { getThreatCollection } from '../db/mongo.mjs';

export const FRESHNESS_INTERVAL_THRESHOLDS = Object.freeze({
  ACTIVE_DAYS: 7,
  STALE_DAYS: 30,
  EPHEMERAL_RETENTION_DAYS: 30
});

export const RECORD_LIFECYCLE_STATES = Object.freeze({
  ACTIVE: 'ACTIVE',
  STALE: 'STALE',
  EXPIRED: 'EXPIRED',
  REVOKED: 'REVOKED',
  FALSE_POSITIVE: 'FALSE_POSITIVE'
});

export const FEED_FRESHNESS_STATUSES = Object.freeze({
  FRESH: 'FRESH',
  DEGRADED: 'DEGRADED',
  STALE: 'STALE',
  OFFLINE: 'OFFLINE'
});

/**
 * Calculates the freshness state of an indicator record based on its timestamps and verification.
 * 
 * @param {Record<string, any>} record
 * @param {Date} [now=new Date()]
 * @returns {{
 *   state: 'ACTIVE' | 'STALE' | 'EXPIRED' | 'REVOKED' | 'FALSE_POSITIVE',
 *   ageDays: number,
 *   isVerified: boolean,
 *   isEphemeral: boolean
 * }}
 */
export function calculateRecordFreshness(record, now = new Date()) {
  if (!record) {
    return { state: RECORD_LIFECYCLE_STATES.EXPIRED, ageDays: 999, isVerified: false, isEphemeral: false };
  }

  if (record.status === 'REVOKED' || record.status === 'FALSE_POSITIVE') {
    return {
      state: record.status,
      ageDays: 0,
      isVerified: record.verified === true,
      isEphemeral: Boolean(record.isEphemeral)
    };
  }

  const isVerified = record.verified !== false;
  const isEphemeral = Boolean(record.isEphemeral);

  const referenceDate = record.lastSeen instanceof Date
    ? record.lastSeen
    : (record.updatedAt instanceof Date ? record.updatedAt : (record.createdAt instanceof Date ? record.createdAt : now));

  const ageMs = Math.max(0, now.getTime() - referenceDate.getTime());
  const ageDays = ageMs / (1000 * 60 * 60 * 24);

  // 1. Authoritative verified threats are ACTIVE if seen within 7 days, STALE if older, but NEVER expired
  if (isVerified) {
    if (ageDays <= FRESHNESS_INTERVAL_THRESHOLDS.ACTIVE_DAYS) {
      return { state: RECORD_LIFECYCLE_STATES.ACTIVE, ageDays, isVerified: true, isEphemeral };
    }
    return { state: RECORD_LIFECYCLE_STATES.STALE, ageDays, isVerified: true, isEphemeral };
  }

  // 2. Unverified or community records
  if (ageDays <= FRESHNESS_INTERVAL_THRESHOLDS.ACTIVE_DAYS) {
    return { state: RECORD_LIFECYCLE_STATES.ACTIVE, ageDays, isVerified: false, isEphemeral };
  }

  if (ageDays <= FRESHNESS_INTERVAL_THRESHOLDS.STALE_DAYS) {
    return { state: RECORD_LIFECYCLE_STATES.STALE, ageDays, isVerified: false, isEphemeral };
  }

  // 3. Ephemeral unverified records exceeding 30 days are EXPIRED
  if (isEphemeral) {
    return { state: RECORD_LIFECYCLE_STATES.EXPIRED, ageDays, isVerified: false, isEphemeral: true };
  }

  return { state: RECORD_LIFECYCLE_STATES.STALE, ageDays, isVerified: false, isEphemeral: false };
}

/**
 * Evaluates the operational freshness status of a threat feed source.
 * 
 * @param {Date|null} lastSuccessfulSync
 * @param {number} intervalMinutes
 * @param {Date} [now=new Date()]
 * @returns {'FRESH' | 'DEGRADED' | 'STALE' | 'OFFLINE'}
 */
export function evaluateFeedFreshness(lastSuccessfulSync, intervalMinutes, now = new Date()) {
  if (!lastSuccessfulSync || !(lastSuccessfulSync instanceof Date)) {
    return FEED_FRESHNESS_STATUSES.OFFLINE;
  }

  const intervalMs = Math.max(60000, (Number(intervalMinutes) || 60) * 60 * 1000);
  const elapsedMs = Math.max(0, now.getTime() - lastSuccessfulSync.getTime());

  if (elapsedMs <= intervalMs * 2) {
    return FEED_FRESHNESS_STATUSES.FRESH;
  }

  if (elapsedMs <= intervalMs * 4) {
    return FEED_FRESHNESS_STATUSES.DEGRADED;
  }

  if (elapsedMs <= intervalMs * 10) {
    return FEED_FRESHNESS_STATUSES.STALE;
  }

  return FEED_FRESHNESS_STATUSES.OFFLINE;
}

/**
 * Applies the non-destructive retention policy across the threat database:
 * - Updates active vs stale status flags.
 * - Transitions unverified ephemeral records older than retention threshold to EXPIRED.
 * - Strictly protects verified records from automatic deletion.
 * 
 * @param {import('mongodb').Db} [customDb]
 * @param {Object} [options]
 * @param {number} [options.retentionDays=30]
 * @param {boolean} [options.dryRun=false]
 * @returns {Promise<{
 *   evaluatedCount: number,
 *   markedStale: number,
 *   markedExpired: number,
 *   verifiedProtected: number,
 *   dryRun: boolean
 * }>}
 */
export async function applyRetentionPolicy(customDb, options = {}) {
  const collection = getThreatCollection(customDb);
  const isDryRun = Boolean(options.dryRun);
  const now = new Date();
  const retentionDays = Number(options.retentionDays) || FRESHNESS_INTERVAL_THRESHOLDS.EPHEMERAL_RETENTION_DAYS;
  const staleThresholdDate = new Date(now.getTime() - (FRESHNESS_INTERVAL_THRESHOLDS.ACTIVE_DAYS * 24 * 60 * 60 * 1000));
  const expireThresholdDate = new Date(now.getTime() - (retentionDays * 24 * 60 * 60 * 1000));

  if (!collection) {
    return { evaluatedCount: 0, markedStale: 0, markedExpired: 0, verifiedProtected: 0, dryRun: isDryRun };
  }

  let markedStale = 0;
  let markedExpired = 0;
  let verifiedProtected = 0;

  try {
    // 1. Count verified records older than threshold (proof of protection)
    verifiedProtected = await collection.countDocuments({
      verified: true,
      lastSeen: { $lt: expireThresholdDate }
    });

    // 2. Mark unverified ephemeral records older than 30 days as EXPIRED
    if (!isDryRun) {
      const expireResult = await collection.updateMany(
        {
          verified: false,
          isEphemeral: true,
          status: 'ACTIVE',
          lastSeen: { $lt: expireThresholdDate }
        },
        {
          $set: {
            status: RECORD_LIFECYCLE_STATES.EXPIRED,
            expiredAt: now,
            updatedAt: now
          }
        }
      );
      markedExpired = expireResult.modifiedCount;
    } else {
      markedExpired = await collection.countDocuments({
        verified: false,
        isEphemeral: true,
        status: 'ACTIVE',
        lastSeen: { $lt: expireThresholdDate }
      });
    }

    // 3. Mark indicators not seen in 7 days as STALE (without deleting)
    if (!isDryRun) {
      const staleResult = await collection.updateMany(
        {
          status: 'ACTIVE',
          lastSeen: { $lt: staleThresholdDate, $gte: expireThresholdDate }
        },
        {
          $set: {
            status: RECORD_LIFECYCLE_STATES.STALE,
            updatedAt: now
          }
        }
      );
      markedStale = staleResult.modifiedCount;
    } else {
      markedStale = await collection.countDocuments({
        status: 'ACTIVE',
        lastSeen: { $lt: staleThresholdDate, $gte: expireThresholdDate }
      });
    }

    return {
      evaluatedCount: markedStale + markedExpired + verifiedProtected,
      markedStale,
      markedExpired,
      verifiedProtected,
      dryRun: isDryRun
    };
  } catch (err) {
    if (process.env.NODE_ENV !== 'test') {
      console.warn('ScamShield retention policy warning:', err.message);
    }
    return {
      evaluatedCount: 0,
      markedStale: 0,
      markedExpired: 0,
      verifiedProtected: 0,
      dryRun: isDryRun,
      error: err.message
    };
  }
}

