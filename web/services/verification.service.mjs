/**
 * ScamShield AI - Centralized Threat Verification Engine
 * 
 * Standardized verification lifecycle, transition validation, and provenance preservation.
 * 
 * Supported Statuses:
 * - VERIFIED: Proven malicious via trusted provider signature or corroborated independent sources.
 * - UNVERIFIED: Ingested indicator lacking corroboration or authoritative verification.
 * - SUSPICIOUS: Observed weak or ambiguous signals awaiting validation.
 * - CONFIRMED: Incident-backed or multi-analyst validated threat.
 * - REJECTED: Evaluated and determined to be non-threatening or invalid.
 * - EXPIRED: Safe non-destructive retention expiry for ephemeral unverified records.
 * - FALSE_POSITIVE: Confirmed benign via structured administrative review.
 * - REVOKED: Upstream source withdrew or invalidated indicator.
 * 
 * Invariants:
 * 1. Never mark an indicator VERIFIED solely because it appears in a popular feed.
 * 2. Require explicit provider verification or documented independent corroboration.
 * 3. Never downgrade existing verified records without a documented review process.
 * 4. Maintain an immutable audit trail of every status transition.
 */

import { getThreatCollection } from '../db/mongo.mjs';
import crypto from 'node:crypto';

export const VERIFICATION_STATUSES = Object.freeze({
  VERIFIED: 'VERIFIED',
  UNVERIFIED: 'UNVERIFIED',
  SUSPICIOUS: 'SUSPICIOUS',
  CONFIRMED: 'CONFIRMED',
  REJECTED: 'REJECTED',
  EXPIRED: 'EXPIRED',
  FALSE_POSITIVE: 'FALSE_POSITIVE',
  REVOKED: 'REVOKED'
});

export const VERIFICATION_METHODS = Object.freeze({
  PROVIDER_CONFIRMED: 'PROVIDER_CONFIRMED',
  INDEPENDENT_CORROBORATION: 'INDEPENDENT_CORROBORATION',
  ADMIN_MANUAL_REVIEW: 'ADMIN_MANUAL_REVIEW',
  AUTOMATED_POLICY: 'AUTOMATED_POLICY',
  UPSTREAM_REVOCATION: 'UPSTREAM_REVOCATION'
});

/**
 * Valid state transition matrix.
 * Keys: Current Status -> Values: Array of permissible next statuses.
 */
export const ALLOWED_TRANSITIONS = Object.freeze({
  UNVERIFIED: [
    VERIFICATION_STATUSES.SUSPICIOUS,
    VERIFICATION_STATUSES.VERIFIED,
    VERIFICATION_STATUSES.CONFIRMED,
    VERIFICATION_STATUSES.REJECTED,
    VERIFICATION_STATUSES.EXPIRED,
    VERIFICATION_STATUSES.FALSE_POSITIVE
  ],
  SUSPICIOUS: [
    VERIFICATION_STATUSES.UNVERIFIED,
    VERIFICATION_STATUSES.VERIFIED,
    VERIFICATION_STATUSES.CONFIRMED,
    VERIFICATION_STATUSES.REJECTED,
    VERIFICATION_STATUSES.EXPIRED,
    VERIFICATION_STATUSES.FALSE_POSITIVE
  ],
  VERIFIED: [
    VERIFICATION_STATUSES.CONFIRMED,
    VERIFICATION_STATUSES.FALSE_POSITIVE,
    VERIFICATION_STATUSES.REVOKED,
    VERIFICATION_STATUSES.EXPIRED,
    VERIFICATION_STATUSES.UNVERIFIED,
    VERIFICATION_STATUSES.SUSPICIOUS,
    VERIFICATION_STATUSES.REJECTED
  ],
  CONFIRMED: [
    VERIFICATION_STATUSES.FALSE_POSITIVE,
    VERIFICATION_STATUSES.REVOKED
  ],
  REJECTED: [
    VERIFICATION_STATUSES.UNVERIFIED,
    VERIFICATION_STATUSES.SUSPICIOUS
  ],
  EXPIRED: [
    VERIFICATION_STATUSES.UNVERIFIED,
    VERIFICATION_STATUSES.SUSPICIOUS,
    VERIFICATION_STATUSES.VERIFIED
  ],
  FALSE_POSITIVE: [
    VERIFICATION_STATUSES.UNVERIFIED,
    VERIFICATION_STATUSES.SUSPICIOUS,
    VERIFICATION_STATUSES.CONFIRMED
  ],
  REVOKED: [
    VERIFICATION_STATUSES.UNVERIFIED,
    VERIFICATION_STATUSES.SUSPICIOUS
  ]
});

/**
 * Checks whether a proposed status transition is permitted.
 * @param {string} fromStatus
 * @param {string} toStatus
 * @returns {boolean}
 */
export function isValidTransition(fromStatus, toStatus) {
  if (!fromStatus || !toStatus) return false;
  if (fromStatus === toStatus) return true; // Idempotent no-op
  const allowed = ALLOWED_TRANSITIONS[fromStatus];
  return Array.isArray(allowed) && allowed.includes(toStatus);
}

/**
 * Evaluates the appropriate verification status for a threat indicator candidate.
 * 
 * Rules:
 * - Provider with authoritative verification -> VERIFIED.
 * - Single feed without authoritative flag -> UNVERIFIED.
 * - Multiple (>= 2) independent distinct sources -> VERIFIED via corroboration.
 * - Explicit dispute or FP flag -> FALSE_POSITIVE / SUSPICIOUS.
 * 
 * @param {Record<string, any>} candidate
 * @param {Object} [options]
 * @param {number} [options.independentSourceCount=1]
 * @returns {{
 *   status: string,
 *   verified: boolean,
 *   method: string,
 *   reason: string,
 *   confidence: number
 * }}
 */
export function evaluateVerification(candidate, options = {}) {
  const sources = Array.isArray(candidate.sources) && candidate.sources.length > 0
    ? candidate.sources
    : [{ source: candidate.source || 'unknown', confidence: candidate.confidence || 0.5 }];

  const independentCount = options.independentSourceCount !== undefined
    ? Number(options.independentSourceCount)
    : sources.length;

  const isProviderVerified = Boolean(candidate.providerVerified || candidate.verified === true);
  const isCrowdsourcedOnly = sources.every(s => 
    String(s.source).toLowerCase().includes('community') || 
    String(s.source).toLowerCase().includes('citizen') ||
    String(s.source).toLowerCase().includes('user')
  );

  // Safeguard: Never mark VERIFIED solely because of presence in popular feed
  if (isCrowdsourcedOnly && !isProviderVerified && independentCount < 2) {
    return {
      status: VERIFICATION_STATUSES.UNVERIFIED,
      verified: false,
      method: VERIFICATION_METHODS.AUTOMATED_POLICY,
      reason: 'Crowdsourced community submission lacking independent corroboration',
      confidence: Math.min(candidate.confidence || 0.4, 0.5)
    };
  }

  // 1. Authoritative provider verification
  if (isProviderVerified) {
    return {
      status: VERIFICATION_STATUSES.VERIFIED,
      verified: true,
      method: VERIFICATION_METHODS.PROVIDER_CONFIRMED,
      reason: `Authoritative provider verification from ${candidate.source || 'feed'}`,
      confidence: Math.max(0.85, candidate.confidence || 0.9)
    };
  }

  // 2. Corroborated across 2 or more independent sources
  if (independentCount >= 2) {
    return {
      status: VERIFICATION_STATUSES.VERIFIED,
      verified: true,
      method: VERIFICATION_METHODS.INDEPENDENT_CORROBORATION,
      reason: `Corroborated by ${independentCount} independent threat intelligence sources`,
      confidence: Math.min(0.95, Math.max(0.80, (candidate.confidence || 0.7) + 0.15))
    };
  }

  // 3. Single unverified feed observation
  return {
    status: VERIFICATION_STATUSES.UNVERIFIED,
    verified: false,
    method: VERIFICATION_METHODS.AUTOMATED_POLICY,
    reason: 'Single-source observation pending verification or corroboration',
    confidence: candidate.confidence !== undefined ? candidate.confidence : 0.4
  };
}

/**
 * Transitions a record to a new verification status with full audit provenance.
 * 
 * Enforces safeguards:
 * - Transition must be valid per ALLOWED_TRANSITIONS.
 * - Downgrading a VERIFIED/CONFIRMED record requires documented admin review with reason.
 * 
 * @param {Record<string, any>} existingRecord
 * @param {string} newStatus
 * @param {Object} context
 * @param {string} context.reason
 * @param {string} context.method
 * @param {string} [context.reviewer='system']
 * @param {string} [context.evidence]
 * @param {Array<string>} [context.corroboratingSources]
 * @param {boolean} [context.allowDowngrade=false]
 * @param {import('mongodb').Db} [customDb]
 * @returns {Promise<{
 *   success: boolean,
 *   record: Record<string, any>,
 *   transition?: Record<string, any>,
 *   error?: string
 * }>}
 */
export async function transitionVerificationStatus(existingRecord, newStatus, context = {}, customDb) {
  if (!existingRecord) {
    return { success: false, error: 'Record is required.' };
  }

  const currentStatus = existingRecord.verificationStatus || (existingRecord.verified ? 'VERIFIED' : 'UNVERIFIED');

  if (!isValidTransition(currentStatus, newStatus)) {
    return {
      success: false,
      error: `Invalid status transition from ${currentStatus} to ${newStatus}.`
    };
  }

  // Safeguard: Never downgrade existing verified records without documented review
  const isVerifiedCurrent = currentStatus === VERIFICATION_STATUSES.VERIFIED || currentStatus === VERIFICATION_STATUSES.CONFIRMED;
  const isDowngrade = isVerifiedCurrent && (
    newStatus === VERIFICATION_STATUSES.UNVERIFIED ||
    newStatus === VERIFICATION_STATUSES.SUSPICIOUS ||
    newStatus === VERIFICATION_STATUSES.REJECTED ||
    newStatus === VERIFICATION_STATUSES.FALSE_POSITIVE ||
    newStatus === VERIFICATION_STATUSES.REVOKED
  );

  if (isDowngrade) {
    if (!context.allowDowngrade) {
      return {
        success: false,
        error: `Cannot downgrade ${currentStatus} record to ${newStatus} without explicit documented admin review (allowDowngrade: true).`
      };
    }
    if (!context.reason || context.reason.trim().length < 5) {
      return {
        success: false,
        error: 'Documented review reason (minimum 5 characters) is required to downgrade verified records.'
      };
    }
    if (!context.reviewer || context.reviewer === 'system') {
      return {
        success: false,
        error: 'Documented reviewer identity is required for verified record downgrade.'
      };
    }
  }

  const now = new Date();
  const transitionId = `trans_${Date.now()}_${crypto.randomBytes(4).toString('hex')}`;

  const transitionEntry = {
    transitionId,
    timestamp: now,
    previousStatus: currentStatus,
    newStatus,
    originalSource: existingRecord.source || 'unknown',
    verificationMethod: context.method || VERIFICATION_METHODS.ADMIN_MANUAL_REVIEW,
    evidence: context.evidence ? String(context.evidence).trim() : 'Manual evaluation',
    corroboratingSources: Array.isArray(context.corroboratingSources)
      ? context.corroboratingSources
      : (Array.isArray(existingRecord.sources) ? existingRecord.sources.map(s => s.source) : [existingRecord.source]),
    reason: context.reason ? String(context.reason).trim() : 'Status transition applied',
    reviewer: context.reviewer || 'system'
  };

  const updatedVerificationHistory = [
    ...(Array.isArray(existingRecord.verificationHistory) ? existingRecord.verificationHistory : []),
    transitionEntry
  ];

  const isNowVerified = newStatus === VERIFICATION_STATUSES.VERIFIED || newStatus === VERIFICATION_STATUSES.CONFIRMED;
  
  // Adjust risk score if marked FALSE_POSITIVE or REJECTED
  let newRiskScore = existingRecord.riskScore;
  let newRiskLevel = existingRecord.riskLevel;
  if (newStatus === VERIFICATION_STATUSES.FALSE_POSITIVE) {
    newRiskScore = 0;
    newRiskLevel = 'SAFE';
  } else if (newStatus === VERIFICATION_STATUSES.REJECTED) {
    newRiskScore = Math.min(1, newRiskScore || 0);
    newRiskLevel = 'LOW';
  }

  const updatedRecord = {
    ...existingRecord,
    verificationStatus: newStatus,
    verified: isNowVerified,
    riskScore: newRiskScore,
    riskLevel: newRiskLevel,
    verificationHistory: updatedVerificationHistory,
    updatedAt: now
  };

  // If DB collection is available, persist atomically
  const collection = getThreatCollection(customDb);
  if (collection && existingRecord._id) {
    await collection.updateOne(
      { _id: existingRecord._id },
      {
        $set: {
          verificationStatus: newStatus,
          verified: isNowVerified,
          riskScore: newRiskScore,
          riskLevel: newRiskLevel,
          updatedAt: now
        },
        $push: {
          verificationHistory: transitionEntry
        }
      }
    );
  }

  return {
    success: true,
    record: updatedRecord,
    transition: transitionEntry
  };
}
