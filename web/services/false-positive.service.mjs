/**
 * ScamShield AI - False-Positive Management Workflow Service
 * 
 * Manages dispute submissions, abuse mitigation, and auditable administrative review.
 * 
 * Outcomes:
 * - CONFIRMED_MALICIOUS: Dispute rejected; evidence upholds malicious classification.
 * - FALSE_POSITIVE: Indicator confirmed benign; status transitioned to FALSE_POSITIVE.
 * - INCONCLUSIVE: Evidence is contradictory or inconclusive; kept under observation.
 * - NEEDS_ADDITIONAL_REVIEW: Escalated to senior threat analysts for deeper triage.
 * 
 * Safeguards:
 * 1. An indicator is NEVER automatically removed or downgraded solely because a user disputed it.
 * 2. Sybil & submission flooding protection prevents artificial score suppression.
 * 3. Every review action produces an immutable audit record.
 */

import { getFalsePositiveReportsCollection, getThreatCollection } from '../db/mongo.mjs';
import { transitionVerificationStatus, VERIFICATION_STATUSES } from './verification.service.mjs';
import { threatIntelligenceCache } from './intelligence-cache.service.mjs';
import crypto from 'node:crypto';

export const FP_REVIEW_STATUSES = Object.freeze({
  PENDING_REVIEW: 'PENDING_REVIEW',
  CONFIRMED_MALICIOUS: 'CONFIRMED_MALICIOUS',
  FALSE_POSITIVE: 'FALSE_POSITIVE',
  INCONCLUSIVE: 'INCONCLUSIVE',
  NEEDS_ADDITIONAL_REVIEW: 'NEEDS_ADDITIONAL_REVIEW'
});

export const MAX_PENDING_REPORTS_PER_KEY = 5;

/**
 * Submits a new false-positive dispute report for an indicator.
 * 
 * @param {Object} input
 * @param {string} input.indicatorKey
 * @param {string} input.indicatorType
 * @param {string} input.reason
 * @param {string} [input.evidence]
 * @param {string} [input.reporterContact]
 * @param {import('mongodb').Db} [customDb]
 * @returns {Promise<{ success: boolean, report?: Record<string, any>, error?: string }>}
 */
export async function submitFalsePositiveReport(input, customDb) {
  if (!input || typeof input !== 'object') {
    return { success: false, error: 'Report data must be an object.' };
  }

  const indicatorKey = String(input.indicatorKey || '').trim();
  const indicatorType = String(input.indicatorType || '').toUpperCase().trim();
  const reason = String(input.reason || '').trim();

  if (!indicatorKey) {
    return { success: false, error: 'indicatorKey is required.' };
  }
  if (!reason || reason.length < 10) {
    return { success: false, error: 'Dispute reason must be at least 10 characters long.' };
  }

  const collection = getFalsePositiveReportsCollection(customDb);
  const now = new Date();

  // Abuse Protection: Check pending report count to prevent automated denial-of-service/score tampering
  if (collection) {
    const pendingCount = await collection.countDocuments({
      indicatorKey,
      status: FP_REVIEW_STATUSES.PENDING_REVIEW
    });
    if (pendingCount >= MAX_PENDING_REPORTS_PER_KEY) {
      return {
        success: false,
        error: `Submission threshold exceeded. ${pendingCount} pending reviews are already queued for this indicator.`
      };
    }
  }

  const reportId = `fp_${Date.now()}_${crypto.randomBytes(4).toString('hex')}`;
  const reportDoc = {
    reportId,
    indicatorKey,
    indicatorType: indicatorType || 'URL',
    reason,
    evidence: input.evidence ? String(input.evidence).trim() : null,
    reporterContact: input.reporterContact ? String(input.reporterContact).trim() : null,
    status: FP_REVIEW_STATUSES.PENDING_REVIEW,
    resolution: null,
    resolutionReason: null,
    resolutionTimestamp: null,
    reviewerId: null,
    createdAt: now,
    updatedAt: now
  };

  if (collection) {
    await collection.insertOne(reportDoc);
  }

  return {
    success: true,
    report: reportDoc
  };
}

/**
 * Administratively resolves a false-positive report with complete audit history.
 * 
 * @param {Object} input
 * @param {string} input.reportId
 * @param {string} input.resolution
 * @param {string} input.reviewerId
 * @param {string} input.resolutionReason
 * @param {string} [input.evidenceRef]
 * @param {import('mongodb').Db} [customDb]
 * @returns {Promise<{
 *   success: boolean,
 *   report?: Record<string, any>,
 *   threatRecordUpdated?: boolean,
 *   error?: string
 * }>}
 */
export async function resolveFalsePositiveReport(input, customDb) {
  if (!input || typeof input !== 'object') {
    return { success: false, error: 'Input must be an object.' };
  }

  const reportId = String(input.reportId || '').trim();
  const resolution = String(input.resolution || '').trim().toUpperCase();
  const reviewerId = String(input.reviewerId || '').trim();
  const resolutionReason = String(input.resolutionReason || '').trim();

  if (!reportId) {
    return { success: false, error: 'reportId is required.' };
  }
  if (!reviewerId) {
    return { success: false, error: 'reviewerId is required for audit logging.' };
  }
  if (!resolutionReason || resolutionReason.length < 5) {
    return { success: false, error: 'Documented resolutionReason is required.' };
  }

  const validResolutions = [
    FP_REVIEW_STATUSES.CONFIRMED_MALICIOUS,
    FP_REVIEW_STATUSES.FALSE_POSITIVE,
    FP_REVIEW_STATUSES.INCONCLUSIVE,
    FP_REVIEW_STATUSES.NEEDS_ADDITIONAL_REVIEW
  ];

  if (!validResolutions.includes(resolution)) {
    return {
      success: false,
      error: `Invalid resolution. Must be one of: ${validResolutions.join(', ')}.`
    };
  }

  const fpCollection = getFalsePositiveReportsCollection(customDb);
  const threatCollection = getThreatCollection(customDb);
  const now = new Date();

  let existingReport = null;
  if (fpCollection) {
    existingReport = await fpCollection.findOne({ reportId });
  }

  const updatedReport = {
    ...(existingReport || { reportId, indicatorKey: input.indicatorKey }),
    status: resolution,
    resolution,
    resolutionReason,
    resolutionTimestamp: now,
    reviewerId,
    evidenceRef: input.evidenceRef ? String(input.evidenceRef).trim() : null,
    updatedAt: now
  };

  if (fpCollection) {
    await fpCollection.updateOne(
      { reportId },
      { $set: updatedReport },
      { upsert: !existingReport }
    );
  }

  let threatRecordUpdated = false;
  const indicatorKey = existingReport?.indicatorKey || input.indicatorKey;

  // If resolution is confirmed FALSE_POSITIVE, update the threat record in place safely
  if (resolution === FP_REVIEW_STATUSES.FALSE_POSITIVE && threatCollection && indicatorKey) {
    const threatRecord = await threatCollection.findOne({ key: indicatorKey });
    if (threatRecord) {
      const transResult = await transitionVerificationStatus(
        threatRecord,
        VERIFICATION_STATUSES.FALSE_POSITIVE,
        {
          reason: resolutionReason,
          method: 'ADMIN_MANUAL_REVIEW',
          reviewer: reviewerId,
          evidence: input.evidenceRef || 'False positive review approved',
          allowDowngrade: true
        },
        customDb
      );
      threatRecordUpdated = transResult.success;
      // Invalidate memory cache immediately
      threatIntelligenceCache.invalidate(threatRecord.type, indicatorKey);
    }
  }

  return {
    success: true,
    report: updatedReport,
    threatRecordUpdated
  };
}

