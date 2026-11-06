/**
 * ScamShield AI - Intelligence Collections Schemas & Validators
 * Defines schemas, validation and sanitization rules for:
 * 1. training_examples (labelled real-world & synthetic data)
 * 2. community_reports (unverified citizen & user submissions)
 * 3. feed_sources (source metadata, licensing & policies)
 * 4. ingestion_logs (audit logs & execution metrics)
 */

import { THREAT_TYPES, THREAT_CATEGORIES } from './threat.schema.mjs';

export const TRAINING_EXAMPLE_LABELS = Object.freeze([
  'SCAM',
  'LEGITIMATE',
  'SUSPICIOUS'
]);

export const COMMUNITY_REPORT_STATUSES = Object.freeze([
  'PENDING_REVIEW',
  'FLAGGED',
  'REJECTED',
  'CONFIRMED'
]);

export const FEED_SOURCE_TYPES = Object.freeze([
  'API_JSON',
  'CSV_FEED',
  'ADVISORY_FEED',
  'COMMUNITY'
]);

export const INGESTION_STATUSES = Object.freeze([
  'SUCCESS',
  'PARTIAL',
  'FAILED'
]);

/* =========================================================================
   1. TRAINING EXAMPLES
   ========================================================================= */

/**
 * Validates a training example document.
 * @param {Record<string, any>} candidate
 * @returns {{ valid: boolean, errors: string[] }}
 */
export function validateTrainingExample(candidate) {
  const errors = [];

  if (!candidate || typeof candidate !== 'object') {
    return { valid: false, errors: ['Training example must be an object.'] };
  }

  if (!candidate.exampleId || typeof candidate.exampleId !== 'string' || candidate.exampleId.trim().length === 0) {
    errors.push('exampleId is required and must be a non-empty string.');
  }

  if (!candidate.type || !THREAT_TYPES.includes(candidate.type)) {
    errors.push(`Type must be one of: ${THREAT_TYPES.join(', ')}.`);
  }

  if (!candidate.label || !TRAINING_EXAMPLE_LABELS.includes(candidate.label)) {
    errors.push(`Label must be one of: ${TRAINING_EXAMPLE_LABELS.join(', ')}.`);
  }

  if (typeof candidate.isSynthetic !== 'boolean') {
    errors.push('isSynthetic is required and must be a boolean.');
  }

  if (!candidate.content || typeof candidate.content !== 'string' || candidate.content.trim().length === 0) {
    errors.push('content is required.');
  }

  if (candidate.reproductionPermission !== undefined && typeof candidate.reproductionPermission !== 'boolean') {
    errors.push('reproductionPermission must be a boolean if provided.');
  }

  return {
    valid: errors.length === 0,
    errors
  };
}

/**
 * Sanitizes and provides defaults for a training example document.
 * @param {Record<string, any>} input
 * @returns {Record<string, any>}
 */
export function sanitizeTrainingExample(input) {
  const now = new Date();
  return {
    exampleId: String(input.exampleId).trim(),
    type: String(input.type).toUpperCase().trim(),
    label: String(input.label).toUpperCase().trim(),
    isSynthetic: Boolean(input.isSynthetic),
    category: input.category ? String(input.category).toUpperCase().trim() : 'GENERAL',
    content: String(input.content).trim(),
    indicators: Array.isArray(input.indicators) ? input.indicators.map(i => String(i).trim()).filter(Boolean) : [],
    explanation: input.explanation ? String(input.explanation).trim() : '',
    provenance: input.provenance ? String(input.provenance).trim() : 'internal',
    reproductionPermission: input.reproductionPermission !== undefined ? Boolean(input.reproductionPermission) : true,
    metadata: typeof input.metadata === 'object' && input.metadata !== null ? { ...input.metadata } : {},
    createdAt: input.createdAt instanceof Date ? input.createdAt : now,
    updatedAt: now
  };
}

/* =========================================================================
   2. COMMUNITY REPORTS
   ========================================================================= */

/**
 * Validates a community report submission.
 * @param {Record<string, any>} candidate
 * @returns {{ valid: boolean, errors: string[] }}
 */
export function validateCommunityReport(candidate) {
  const errors = [];

  if (!candidate || typeof candidate !== 'object') {
    return { valid: false, errors: ['Community report must be an object.'] };
  }

  if (!candidate.reportId || typeof candidate.reportId !== 'string' || candidate.reportId.trim().length === 0) {
    errors.push('reportId is required and must be a non-empty string.');
  }

  if (!candidate.type || !THREAT_TYPES.includes(candidate.type)) {
    errors.push(`Type must be one of: ${THREAT_TYPES.join(', ')}.`);
  }

  if (!candidate.normalizedKey || typeof candidate.normalizedKey !== 'string' || candidate.normalizedKey.trim().length === 0) {
    errors.push('normalizedKey is required and must be a non-empty string.');
  }

  if (candidate.status && !COMMUNITY_REPORT_STATUSES.includes(candidate.status)) {
    errors.push(`Status must be one of: ${COMMUNITY_REPORT_STATUSES.join(', ')}.`);
  }

  // Safety constraint: verified MUST NOT be true upon initial community report ingestion
  if (candidate.verified === true) {
    errors.push('Community reports cannot be ingested with verified=true. Verification requires human or corroborated multi-source review.');
  }

  return {
    valid: errors.length === 0,
    errors
  };
}

/**
 * Sanitizes and provides defaults for a community report.
 * @param {Record<string, any>} input
 * @returns {Record<string, any>}
 */
export function sanitizeCommunityReport(input) {
  const now = new Date();
  return {
    reportId: String(input.reportId).trim(),
    type: String(input.type).toUpperCase().trim(),
    rawContent: input.rawContent ? String(input.rawContent).trim() : '',
    normalizedKey: String(input.normalizedKey).trim(),
    source: input.source ? String(input.source).trim() : 'in_app_user',
    reporterNotes: input.reporterNotes ? String(input.reporterNotes).trim() : '',
    status: input.status && COMMUNITY_REPORT_STATUSES.includes(input.status) ? input.status : 'PENDING_REVIEW',
    reportCount: Number.isInteger(input.reportCount) && input.reportCount > 0 ? input.reportCount : 1,
    verified: false, // Hardcoded false for citizen reports
    firstReportedAt: input.firstReportedAt instanceof Date ? input.firstReportedAt : now,
    lastReportedAt: input.lastReportedAt instanceof Date ? input.lastReportedAt : now,
    metadata: typeof input.metadata === 'object' && input.metadata !== null ? { ...input.metadata } : {},
    createdAt: input.createdAt instanceof Date ? input.createdAt : now,
    updatedAt: now
  };
}

/* =========================================================================
   3. FEED SOURCES
   ========================================================================= */

/**
 * Validates a feed source configuration document.
 * @param {Record<string, any>} candidate
 * @returns {{ valid: boolean, errors: string[] }}
 */
export function validateFeedSource(candidate) {
  const errors = [];

  if (!candidate || typeof candidate !== 'object') {
    return { valid: false, errors: ['Feed source must be an object.'] };
  }

  if (!candidate.sourceId || typeof candidate.sourceId !== 'string' || candidate.sourceId.trim().length === 0) {
    errors.push('sourceId is required and must be a non-empty string.');
  }

  if (!candidate.name || typeof candidate.name !== 'string' || candidate.name.trim().length === 0) {
    errors.push('name is required.');
  }

  if (!candidate.feedType || !FEED_SOURCE_TYPES.includes(candidate.feedType)) {
    errors.push(`feedType must be one of: ${FEED_SOURCE_TYPES.join(', ')}.`);
  }

  if (typeof candidate.commercialAllowed !== 'boolean') {
    errors.push('commercialAllowed is required and must be a boolean.');
  }

  return {
    valid: errors.length === 0,
    errors
  };
}

/**
 * Sanitizes and provides defaults for a feed source document.
 * @param {Record<string, any>} input
 * @returns {Record<string, any>}
 */
export function sanitizeFeedSource(input) {
  const now = new Date();
  return {
    sourceId: String(input.sourceId).trim().toLowerCase(),
    name: String(input.name).trim(),
    feedType: String(input.feedType).trim(),
    endpointUrl: input.endpointUrl ? String(input.endpointUrl).trim() : null,
    licenseType: input.licenseType ? String(input.licenseType).trim() : 'Proprietary',
    commercialAllowed: Boolean(input.commercialAllowed),
    attributionRequired: Boolean(input.attributionRequired),
    attributionText: input.attributionText ? String(input.attributionText).trim() : null,
    requiresApiKey: Boolean(input.requiresApiKey),
    apiKeyEnvVar: input.apiKeyEnvVar ? String(input.apiKeyEnvVar).trim() : null,
    rateLimit: typeof input.rateLimit === 'object' && input.rateLimit !== null ? {
      maxRequestsPerMinute: Number(input.rateLimit.maxRequestsPerMinute) || 30,
      cooldownMinutes: Number(input.rateLimit.cooldownMinutes) || 15
    } : { maxRequestsPerMinute: 30, cooldownMinutes: 15 },
    active: input.active !== undefined ? Boolean(input.active) : true,
    lastFetchedAt: input.lastFetchedAt instanceof Date ? input.lastFetchedAt : null,
    lastSuccessAt: input.lastSuccessAt instanceof Date ? input.lastSuccessAt : null,
    totalRecordsIngested: Number(input.totalRecordsIngested) || 0,
    createdAt: input.createdAt instanceof Date ? input.createdAt : now,
    updatedAt: now
  };
}

/* =========================================================================
   4. INGESTION LOGS
   ========================================================================= */

/**
 * Validates an ingestion run log document.
 * @param {Record<string, any>} candidate
 * @returns {{ valid: boolean, errors: string[] }}
 */
export function validateIngestionLog(candidate) {
  const errors = [];

  if (!candidate || typeof candidate !== 'object') {
    return { valid: false, errors: ['Ingestion log must be an object.'] };
  }

  if (!candidate.batchId || typeof candidate.batchId !== 'string' || candidate.batchId.trim().length === 0) {
    errors.push('batchId is required and must be a non-empty string.');
  }

  if (!candidate.sourceId || typeof candidate.sourceId !== 'string' || candidate.sourceId.trim().length === 0) {
    errors.push('sourceId is required and must be a non-empty string.');
  }

  if (!candidate.status || !INGESTION_STATUSES.includes(candidate.status)) {
    errors.push(`Status must be one of: ${INGESTION_STATUSES.join(', ')}.`);
  }

  return {
    valid: errors.length === 0,
    errors
  };
}

/**
 * Sanitizes and provides defaults for an ingestion log document.
 * @param {Record<string, any>} input
 * @returns {Record<string, any>}
 */
export function sanitizeIngestionLog(input) {
  const now = new Date();
  return {
    batchId: String(input.batchId).trim(),
    sourceId: String(input.sourceId).trim().toLowerCase(),
    startedAt: input.startedAt instanceof Date ? input.startedAt : now,
    completedAt: input.completedAt instanceof Date ? input.completedAt : now,
    durationMs: Number(input.durationMs) || 0,
    status: String(input.status).trim(),
    fetchedCount: Number(input.fetchedCount) || 0,
    insertedCount: Number(input.insertedCount) || 0,
    updatedCount: Number(input.updatedCount) || 0,
    skippedCount: Number(input.skippedCount) || 0,
    errorCount: Number(input.errorCount) || 0,
    errors: Array.isArray(input.errors) ? input.errors.map(err => ({
      code: String(err.code || 'UNKNOWN'),
      message: String(err.message || ''),
      sample: err.sample ? String(err.sample).slice(0, 200) : null
    })) : [],
    metadata: typeof input.metadata === 'object' && input.metadata !== null ? { ...input.metadata } : {},
    createdAt: now
  };
}

