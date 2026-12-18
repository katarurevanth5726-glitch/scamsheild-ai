/**
 * ScamShield AI - Threat Record Schema & Validation
 * Defines document structure and validation rules for the threat_records collection.
 */

export const THREAT_TYPES = Object.freeze([
  'PAYMENT',
  'URL',
  'MESSAGE',
  'QR_CODE',
  'IMAGE'
]);

export const THREAT_CATEGORIES = Object.freeze({
  UPI_FRAUD: 'UPI_FRAUD',
  PHISHING_DOMAIN: 'PHISHING_DOMAIN',
  IMPERSONATION: 'IMPERSONATION',
  ADVANCE_FEE: 'ADVANCE_FEE',
  MALICIOUS_APK: 'MALICIOUS_APK',
  MALICIOUS_QR: 'MALICIOUS_QR',
  CREDENTIAL_THEFT: 'CREDENTIAL_THEFT',
  INVESTMENT_SCAM: 'INVESTMENT_SCAM',
  JOB_SCAM: 'JOB_SCAM'
});

export const THREAT_STATUSES = Object.freeze([
  'ACTIVE',
  'RESOLVED',
  'SUSPENDED',
  'UNDER_REVIEW',
  'NEWLY_DISCOVERED',
  'UNVERIFIED',
  'SUSPICIOUS',
  'CORROBORATED',
  'VERIFIED',
  'STALE',
  'EXPIRED',
  'REVOKED',
  'FALSE_POSITIVE',
  'ARCHIVED'
]);

export const VERIFICATION_STATUSES = Object.freeze([
  'VERIFIED',
  'UNVERIFIED',
  'SUSPICIOUS',
  'CONFIRMED',
  'REJECTED',
  'EXPIRED',
  'FALSE_POSITIVE',
  'REVOKED',
  'DISPUTED'
]);

export const LIFECYCLE_STATUSES = Object.freeze([
  'NEWLY_DISCOVERED',
  'UNVERIFIED',
  'SUSPICIOUS',
  'CORROBORATED',
  'VERIFIED',
  'ACTIVE',
  'STALE',
  'EXPIRED',
  'REVOKED',
  'FALSE_POSITIVE',
  'ARCHIVED'
]);

export const RISK_LEVELS = Object.freeze([
  'HIGH_RISK',
  'SUSPICIOUS',
  'LOW',
  'SAFE'
]);

/**
 * Validates a threat record candidate before database insertion.
 * @param {Record<string, any>} candidate
 * @returns {{ valid: boolean, errors: string[] }}
 */
export function validateThreatRecord(candidate) {
  const errors = [];

  if (!candidate || typeof candidate !== 'object') {
    return { valid: false, errors: ['Threat record must be an object.'] };
  }

  // Day 3 Safeguard: Strict isolation between synthetic examples and threat_records
  if (candidate.isSynthetic === true) {
    errors.push('Synthetic examples cannot be added to threat_records. Use training_examples collection.');
  }

  // Type validation
  if (!candidate.type || !THREAT_TYPES.includes(candidate.type)) {
    errors.push(`Type must be one of: ${THREAT_TYPES.join(', ')}.`);
  }

  // Key validation (the normalized lookup key)
  if (!candidate.key || typeof candidate.key !== 'string' || candidate.key.trim().length === 0) {
    errors.push('Key is required and must be a non-empty string.');
  } else if (candidate.key.length > 500) {
    errors.push('Key cannot exceed 500 characters.');
  }

  // Risk score validation (0 to 5)
  if (typeof candidate.riskScore !== 'number' || candidate.riskScore < 0 || candidate.riskScore > 5) {
    errors.push('riskScore must be a number between 0 and 5.');
  }

  // Category validation
  if (!candidate.category || typeof candidate.category !== 'string') {
    errors.push('category is required.');
  }

  // Title & description validation
  if (!candidate.title || typeof candidate.title !== 'string' || candidate.title.trim().length === 0) {
    errors.push('title is required.');
  }
  if (!candidate.description || typeof candidate.description !== 'string' || candidate.description.trim().length === 0) {
    errors.push('description is required.');
  }

  // Status validation
  if (candidate.status && !THREAT_STATUSES.includes(candidate.status)) {
    errors.push(`Status must be one of: ${THREAT_STATUSES.join(', ')}.`);
  }

  // Confidence validation (0 to 1)
  if (candidate.confidence !== undefined) {
    if (typeof candidate.confidence !== 'number' || candidate.confidence < 0 || candidate.confidence > 1) {
      errors.push('confidence must be a number between 0 and 1.');
    }
  }

  // Verification status validation
  if (candidate.verificationStatus && !VERIFICATION_STATUSES.includes(candidate.verificationStatus)) {
    errors.push(`verificationStatus must be one of: ${VERIFICATION_STATUSES.join(', ')}.`);
  }

  // Risk level validation
  if (candidate.riskLevel && !RISK_LEVELS.includes(candidate.riskLevel)) {
    errors.push(`riskLevel must be one of: ${RISK_LEVELS.join(', ')}.`);
  }

  // Safe expiry validation
  if (candidate.isEphemeral !== undefined && typeof candidate.isEphemeral !== 'boolean') {
    errors.push('isEphemeral must be a boolean if provided.');
  }

  if (candidate.expiresAt !== undefined && candidate.expiresAt !== null) {
    if (!(candidate.expiresAt instanceof Date) && isNaN(new Date(candidate.expiresAt).getTime())) {
      errors.push('expiresAt must be a valid Date or ISO string if provided.');
    }
  }

  return {
    valid: errors.length === 0,
    errors
  };
}

/**
 * Sanitizes and provides defaults for a validated threat record.
 * @param {Record<string, any>} input
 * @returns {Record<string, any>}
 */
export function sanitizeThreatRecord(input) {
  const now = new Date();
  const parsedScore = Number(input.riskScore);
  const hasExplicitScore =
    input.riskScore !== undefined &&
    input.riskScore !== null &&
    input.riskScore !== '' &&
    Number.isFinite(parsedScore);
  const riskScore = hasExplicitScore ? Math.max(0, Math.min(5, parsedScore)) : 5;
  const riskLevel = input.riskLevel || (riskScore >= 4 ? 'HIGH_RISK' : riskScore >= 2 ? 'SUSPICIOUS' : 'LOW');
  const source = input.source ? String(input.source).trim() : 'intelligence_feed';
  const verified = input.verified !== undefined ? Boolean(input.verified) : true;
  
  const defaultConfidence = verified ? 0.9 : 0.4;
  const confidence = typeof input.confidence === 'number' && input.confidence >= 0 && input.confidence <= 1
    ? input.confidence
    : defaultConfidence;

  const verificationStatus = input.verificationStatus && VERIFICATION_STATUSES.includes(input.verificationStatus)
    ? input.verificationStatus
    : (verified ? 'VERIFIED' : 'UNVERIFIED');

  const collectedAt = input.collectedAt instanceof Date ? input.collectedAt : now;
  const lastSeen = input.lastSeen instanceof Date ? input.lastSeen : now;
  const sourceRef = input.sourceRef ? String(input.sourceRef).trim() : null;

  // Preserve multi-source references and provenance
  let sources = [];
  if (Array.isArray(input.sources) && input.sources.length > 0) {
    sources = input.sources.map(s => ({
      source: String(s.source || source).trim(),
      sourceRef: s.sourceRef ? String(s.sourceRef).trim() : null,
      confidence: typeof s.confidence === 'number' ? s.confidence : confidence,
      lastSeen: s.lastSeen instanceof Date ? s.lastSeen : lastSeen
    }));
  } else {
    sources = [{
      source,
      sourceRef,
      confidence,
      lastSeen
    }];
  }

  return {
    type: String(input.type).toUpperCase().trim(),
    key: String(input.key).trim(),
    riskScore,
    riskLevel,
    category: String(input.category).toUpperCase().trim(),
    title: String(input.title).trim(),
    description: String(input.description).trim(),
    source,
    sourceId: input.sourceId ? String(input.sourceId).trim().toLowerCase() : source.toLowerCase(),
    sourceRef,
    sources,
    status: input.status && THREAT_STATUSES.includes(input.status) ? input.status : 'ACTIVE',
    verified,
    verificationStatus,
    confidence,
    lifecycleStatus: input.lifecycleStatus && LIFECYCLE_STATUSES.includes(input.lifecycleStatus)
      ? input.lifecycleStatus
      : (verified ? 'VERIFIED' : 'UNVERIFIED'),
    verificationHistory: Array.isArray(input.verificationHistory) ? [...input.verificationHistory] : [],
    falsePositiveHistory: Array.isArray(input.falsePositiveHistory) ? [...input.falsePositiveHistory] : [],
    isArchived: Boolean(input.isArchived),
    isEphemeral: Boolean(input.isEphemeral), // Safe expiry flag: non-destructive TTL safeguard
    collectedAt,
    lastSeen,
    expiresAt: input.expiresAt instanceof Date ? input.expiresAt : null,
    tags: Array.isArray(input.tags) ? input.tags.map(t => String(t).trim()).filter(Boolean) : [],
    metadata: typeof input.metadata === 'object' && input.metadata !== null ? { ...input.metadata } : {},
    createdAt: input.createdAt instanceof Date ? input.createdAt : now,
    updatedAt: now
  };
}
