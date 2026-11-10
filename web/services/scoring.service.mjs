/**
 * ScamShield AI - Threat Confidence and Risk Scoring Service
 * 
 * Provides transparent, evidence-based calculation of:
 * 1. Confidence Score (0.0 to 1.0): Probability that the indicator assessment is accurate.
 * 2. Risk Score (0 to 5): Impact and severity of the potential harm if exploited.
 * 
 * Safeguards:
 * - Separates Confidence and Risk Score into distinct mathematical concepts.
 * - Crowdsourced citizen reports alone are capped at Risk Score 3 and Confidence 0.50.
 * - Confirmed False Positives immediately yield Risk Score 0 and Level SAFE.
 * - Fully compatible with the existing multi-source scanner and risk engine.
 */

export const CATEGORY_SEVERITY_WEIGHTS = Object.freeze({
  CREDENTIAL_THEFT: 5,
  MALICIOUS_APK: 5,
  PHISHING_DOMAIN: 4,
  MALICIOUS_QR: 4,
  UPI_FRAUD: 4,
  ADVANCE_FEE: 3,
  IMPERSONATION: 3,
  INVESTMENT_SCAM: 3,
  JOB_SCAM: 2,
  GENERAL: 2
});

/**
 * Calculates evidence-based confidence score (0.0 to 1.0).
 * 
 * @param {Object} factors
 * @param {boolean} [factors.isProviderVerified=false]
 * @param {number} [factors.independentSourceCount=1]
 * @param {number} [factors.sourceReliability=0.7]
 * @param {number} [factors.ageDays=0]
 * @param {boolean} [factors.isCrowdsourcedOnly=false]
 * @param {boolean} [factors.hasConflictingEvidence=false]
 * @param {boolean} [factors.isFalsePositive=false]
 * @returns {number} Confidence clamped between 0.0 and 1.0 (rounded to 2 decimal places)
 */
export function calculateConfidence(factors = {}) {
  if (factors.isFalsePositive) {
    return 0.0;
  }

  // 1. Base confidence
  let confidence = factors.isProviderVerified ? 0.85 : 0.40;

  // 2. Multi-source corroboration boost (+0.15 per additional independent source, up to +0.30)
  const additionalSources = Math.max(0, (factors.independentSourceCount || 1) - 1);
  const corroborationBonus = Math.min(0.30, additionalSources * 0.15);
  confidence += corroborationBonus;

  // 3. Source reliability scaling
  const reliability = typeof factors.sourceReliability === 'number' ? factors.sourceReliability : 0.70;
  confidence *= (0.5 + 0.5 * reliability);

  // 4. Recency decay: fresh (<= 7 days) has no penalty; stale (> 30 days) loses up to 0.15
  const ageDays = Number(factors.ageDays) || 0;
  if (ageDays > 30) {
    confidence -= 0.15;
  } else if (ageDays > 7) {
    confidence -= 0.05;
  }

  // 5. Conflicting evidence penalty
  if (factors.hasConflictingEvidence) {
    confidence -= 0.20;
  }

  // Safeguard: Crowdsourced reports alone cannot exceed 0.50 confidence
  if (factors.isCrowdsourcedOnly && !factors.isProviderVerified && (factors.independentSourceCount || 1) < 2) {
    confidence = Math.min(confidence, 0.50);
  }

  return Math.max(0.05, Math.min(1.0, Number(confidence.toFixed(2))));
}

/**
 * Calculates evidence-based risk score (0 to 5) and associated risk level.
 * 
 * @param {Object} factors
 * @param {string} [factors.category='GENERAL']
 * @param {number} [factors.confidence=0.5]
 * @param {boolean} [factors.isCrowdsourcedOnly=false]
 * @param {boolean} [factors.isFalsePositive=false]
 * @param {boolean} [factors.isExpired=false]
 * @returns {{ riskScore: number, riskLevel: 'HIGH_RISK' | 'SUSPICIOUS' | 'LOW' | 'SAFE' }}
 */
export function calculateRiskScore(factors = {}) {
  if (factors.isFalsePositive) {
    return { riskScore: 0, riskLevel: 'SAFE' };
  }

  const category = String(factors.category || 'GENERAL').toUpperCase();
  const baseSeverity = CATEGORY_SEVERITY_WEIGHTS[category] !== undefined
    ? CATEGORY_SEVERITY_WEIGHTS[category]
    : 3;

  const confidence = typeof factors.confidence === 'number' ? factors.confidence : 0.5;

  let score = baseSeverity;

  // Modulate severity by confidence
  if (confidence < 0.40) {
    score = Math.max(1, score - 2);
  } else if (confidence < 0.70) {
    score = Math.max(2, score - 1);
  }

  // Safeguard: Crowdsourced citizen complaints alone are capped at 3
  if (factors.isCrowdsourcedOnly) {
    score = Math.min(3, score);
  }

  // Expired indicators are lowered
  if (factors.isExpired) {
    score = Math.min(1, score);
  }

  const riskScore = Math.max(0, Math.min(5, Math.round(score)));
  let riskLevel = 'LOW';
  if (riskScore >= 4) {
    riskLevel = 'HIGH_RISK';
  } else if (riskScore >= 2) {
    riskLevel = 'SUSPICIOUS';
  } else if (riskScore === 0) {
    riskLevel = 'SAFE';
  }

  return { riskScore, riskLevel };
}
