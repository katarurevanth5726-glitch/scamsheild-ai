/**
 * ScamShield AI - UPI & Payment Service
 * Module 1 Service
 */

import { validateUpiVpa, validateUpiUri } from '../validators/upi.validator.mjs';
import { validateImageBase64 } from '../validators/image.validator.mjs';
import { computeRubricScore, INDICATOR_CATALOGUE } from '../risk.mjs';

/**
 * Assesses a UPI VPA, URI, or payment receipt locally.
 * @param {string} content
 * @param {string} [image]
 * @returns {Record<string, any>}
 */
export function assessUpiPayment(content, image = null) {
  // If a receipt image is uploaded
  if (image) {
    const imgValidation = validateImageBase64(image);
    if (!imgValidation.valid) {
      throw new Error(imgValidation.error);
    }

    return {
      scanType: 'PAYMENT',
      assessed: false,
      riskScore: null,
      scoreMax: 5,
      scoringVersion: 'rubric-v1',
      riskLevel: 'UNABLE',
      scoreLabel: 'Unable to Assess',
      scoreReason: 'Payment receipt image analysis requires configured Gemini AI and user consent. Visual inspection is not proof of payment settlement.',
      signals: [],
      technicalDetails: {
        'Receipt Format': imgValidation.mime,
        'File Size': `${(imgValidation.sizeBytes / 1024).toFixed(1)} KB`,
        'Mode': 'Payment Receipt Upload'
      },
      explanation: 'Visual receipt inspection is not proof of bank settlement. Receipts can be synthesized using fake payment screenshot apps.',
      recommendations: [
        'Always check your official bank mobile app or statement to verify that funds were actually credited or debited.',
        'Never release goods, services, or refunds based solely on a customer screenshot.'
      ],
      analysisEngine: 'Local rule assessment'
    };
  }

  const trimmed = (content || '').trim();
  if (!trimmed) {
    throw new Error('Enter a UPI address, payment link, or upload a payment receipt.');
  }

  const signals = [];
  const technicalDetails = {};

  if (/^upi:\/\//i.test(trimmed)) {
    // UPI URI mode
    const uriResult = validateUpiUri(trimmed);
    if (!uriResult.valid) {
      throw new Error(uriResult.error);
    }

    technicalDetails['Payment Scheme'] = 'UPI URI';
    technicalDetails['Payee Address'] = uriResult.details.payeeVpa;
    technicalDetails['Payee Name'] = uriResult.details.payeeName;
    technicalDetails['Amount'] = uriResult.details.amount;
    technicalDetails['Currency'] = uriResult.details.currency;
    if (uriResult.details.note !== 'None') technicalDetails['Note'] = uriResult.details.note;

    if (uriResult.isSuspicious) {
      const item = INDICATOR_CATALOGUE.REFUND_SUPPORT_PAYEE;
      signals.push({
        code: 'REFUND_SUPPORT_PAYEE',
        title: item.name,
        description: item.description,
        severity: item.defaultSeverity,
        evidence: uriResult.details.payeeVpa
      });
    }

    // Informational notice
    const info = INDICATOR_CATALOGUE.PAYMENT_UNVERIFIED_FORMAT;
    signals.push({
      code: 'PAYMENT_UNVERIFIED_FORMAT',
      title: info.name,
      description: info.description,
      severity: info.defaultSeverity,
      evidence: uriResult.details.payeeVpa
    });
  } else {
    // UPI VPA mode
    const vpaResult = validateUpiVpa(trimmed);
    if (!vpaResult.valid) {
      throw new Error(vpaResult.error);
    }

    technicalDetails['UPI address'] = vpaResult.vpa;
    technicalDetails['Bank Handle'] = `@${vpaResult.handle}`;

    if (vpaResult.isSuspicious) {
      const item = INDICATOR_CATALOGUE.REFUND_SUPPORT_PAYEE;
      signals.push({
        code: 'REFUND_SUPPORT_PAYEE',
        title: item.name,
        description: item.description,
        severity: item.defaultSeverity,
        evidence: vpaResult.vpa
      });
    }

    // Informational note
    const info = INDICATOR_CATALOGUE.PAYMENT_UNVERIFIED_FORMAT;
    signals.push({
      code: 'PAYMENT_UNVERIFIED_FORMAT',
      title: info.name,
      description: info.description,
      severity: info.defaultSeverity,
      evidence: vpaResult.vpa
    });
  }

  const rubric = computeRubricScore(signals);

  return {
    scanType: 'PAYMENT',
    riskScore: rubric.riskScore,
    scoreMax: rubric.scoreMax,
    scoringVersion: rubric.scoringVersion,
    riskLevel: rubric.riskLevel,
    scoreLabel: rubric.scoreLabel,
    scoreReason: rubric.scoreReason,
    signals,
    technicalDetails,
    explanation: rubric.riskScore > 0
      ? `Payee handle contains suspicious keywords. ${rubric.scoreReason}`
      : 'Structurally valid payment format. Format validity does not independently verify payee identity, registration, or legitimacy.',
    recommendations: rubric.riskScore > 0
      ? [
          'Verify the recipient name shown in your official UPI app before approving any payment.',
          'Never enter your UPI PIN to receive money or refunds.'
        ]
      : [
          'Check the verified merchant name displayed in your payment app before entering your PIN.',
          'Remember: entering your UPI PIN always debits money from your account.'
        ],
    analysisEngine: 'Local rule assessment',
    assessed: true
  };
}
