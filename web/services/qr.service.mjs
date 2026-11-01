/**
 * ScamShield AI - QR Code Security Service
 * Module 5 Service
 */

import { classifyQrPayload, QR_PAYLOAD_TYPES } from '../validators/qr.validator.mjs';
import { assessUrl } from './url.service.mjs';
import { assessUpiPayment } from './upi.service.mjs';
import { assessMessage } from './message.service.mjs';

/**
 * Assesses decoded QR code content.
 * Routes to URL, UPI, or Message assessment according to classified payload.
 * @param {string} payload
 * @returns {Record<string, any>}
 */
export function assessQrCode(payload) {
  const classification = classifyQrPayload(payload);
  if (!classification.isValid && classification.error) {
    throw new Error(classification.error);
  }

  let result;
  if (classification.type === QR_PAYLOAD_TYPES.URL) {
    result = assessUrl(classification.sanitizedPayload);
  } else if (classification.type === QR_PAYLOAD_TYPES.UPI_URI || classification.type === QR_PAYLOAD_TYPES.UPI_VPA) {
    result = assessUpiPayment(classification.sanitizedPayload);
  } else {
    result = assessMessage(classification.sanitizedPayload);
  }

  // Preserve scanType as QR_CODE
  return {
    ...result,
    scanType: 'QR_CODE',
    technicalDetails: {
      'Payload Classification': classification.description,
      'Decoded Format': classification.type,
      ...(result.technicalDetails || {})
    }
  };
}
