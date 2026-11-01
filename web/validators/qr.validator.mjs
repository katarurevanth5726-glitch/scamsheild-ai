/**
 * ScamShield AI - QR Code Validator and Payload Classifier
 * Module 5: QR Code Scanner
 */

import { validateUrl } from './url.validator.mjs';
import { validateUpiUri, validateUpiVpa } from './upi.validator.mjs';

export const QR_PAYLOAD_TYPES = {
  URL: 'URL',
  UPI_URI: 'UPI_URI',
  UPI_VPA: 'UPI_VPA',
  CONTACT: 'CONTACT',
  PLAIN_TEXT: 'PLAIN_TEXT',
  UNSUPPORTED: 'UNSUPPORTED'
};

/**
 * Classifies the decoded QR code payload string into structured types.
 * @param {string} payload
 * @returns {{ type: string, description: string, isValid: boolean, routedType: string, sanitizedPayload: string, error?: string }}
 */
export function classifyQrPayload(payload) {
  if (payload === undefined || payload === null || typeof payload !== 'string') {
    return {
      type: QR_PAYLOAD_TYPES.UNSUPPORTED,
      description: 'Empty or invalid QR payload',
      isValid: false,
      routedType: 'UNKNOWN',
      sanitizedPayload: '',
      error: 'Invalid QR payload string.'
    };
  }

  const sanitized = payload.replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, '');
  const trimmed = sanitized.trim();
  if (!trimmed) {
    return {
      type: QR_PAYLOAD_TYPES.UNSUPPORTED,
      description: 'Empty QR code payload',
      isValid: false,
      routedType: 'UNKNOWN',
      sanitizedPayload: '',
      error: 'The scanned QR code is empty or contains only non-printable characters.'
    };
  }

  // Reject dangerous script schemes
  if (/^(?:javascript|data|file|vbscript|blob):/i.test(trimmed)) {
    return {
      type: QR_PAYLOAD_TYPES.UNSUPPORTED,
      description: 'Dangerous URI Scheme',
      isValid: false,
      routedType: 'UNKNOWN',
      sanitizedPayload: trimmed.slice(0, 100),
      error: 'Dangerous URI scheme detected in QR payload. For security reasons, script, data, and local file URIs are blocked.'
    };
  }

  // 1. UPI Payment URI: upi://pay?...
  if (/^upi:\/\//i.test(trimmed)) {
    const upiValidation = validateUpiUri(trimmed);
    return {
      type: QR_PAYLOAD_TYPES.UPI_URI,
      description: 'UPI Payment Link',
      isValid: upiValidation.valid,
      routedType: 'PAYMENT',
      sanitizedPayload: trimmed,
      details: upiValidation.details,
      error: upiValidation.error
    };
  }

  // 1b. Direct phone or SMS trigger (e.g. tel:+91... or smsto:...)
  if (/^(?:tel|sms|smsto):/i.test(trimmed)) {
    return {
      type: 'COMMUNICATION',
      description: 'Telephone / SMS Action',
      isValid: true,
      routedType: 'MESSAGE',
      sanitizedPayload: trimmed,
      details: { action: trimmed.split(':')[0].toLowerCase() }
    };
  }

  // 2. Direct UPI VPA: user@bank
  if (/^[a-zA-Z0-9.\-_]+@[a-zA-Z0-9.\-_]+$/.test(trimmed)) {
    const vpaValidation = validateUpiVpa(trimmed);
    return {
      type: QR_PAYLOAD_TYPES.UPI_VPA,
      description: 'UPI Direct Payee Address',
      isValid: vpaValidation.valid,
      routedType: 'PAYMENT',
      sanitizedPayload: trimmed,
      details: { vpa: trimmed },
      error: vpaValidation.error
    };
  }

  // 3. Website URL: http:// or https://
  if (/^https?:\/\//i.test(trimmed)) {
    const urlValidation = validateUrl(trimmed);
    return {
      type: QR_PAYLOAD_TYPES.URL,
      description: 'Website Destination Link',
      isValid: urlValidation.valid,
      routedType: 'URL',
      sanitizedPayload: trimmed,
      details: urlValidation.details,
      indicators: urlValidation.indicators,
      error: urlValidation.error
    };
  }

  // 4. Contact / vCard
  if (/^BEGIN:VCARD/i.test(trimmed) || /MECARD:/i.test(trimmed)) {
    return {
      type: QR_PAYLOAD_TYPES.CONTACT,
      description: 'Contact Information (vCard)',
      isValid: true,
      routedType: 'MESSAGE',
      sanitizedPayload: trimmed,
      details: { format: 'vCard' }
    };
  }

  // 5. Plain Text
  return {
    type: QR_PAYLOAD_TYPES.PLAIN_TEXT,
    description: 'Plain Text Message',
    isValid: true,
    routedType: 'MESSAGE',
    sanitizedPayload: trimmed,
    details: { length: trimmed.length }
  };
}
