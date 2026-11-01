/**
 * ScamShield AI - UPI & Payment Validator
 * Module 1: UPI ID (VPA), UPI Payment Links & Receipts
 */

// UPI VPA Regex: [2-256 alphanumeric/dot/hyphen/underscore]@[alphanumeric/dot/hyphen 2-64]
export const UPI_VPA_REGEX = /^[a-zA-Z0-9.\-_]{2,256}@[a-zA-Z0-9.\-_]{2,64}$/;

// Known bank and PSP handles in India for handle suggestions and validation
export const COMMON_UPI_HANDLES = [
  'okaxis', 'okhdfcbank', 'okicici', 'oksbi',
  'paytm', 'ybl', 'ibl', 'axl', 'barodampay',
  'upi', 'apl', 'rapl', 'postbank', 'fbl', 'idfcbank'
];

const SUSPICIOUS_PAYEE_WORDS = [
  'refund', 'support', 'helpdesk', 'lottery', 'reward',
  'cashback', 'prize', 'winner', 'gift', 'claim'
];

/**
 * Validates a UPI Virtual Payment Address (VPA).
 * @param {string} rawInput
 * @returns {{ valid: boolean, error?: string, vpa?: string, handle?: string, localPart?: string, isSuspicious?: boolean, notice?: string }}
 */
export function validateUpiVpa(rawInput) {
  if (rawInput === undefined || rawInput === null) {
    return { valid: false, error: 'Enter a UPI ID (e.g., merchant@bank).' };
  }

  if (typeof rawInput !== 'string') {
    return { valid: false, error: 'UPI ID must be a string.' };
  }

  const trimmed = rawInput.trim();
  if (!trimmed) {
    return { valid: false, error: 'Enter a UPI ID (e.g., merchant@bank).' };
  }

  // Reject URLs
  if (/^https?:\/\//i.test(trimmed) || trimmed.startsWith('www.')) {
    return { valid: false, error: 'This is a website URL, not a UPI ID. Use the URL & Link Analyzer for web links.' };
  }

  // Reject UPI URIs
  if (/^upi:\/\//i.test(trimmed)) {
    return { valid: false, error: 'This is a UPI payment link, not a standalone UPI ID. Please switch to the "UPI Payment Link" tab.' };
  }

  // Reject random sentence text
  if (trimmed.includes(' ') && !trimmed.includes('@')) {
    return { valid: false, error: 'Random text is not a UPI ID. A valid UPI ID follows the format username@bank (e.g., user@okhdfcbank).' };
  }

  // Check structure
  if (!trimmed.includes('@')) {
    return { valid: false, error: 'Invalid UPI format. A UPI ID must contain an @ symbol followed by the bank handle (e.g., username@okhdfcbank).' };
  }

  const parts = trimmed.split('@');
  if (parts.length !== 2) {
    return { valid: false, error: 'Invalid UPI ID format. It must contain exactly one @ symbol.' };
  }

  const [localPart, handle] = parts;
  if (!localPart || localPart.length < 2) {
    return { valid: false, error: 'The username part of the UPI ID is too short (minimum 2 characters).' };
  }
  if (!handle || handle.length < 2) {
    return { valid: false, error: 'The bank handle part of the UPI ID is too short (minimum 2 characters).' };
  }

  if (!UPI_VPA_REGEX.test(trimmed)) {
    return { valid: false, error: 'UPI ID contains invalid characters. Use only letters, numbers, dots, hyphens, and underscores.' };
  }

  // Reject leading/trailing punctuation or consecutive dots in local identifier or handle
  if (/^[._-]|[._-]$/.test(localPart) || /\.\./.test(localPart)) {
    return { valid: false, error: 'UPI ID username cannot start or end with punctuation or contain consecutive dots.' };
  }
  if (!/^[a-zA-Z0-9][a-zA-Z0-9.\-_]*[a-zA-Z0-9]$/.test(handle) || /\.\./.test(handle) || /^[._-]|[._-]$/.test(handle)) {
    return { valid: false, error: 'Bank handle cannot start or end with punctuation or contain consecutive dots.' };
  }

  // Check for suspicious wording in local identifier
  const isSuspicious = SUSPICIOUS_PAYEE_WORDS.some(w => localPart.toLowerCase().includes(w));

  return {
    valid: true,
    vpa: trimmed,
    localPart,
    handle,
    isSuspicious,
    notice: 'Format is structurally valid. ScamShield does not claim this UPI ID is registered or active without bank network verification.'
  };
}

/**
 * Validates a UPI Payment URI (upi://pay?...).
 * @param {string} rawInput
 * @returns {{ valid: boolean, error?: string, details?: Record<string, any>, isSuspicious?: boolean }}
 */
export function validateUpiUri(rawInput) {
  if (rawInput === undefined || rawInput === null) {
    return { valid: false, error: 'Enter a UPI payment link (e.g., upi://pay?pa=merchant@bank&pn=Merchant&am=100).' };
  }

  if (typeof rawInput !== 'string') {
    return { valid: false, error: 'UPI URI must be a string.' };
  }

  const trimmed = rawInput.trim();
  if (!trimmed) {
    return { valid: false, error: 'Enter a UPI payment link.' };
  }

  // Reject ordinary HTTP/HTTPS websites
  if (/^https?:\/\//i.test(trimmed)) {
    return { valid: false, error: 'This is a standard website link. Use the URL & Link Analyzer for web URLs.' };
  }

  if (!/^upi:\/\//i.test(trimmed)) {
    return { valid: false, error: 'UPI payment links must begin with upi://pay' };
  }

  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { valid: false, error: 'Malformed UPI link. Could not parse URI structure.' };
  }

  if (parsed.protocol !== 'upi:' || (parsed.hostname !== 'pay' && parsed.pathname !== '//pay' && parsed.pathname !== 'pay')) {
    return { valid: false, error: 'Invalid UPI scheme or host. Expected upi://pay?...' };
  }

  const pa = parsed.searchParams.get('pa');
  if (!pa) {
    return { valid: false, error: 'Missing required payee address (pa) in UPI link.' };
  }

  const vpaValidation = validateUpiVpa(pa);
  if (!vpaValidation.valid) {
    return { valid: false, error: `Invalid payee UPI ID in payment link: ${vpaValidation.error}` };
  }

  const pn = parsed.searchParams.get('pn') || '';
  const am = parsed.searchParams.get('am');
  const cu = parsed.searchParams.get('cu') || 'INR';
  const tn = parsed.searchParams.get('tn') || '';
  const mc = parsed.searchParams.get('mc') || '';
  const tr = parsed.searchParams.get('tr') || '';
  const tid = parsed.searchParams.get('tid') || '';

  // Validate amount if present
  let parsedAmount = null;
  if (am !== null && am !== '') {
    const amClean = am.trim();
    if (!/^\d+(?:\.\d{1,2})?$/.test(amClean)) {
      return { valid: false, error: 'Invalid payment amount in UPI link. Must be a valid numeric amount in rupees with up to 2 decimal places.' };
    }
    parsedAmount = Number(amClean);
    if (parsedAmount > 1000000) {
      return { valid: false, error: 'Payment amount exceeds standard UPI transaction limit of ₹10,00,000.' };
    }
  }

  // Validate currency
  if (cu && cu.toUpperCase() !== 'INR') {
    return { valid: false, error: `Unexpected currency '${cu}'. Standard UPI links use INR.` };
  }

  const isSuspicious = vpaValidation.isSuspicious ||
    SUSPICIOUS_PAYEE_WORDS.some(w => pn.toLowerCase().includes(w) || tn.toLowerCase().includes(w));

  return {
    valid: true,
    details: {
      rawUri: trimmed,
      payeeVpa: pa,
      payeeName: pn || 'Not specified',
      amount: parsedAmount !== null ? `₹${parsedAmount}` : 'User-entered (open amount)',
      currency: cu,
      note: tn || 'None',
      merchantCode: mc || 'None',
      transactionRef: tr || 'None',
      transactionId: tid || 'None'
    },
    isSuspicious
  };
}
