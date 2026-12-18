import test from 'node:test';
import assert from 'node:assert/strict';

import {
  validateUpiVpa,
  validateUpiUri
} from '../validators/upi.validator.mjs';

import {
  validateUrl,
  checkIpSsrf,
  resolveAndCheckDnsSsrf
} from '../validators/url.validator.mjs';

import {
  validateMessage,
  extractSuspiciousPhrases
} from '../validators/message.validator.mjs';

import {
  validateImageSignature,
  validateImageBase64
} from '../validators/image.validator.mjs';

import {
  classifyQrPayload
} from '../validators/qr.validator.mjs';

import { assessUpiPayment } from '../services/upi.service.mjs';
import { assessUrl } from '../services/url.service.mjs';
import { assessMessage } from '../services/message.service.mjs';
import { assessQrCode } from '../services/qr.service.mjs';

// Image Headers for Testing
const PNG_BUFFER = Buffer.from([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D]);
const JPEG_BUFFER = Buffer.from([0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46, 0x49, 0x46, 0x00, 0x01]);
const WEBP_BUFFER = Buffer.concat([
  Buffer.from('RIFF'),
  Buffer.from([0x24, 0x00, 0x00, 0x00]),
  Buffer.from('WEBPVP8 ')
]);
const PDF_BUFFER = Buffer.from('%PDF-1.4 sample content not allowed in images');
const CORRUPTED_BUFFER = Buffer.from([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C]);

// ==========================================
// 1. UPI TESTS
// ==========================================
test('UPI Validator: Valid VPAs accepted', () => {
  const validVpas = ['fazil@okaxis', 'merchant@paytm', 'user@ibl', 'john.doe@okhdfcbank', 'shop-123@icici'];
  for (const vpa of validVpas) {
    const res = validateUpiVpa(vpa);
    assert.equal(res.valid, true, `Expected ${vpa} to be valid`);
    assert.ok(res.handle, 'Should extract bank handle');
    assert.ok(res.localPart, 'Should extract username/local part');
    assert.match(res.notice, /does not claim this UPI ID is registered/i, 'Should not claim registration');
  }
});

test('UPI Validator: Invalid VPAs rejected', () => {
  const invalidVpas = ['', '   ', 'notanemail', 'user@', '@bank', 'user @bank', 'user@bank@extra', 'https://paytm.com'];
  for (const vpa of invalidVpas) {
    const res = validateUpiVpa(vpa);
    assert.equal(res.valid, false, `Expected ${vpa} to be rejected`);
    assert.ok(res.error, 'Should provide rejection error message');
  }
});

test('UPI Validator: Valid UPI payment URI parsed and accepted', () => {
  const validUri = 'upi://pay?pa=merchant@bank&pn=Merchant%20Store&am=150.00&cu=INR&tn=Order%20Payment';
  const res = validateUpiUri(validUri);
  assert.equal(res.valid, true);
  assert.equal(res.details.payeeVpa, 'merchant@bank');
  assert.equal(res.details.payeeName, 'Merchant Store');
  assert.equal(res.details.amount, '₹150');
  assert.equal(res.details.currency, 'INR');
});

test('UPI Validator: Invalid UPI payment URIs rejected', () => {
  const invalidUris = [
    'https://example.com/pay',
    'upi://invalidaction?pa=user@bank',
    'upi://pay?pn=NoPayee', // missing pa
    'upi://pay?pa=invalid-vpa', // malformed pa
    'upi://pay?pa=user@bank&cu=EUR', // non-INR currency
    'not a uri'
  ];
  for (const uri of invalidUris) {
    const res = validateUpiUri(uri);
    assert.equal(res.valid, false, `Expected ${uri} to be invalid`);
    assert.ok(res.error);
  }
});

test('UPI Validator: Ordinary HTTP/HTTPS URLs rejected in UPI modes', () => {
  assert.equal(validateUpiVpa('https://google.com').valid, false);
  assert.equal(validateUpiUri('https://google.com').valid, false);
  assert.equal(validateUpiVpa('http://upi.org').valid, false);
});

test('UPI Service: Local deterministic assessment of VPA and URI', () => {
  const vpaResult = assessUpiPayment('merchant@paytm');
  assert.equal(vpaResult.scanType, 'PAYMENT');
  assert.ok(vpaResult.technicalDetails);
  assert.equal(vpaResult.technicalDetails['Bank Handle'], '@paytm');

  const uriResult = assessUpiPayment('upi://pay?pa=target@okhdfcbank&pn=BillDesk&am=5000&cu=INR');
  assert.equal(uriResult.scanType, 'PAYMENT');
  assert.equal(uriResult.technicalDetails['Currency'], 'INR');
  assert.equal(uriResult.technicalDetails['Amount'], '₹5000');
});

// ==========================================
// 2. URL TESTS & SSRF PROTECTIONS
// ==========================================
test('URL Validator: Valid HTTPS and HTTP URLs accepted', () => {
  const validUrls = [
    'https://google.com',
    'https://example.com/login',
    'http://example.org',
    'https://sub.domain.co.in/path?query=val#hash'
  ];
  for (const u of validUrls) {
    const res = validateUrl(u);
    assert.equal(res.valid, true, `Expected ${u} to be valid`);
    assert.ok(res.details.hostname);
    assert.ok(res.details.protocol);
  }
});

test('URL Validator: Invalid hostnames, schemes, and formats rejected', () => {
  const invalid = [
    '',
    '   ',
    'not_a_url',
    'http://',
    'https://',
    'javascript:alert(1)',
    'data:text/html,<html>',
    'file:///C:/Windows/System32',
    'user@okaxis', // UPI ID
    'upi://pay?pa=test@bank', // UPI URI
    'Please click here to win 100000 cash' // SMS text
  ];
  for (const item of invalid) {
    const res = validateUrl(item);
    assert.equal(res.valid, false, `Expected ${item} to be rejected`);
    assert.ok(res.error);
  }
});

test('URL Security: SSRF Protection blocks loopback, private IPs, and cloud metadata', () => {
  const dangerousUrls = [
    'http://127.0.0.1/admin',
    'http://localhost:8080',
    'http://[::1]/secret',
    'http://10.0.0.5/internal',
    'http://192.168.1.1/router',
    'http://172.16.5.10/api',
    'http://169.254.169.254/latest/meta-data/',
    'http://metadata.google.internal/computeMetadata'
  ];

  for (const u of dangerousUrls) {
    const res = validateUrl(u);
    assert.equal(res.valid, false, `Expected ${u} to be blocked by SSRF filter`);
    assert.match(res.error, /restricted|blocked/i);
  }

  // Pure IP checker
  assert.equal(checkIpSsrf('127.0.0.1').isBlocked, true);
  assert.equal(checkIpSsrf('10.1.2.3').isBlocked, true);
  assert.equal(checkIpSsrf('192.168.0.1').isBlocked, true);
  assert.equal(checkIpSsrf('172.20.0.1').isBlocked, true);
  assert.equal(checkIpSsrf('169.254.169.254').isBlocked, true);
  assert.equal(checkIpSsrf('8.8.8.8').isBlocked, false);
});

test('URL Service: Analyzes indicators and generates explainable assessment', () => {
  const res = assessUrl('https://secure-login-bank-verification.com/login?token=xyz');
  assert.equal(res.scanType, 'URL');
  assert.ok(res.technicalDetails);
  assert.ok(res.signals.some(s => s.code === 'SENSITIVE_ACTION_DOMAIN'));
});

// ==========================================
// 3. SMS & MESSAGE TESTS
// ==========================================
test('SMS Validator: Valid message accepted, empty or whitespace rejected', () => {
  const valid = validateMessage('Dear customer, your bank account will be blocked today. Click here to verify.');
  assert.equal(valid.valid, true);
  assert.ok(valid.wordCount > 5);

  assert.equal(validateMessage('').valid, false);
  assert.equal(validateMessage('    \n\t  ').valid, false);
});

test('SMS Validator: Excessively long message rejected gracefully', () => {
  const hugeText = 'A'.repeat(16000);
  const res = validateMessage(hugeText);
  assert.equal(res.valid, false);
  assert.match(res.error, /too long/i);
});

test('SMS Service: Analyzes OTP theft, bank alerts, and highlights phrases', () => {
  const msg = 'URGENT: State Bank Notice. Share your 6-digit OTP to unblock your account immediately.';
  const phrases = extractSuspiciousPhrases(msg);
  assert.ok(phrases.length > 0);

  const res = assessMessage(msg, 'SENDER-SBI');
  assert.equal(res.scanType, 'MESSAGE');
  assert.equal(res.riskLevel, 'HIGH_RISK');
  assert.ok(res.highlightedPhrases.length > 0);
  assert.ok(res.signals.some(s => s.code === 'CREDENTIAL_DISCLOSURE_REQUEST'));
});

// ==========================================
// 4. SCREENSHOT & IMAGE TESTS
// ==========================================
test('Image Validator: Magic signature validation for PNG, JPEG, WebP', () => {
  assert.equal(validateImageSignature(PNG_BUFFER).valid, true);
  assert.equal(validateImageSignature(PNG_BUFFER).mime, 'image/png');

  assert.equal(validateImageSignature(JPEG_BUFFER).valid, true);
  assert.equal(validateImageSignature(JPEG_BUFFER).mime, 'image/jpeg');

  assert.equal(validateImageSignature(WEBP_BUFFER).valid, true);
  assert.equal(validateImageSignature(WEBP_BUFFER).mime, 'image/webp');
});

test('Image Validator: Unsupported formats and corruption rejected', () => {
  const pdfRes = validateImageSignature(PDF_BUFFER);
  assert.equal(pdfRes.valid, false);
  assert.match(pdfRes.error, /PDF documents are not supported/i);

  const corruptedRes = validateImageSignature(CORRUPTED_BUFFER);
  assert.equal(corruptedRes.valid, false);
  assert.match(corruptedRes.error, /Unsupported or corrupted/i);

  const oversized = Buffer.alloc(5_500_000);
  const overRes = validateImageSignature(oversized);
  assert.equal(overRes.valid, false);
  assert.match(overRes.error, /exceeds maximum limit of 5 MB/i);
});

test('Image Base64 Validator: Validates data URI and base64 payloads', () => {
  const validPngBase64 = `data:image/png;base64,${PNG_BUFFER.toString('base64')}`;
  const res = validateImageBase64(validPngBase64);
  assert.equal(res.valid, true);
  assert.equal(res.mime, 'image/png');

  const invalidMime = `data:application/pdf;base64,${PDF_BUFFER.toString('base64')}`;
  assert.equal(validateImageBase64(invalidMime).valid, false);
});

// ==========================================
// 5. QR CODE PAYLOAD TESTS
// ==========================================
test('QR Payload Classifier: Correctly identifies URL, UPI_URI, UPI_VPA, CONTACT, and PLAIN_TEXT', () => {
  const urlClass = classifyQrPayload('https://scamshield.gov.in/verify');
  assert.equal(urlClass.type, 'URL');
  assert.equal(urlClass.isValid, true);

  const upiUriClass = classifyQrPayload('upi://pay?pa=merchant@bank&pn=Shop&am=50&cu=INR');
  assert.equal(upiUriClass.type, 'UPI_URI');
  assert.equal(upiUriClass.isValid, true);

  const upiVpaClass = classifyQrPayload('user@okaxis');
  assert.equal(upiVpaClass.type, 'UPI_VPA');
  assert.equal(upiVpaClass.isValid, true);

  const vcardClass = classifyQrPayload('BEGIN:VCARD\nVERSION:3.0\nFN:John Doe\nTEL:+919876543210\nEND:VCARD');
  assert.equal(vcardClass.type, 'CONTACT');

  const textClass = classifyQrPayload('Wi-Fi Password is Secret123');
  assert.equal(textClass.type, 'PLAIN_TEXT');
});

test('QR Service: Preserves QR_CODE scanType while evaluating target payload', () => {
  const urlQrResult = assessQrCode('https://suspicious-bank-login.xyz/auth');
  assert.equal(urlQrResult.scanType, 'QR_CODE');
  assert.ok(urlQrResult.technicalDetails);
  assert.equal(urlQrResult.technicalDetails['Decoded Format'], 'URL');

  const upiQrResult = assessQrCode('upi://pay?pa=frauder@badbank&am=10000&cu=INR');
  assert.equal(upiQrResult.scanType, 'QR_CODE');
  assert.equal(upiQrResult.technicalDetails['Decoded Format'], 'UPI_URI');
});

// ==========================================
// 6. PRODUCTION-READINESS AUDIT EDGE CASES
// ==========================================
test('UPI Validator: Edge case punctuation and consecutive dots rejected in VPA', () => {
  const edgeCases = [
    '.user@okaxis',
    '-user@okaxis',
    'user.@okaxis',
    'user_@okaxis',
    'user..name@okaxis',
    'user@.okaxis',
    'user@okaxis.',
    'user@ok..axis'
  ];
  for (const vpa of edgeCases) {
    const res = validateUpiVpa(vpa);
    assert.equal(res.valid, false, `Expected edge case ${vpa} to be rejected`);
    assert.match(res.error, /punctuation|dots/i);
  }
});

test('UPI Validator: Strict currency decimal and upper limit enforcement in URI', () => {
  // Invalid formats (fractions of a paisa, hex, exponential, negative)
  const invalidAmounts = [
    'upi://pay?pa=merchant@bank&am=10.555',
    'upi://pay?pa=merchant@bank&am=1e6',
    'upi://pay?pa=merchant@bank&am=-50',
    'upi://pay?pa=merchant@bank&am=0x10',
    'upi://pay?pa=merchant@bank&am=2000000' // Exceeds 10 Lakh limit
  ];
  for (const uri of invalidAmounts) {
    const res = validateUpiUri(uri);
    assert.equal(res.valid, false, `Expected ${uri} to be rejected`);
    assert.match(res.error, /amount/i);
  }

  // Valid standard amounts
  assert.equal(validateUpiUri('upi://pay?pa=merchant@bank&am=150.00').valid, true);
  assert.equal(validateUpiUri('upi://pay?pa=merchant@bank&am=50').valid, true);
  assert.equal(validateUpiUri('upi://pay?pa=merchant@bank&am=0.50').valid, true);
});

test('URL Security: IPv4-mapped IPv6 and DNS rebinding wildcard domains blocked', () => {
  // IPv4-mapped IPv6 in hex and dotted forms
  assert.equal(checkIpSsrf('::ffff:7f00:1').isBlocked, true); // 127.0.0.1
  assert.equal(checkIpSsrf('::ffff:a9fe:a9fe').isBlocked, true); // 169.254.169.254
  assert.equal(checkIpSsrf('::ffff:127.0.0.1').isBlocked, true);
  assert.equal(checkIpSsrf('::ffff:10.0.0.1').isBlocked, true);
  assert.equal(checkIpSsrf('::').isBlocked, true); // Unspecified address

  // Full URL checks with IPv4-mapped IPv6 hostnames
  assert.equal(validateUrl('http://[::ffff:7f00:1]/admin').valid, false);
  assert.equal(validateUrl('http://[::ffff:a9fe:a9fe]/metadata').valid, false);

  // DNS rebinding domains
  assert.equal(validateUrl('http://127.0.0.1.nip.io/admin').valid, false);
  assert.equal(validateUrl('http://customer.sslip.io/').valid, false);
  assert.equal(validateUrl('http://localtest.me:8080/').valid, false);
  assert.equal(validateUrl('http://app.internal/status').valid, false);
});

test('QR Payload Classifier: Malformed control characters and dangerous schemes rejected', () => {
  // Control characters & null bytes stripped
  const nullByteText = 'Safe text\x00\x01\x02';
  const cleanRes = classifyQrPayload(nullByteText);
  assert.equal(cleanRes.sanitizedPayload, 'Safe text');

  // Dangerous script/executable schemes blocked
  const dangerous = [
    'javascript:alert(document.domain)',
    'data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==',
    'file:///C:/Windows/win.ini',
    'blob:https://example.com/uuid'
  ];
  for (const d of dangerous) {
    const res = classifyQrPayload(d);
    assert.equal(res.isValid, false, `Expected ${d} to be rejected as dangerous scheme`);
    assert.match(res.error, /dangerous/i);
  }

  // Communication triggers recognized
  const phoneRes = classifyQrPayload('tel:+919876543210');
  assert.equal(phoneRes.type, 'COMMUNICATION');
  assert.equal(phoneRes.isValid, true);

  const smsRes = classifyQrPayload('smsto:+919876543210:Need help');
  assert.equal(smsRes.type, 'COMMUNICATION');
  assert.equal(smsRes.isValid, true);
});

test('URL Security: Arbitrary domain DNS resolution and rebinding verification', async () => {
  const localRes = await resolveAndCheckDnsSsrf('localhost');
  assert.equal(localRes.isBlocked, true);
  assert.match(localRes.reason, /blocked|loopback/i);

  const blockedHost = await resolveAndCheckDnsSsrf('127.0.0.1');
  assert.equal(blockedHost.isBlocked, true);

  const nonExistent = await resolveAndCheckDnsSsrf('non-existent-domain-xyz-12345.org');
  assert.equal(nonExistent.isBlocked, true);
});

