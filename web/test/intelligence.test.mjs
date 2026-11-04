process.env.NODE_ENV = 'test';
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  normalizeThreatKey,
  sha256,
  lookupThreat,
  buildThreatAssessment,
  registerThreatRecord
} from '../services/intelligence.service.mjs';
import {
  validateThreatRecord,
  sanitizeThreatRecord,
  THREAT_CATEGORIES,
  THREAT_TYPES
} from '../db/threat.schema.mjs';
import {
  isMongoConnected,
  getDb,
  getThreatCollection,
  getMongoHealth,
  connectMongo,
  closeMongo
} from '../db/mongo.mjs';

const { server } = await import('../server.mjs');

test('Intelligence Service: Normalization for PAYMENT handles and UPI links', () => {
  // Uppercase VPA with whitespace
  const res1 = normalizeThreatKey('PAYMENT', '  Scammer99@OkHdfcBank  ');
  assert.equal(res1.primaryKey, 'scammer99@okhdfcbank');
  assert.equal(res1.routedType, 'PAYMENT');

  // Full UPI URI with pa parameter
  const res2 = normalizeThreatKey('PAYMENT', 'upi://pay?pa=FraudMerchant@YBL&pn=FakeElectricity&am=1500');
  assert.equal(res2.primaryKey, 'fraudmerchant@ybl');
  assert.ok(res2.alternateKeys.some(k => k.includes('fraudmerchant@ybl')));
  assert.equal(res2.routedType, 'PAYMENT');
});

test('Intelligence Service: Normalization for URL hostnames and canonical links', () => {
  // Subdomain and path
  const res1 = normalizeThreatKey('URL', 'https://WWW.Phishing-Bank-Login.com/verify?token=123');
  assert.equal(res1.primaryKey, 'phishing-bank-login.com');
  assert.ok(res1.alternateKeys.includes('https://phishing-bank-login.com/verify'));

  // Hostname without scheme
  const res2 = normalizeThreatKey('URL', 'bad-domain.xyz');
  assert.equal(res2.primaryKey, 'bad-domain.xyz');
});

test('Intelligence Service: Normalization for MESSAGE hashes and embedded links', () => {
  const sampleMessage = 'Dear customer, your electricity will be disconnected tonight. Pay immediately at https://fake-power-bill.top or UPI power@paytm';
  const res = normalizeThreatKey('MESSAGE', sampleMessage);

  assert.ok(res.primaryKey.startsWith('sha256:'));
  assert.ok(res.alternateKeys.includes('domain:fake-power-bill.top'));
  assert.ok(res.alternateKeys.includes('upi:power@paytm'));
  assert.equal(res.routedType, 'MESSAGE');
});

test('Intelligence Service: Normalization for QR_CODE payloads', () => {
  // QR containing UPI payment URI
  const upiQr = normalizeThreatKey('QR_CODE', 'upi://pay?pa=quickpay@sbi&pn=Store');
  assert.equal(upiQr.primaryKey, 'quickpay@sbi');

  // QR containing phishing URL
  const urlQr = normalizeThreatKey('QR_CODE', 'https://malicious-qr-redirect.net/pay');
  assert.equal(urlQr.primaryKey, 'malicious-qr-redirect.net');

  // Plain text QR
  const textQr = normalizeThreatKey('QR_CODE', 'Raw text payload without standard URI');
  assert.equal(textQr.primaryKey, 'Raw text payload without standard URI');
  assert.ok(textQr.alternateKeys[0].startsWith('sha256:'));
});

test('Threat Schema: Validation rejects malformed records', () => {
  // Missing key
  const invalid1 = validateThreatRecord({
    type: 'PAYMENT',
    riskScore: 5,
    category: 'UPI_FRAUD',
    title: 'Test',
    description: 'Test'
  });
  assert.equal(invalid1.valid, false);
  assert.ok(invalid1.errors.some(e => e.includes('Key is required')));

  // Invalid type
  const invalid2 = validateThreatRecord({
    type: 'UNSUPPORTED_TYPE',
    key: 'test',
    riskScore: 5,
    category: 'UPI_FRAUD',
    title: 'Test',
    description: 'Test'
  });
  assert.equal(invalid2.valid, false);

  // Out of range score
  const invalid3 = validateThreatRecord({
    type: 'URL',
    key: 'bad.com',
    riskScore: 10,
    category: 'PHISHING_DOMAIN',
    title: 'Test',
    description: 'Test'
  });
  assert.equal(invalid3.valid, false);
  assert.ok(invalid3.errors.some(e => e.includes('riskScore must be a number between 0 and 5')));
});

test('Threat Schema: Sanitization provides complete defaults', () => {
  const sanitized = sanitizeThreatRecord({
    type: 'payment',
    key: '  fraud@okhdfcbank  ',
    riskScore: 5,
    category: THREAT_CATEGORIES.UPI_FRAUD,
    title: 'Electricity Scam Payee',
    description: 'Targeted fake electricity bill collect requests in Mumbai.'
  });

  assert.equal(sanitized.type, 'PAYMENT');
  assert.equal(sanitized.key, 'fraud@okhdfcbank');
  assert.equal(sanitized.riskScore, 5);
  assert.equal(sanitized.riskLevel, 'HIGH_RISK');
  assert.equal(sanitized.status, 'ACTIVE');
  assert.equal(sanitized.verified, true);
  assert.ok(sanitized.createdAt instanceof Date);
});

test('Fail-Open Architecture: MongoDB offline behavior', async () => {
  // Ensure disconnected
  await closeMongo();
  assert.equal(isMongoConnected(), false);
  assert.equal(getDb(), null);
  assert.equal(getThreatCollection(), null);

  const health = getMongoHealth();
  assert.equal(health.connected, false);

  // lookupThreat must NOT throw, must fail open cleanly
  const lookup = await lookupThreat('PAYMENT', 'somebody@bank');
  assert.equal(lookup.matched, false);
  assert.equal(lookup.threat, null);
  assert.equal(lookup.source, 'database_offline');

  // Attempting to connect with nonexistent / invalid host must return null and fail open
  const failedConnect = await connectMongo('mongodb://127.0.0.1:27099/unreachable', {
    serverSelectionTimeoutMS: 200,
    connectTimeoutMS: 200
  });
  assert.equal(failedConnect, null);
  assert.equal(isMongoConnected(), false);
});

test('Assessment Construction: Verified threat assessment satisfies rubric schema', () => {
  const mockThreat = {
    type: 'PAYMENT',
    key: 'scammer@okaxis',
    riskScore: 5,
    riskLevel: 'HIGH_RISK',
    category: 'UPI_FRAUD',
    title: 'Fake Job Deposit Collector',
    description: 'Reported in advance fee part-time job task fraud.',
    source: 'verified_cybercrime_report',
    tags: ['part-time-job', 'telegram-task-scam']
  };

  const assessment = buildThreatAssessment(mockThreat, 'PAYMENT', 'scammer@okaxis');

  assert.equal(assessment.scanType, 'PAYMENT');
  assert.equal(assessment.riskScore, 5);
  assert.equal(assessment.scoreMax, 5);
  assert.equal(assessment.scoringVersion, 'rubric-v1');
  assert.equal(assessment.riskLevel, 'HIGH_RISK');
  assert.equal(assessment.analysisEngine, 'ScamShield Intelligence Database');
  assert.equal(assessment.assessed, true);
  assert.equal(assessment.signals.length, 1);
  assert.equal(assessment.signals[0].code, 'KNOWN_SCAM_DATABASE_MATCH');
  assert.equal(assessment.signals[0].severity, 'CRITICAL');
  assert.equal(assessment.technicalDetails['Intelligence Match'], 'Confirmed Active Threat');
});

test('HTTP API: /api/status exposes databaseOnline flag and handles requests when offline', async () => {
  const req = new Request('http://localhost/api/status', { method: 'GET' });
  const socket = { remoteAddress: '127.0.0.1' };

  await new Promise((resolve, reject) => {
    const res = {
      writeHead: (status, headers) => {
        assert.equal(status, 200);
      },
      setHeader: () => { },
      end: payloadStr => {
        try {
          const body = JSON.parse(payloadStr);
          assert.equal(body.backendOnline, true);
          assert.equal(body.databaseOnline, false);
          assert.equal(body.localScanningAvailable, true);
          resolve();
        } catch (e) {
          reject(e);
        }
      }
    };
    server.emit('request', {
      method: 'GET',
      url: '/api/status',
      headers: { host: 'localhost' },
      socket
    }, res);
  });
});

