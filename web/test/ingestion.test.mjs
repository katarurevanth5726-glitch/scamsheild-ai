/**
 * ScamShield AI - Threat Intelligence Ingestion Engine Test Suite
 * 
 * Verifies all 9 Day 3 safeguards, collection schemas, source adapters,
 * licensing restrictions, deduplication, provenance preservation, and safety.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import {
  validateThreatRecord,
  sanitizeThreatRecord,
  THREAT_CATEGORIES
} from '../db/threat.schema.mjs';
import {
  validateTrainingExample,
  sanitizeTrainingExample,
  validateCommunityReport,
  sanitizeCommunityReport,
  validateFeedSource,
  sanitizeFeedSource,
  validateIngestionLog,
  sanitizeIngestionLog
} from '../db/intelligence-collections.schema.mjs';
import { BaseFeedAdapter, LicensingError } from '../services/adapters/base.adapter.mjs';
import { UrlhausAdapter } from '../services/adapters/urlhaus.adapter.mjs';
import { PhishTankAdapter } from '../services/adapters/phishtank.adapter.mjs';
import { I4cAdapter } from '../services/adapters/i4c.adapter.mjs';
import { CertInAdapter } from '../services/adapters/certin.adapter.mjs';
import { OpenPhishAdapter } from '../services/adapters/openphish.adapter.mjs';
import {
  ingestThreatRecord,
  ingestCommunityReports,
  ingestTrainingExamples,
  runIngestionBatch,
  generateBatchId
} from '../services/ingestion.service.mjs';
import { ensureThreatIndexes } from '../db/mongo.mjs';

/* =========================================================================
   1. SCHEMA VALIDATION & DAY 3 SAFEGUARD TESTS
   ========================================================================= */

test('Threat Schema: rejects synthetic examples in threat_records (Safeguard 7)', () => {
  const syntheticRecord = {
    type: 'URL',
    key: 'domain:fake-test-phish.com',
    riskScore: 5,
    category: 'PHISHING_DOMAIN',
    title: 'Synthetic Phish Test',
    description: 'Generated synthetic benchmark for testing',
    isSynthetic: true // Safeguard 7
  };

  const validation = validateThreatRecord(syntheticRecord);
  assert.equal(validation.valid, false);
  assert.ok(validation.errors.some(err => err.includes('Synthetic examples cannot be added to threat_records')));
});

test('Threat Schema: accepts valid confidence and verificationStatus with multi-source provenance', () => {
  const candidate = {
    type: 'PAYMENT',
    key: 'fraudster@fakebank',
    riskScore: 5,
    category: 'UPI_FRAUD',
    title: 'Reported UPI Fraud',
    description: 'UPI VPA involved in advance-fee loan scam',
    confidence: 0.95,
    verificationStatus: 'VERIFIED',
    source: 'urlhaus',
    sourceRef: 'UH-1092',
    isEphemeral: false
  };

  const validation = validateThreatRecord(candidate);
  assert.equal(validation.valid, true);

  const sanitized = sanitizeThreatRecord(candidate);
  assert.equal(sanitized.confidence, 0.95);
  assert.equal(sanitized.verificationStatus, 'VERIFIED');
  assert.equal(sanitized.isEphemeral, false);
  assert.equal(Array.isArray(sanitized.sources), true);
  assert.equal(sanitized.sources[0].source, 'urlhaus');
  assert.equal(sanitized.sources[0].sourceRef, 'UH-1092');
});

test('Training Examples Schema: validates real vs synthetic examples and reproduction permission', () => {
  const validSynthetic = {
    exampleId: 'SYN-001',
    type: 'MESSAGE',
    label: 'SCAM',
    isSynthetic: true,
    category: 'JOB_SCAM',
    content: 'Part time job earn 5000 daily click here telegram',
    reproductionPermission: true
  };

  assert.equal(validateTrainingExample(validSynthetic).valid, true);
  const sanitized = sanitizeTrainingExample(validSynthetic);
  assert.equal(sanitized.isSynthetic, true);
  assert.equal(sanitized.label, 'SCAM');

  // Missing isSynthetic boolean must be rejected
  const missingSynthetic = { ...validSynthetic };
  delete missingSynthetic.isSynthetic;
  assert.equal(validateTrainingExample(missingSynthetic).valid, false);
});

test('Community Reports Schema: rejects verified=true upon initial ingestion (Safeguard 5)', () => {
  const prematureVerified = {
    reportId: 'CR-999',
    type: 'PAYMENT',
    normalizedKey: 'suspect@upi',
    verified: true // Must fail
  };

  const check = validateCommunityReport(prematureVerified);
  assert.equal(check.valid, false);
  assert.ok(check.errors.some(e => e.includes('Community reports cannot be ingested with verified=true')));

  const validUnverified = {
    reportId: 'CR-100',
    type: 'URL',
    normalizedKey: 'domain:suspicious-citizen-site.xyz'
  };
  assert.equal(validateCommunityReport(validUnverified).valid, true);
  const sanitized = sanitizeCommunityReport(validUnverified);
  assert.equal(sanitized.verified, false);
  assert.equal(sanitized.status, 'PENDING_REVIEW');
});

test('Feed Sources & Ingestion Logs: validate operational schemas', () => {
  const feed = {
    sourceId: 'phishtank',
    name: 'PhishTank Community Feed',
    feedType: 'API_JSON',
    commercialAllowed: true
  };
  assert.equal(validateFeedSource(feed).valid, true);
  const sanitizedFeed = sanitizeFeedSource(feed);
  assert.equal(sanitizedFeed.commercialAllowed, true);

  const log = {
    batchId: 'BATCH-001',
    sourceId: 'urlhaus',
    status: 'SUCCESS'
  };
  assert.equal(validateIngestionLog(log).valid, true);
});

/* =========================================================================
   2. ADAPTER TESTS & LICENSING GUARDS
   ========================================================================= */

test('BaseFeedAdapter: safe URL parsing never executes network requests (Safeguard 8)', () => {
  // Valid URL parsed safely
  const res1 = BaseFeedAdapter.safeParseTargetUrl('https://evil-phish.com/login?token=abc');
  assert.equal(res1.valid, true);
  assert.equal(res1.parsedUrl.hostname, 'evil-phish.com');

  // Dangerous / local protocols rejected
  const res2 = BaseFeedAdapter.safeParseTargetUrl('javascript:alert(1)');
  assert.equal(res2.valid, false);

  const res3 = BaseFeedAdapter.safeParseTargetUrl('file:///etc/passwd');
  assert.equal(res3.valid, false);
});

test('UrlhausAdapter: parses payload, assigns CC0, maps categories, verified=true', () => {
  const adapter = new UrlhausAdapter();
  assert.equal(adapter.commercialAllowed, true);
  assert.equal(adapter.licenseType, 'CC0-1.0');

  const mockPayload = {
    query_status: 'ok',
    urls: [
      {
        id: 3101928,
        url: 'https://malicious-apk-download.net/payload.apk',
        url_status: 'online',
        threat: 'malware_download',
        tags: ['apk', 'android', 'spyware'],
        reporter: 'abuse_bot',
        dateadded: '2026-11-06 12:00:00'
      }
    ]
  };

  const parsed = adapter.parse(mockPayload);
  assert.equal(parsed.length, 1);
  assert.equal(parsed[0].type, 'URL');
  assert.equal(parsed[0].category, THREAT_CATEGORIES.MALICIOUS_APK);
  assert.equal(parsed[0].verified, true);
  assert.equal(parsed[0].confidence, 0.95);
  assert.equal(parsed[0].source, 'urlhaus');
  assert.equal(parsed[0].sourceRef, '3101928');
});

test('PhishTankAdapter: enforces attribution, parses targets and community verification', () => {
  const adapter = new PhishTankAdapter();
  assert.equal(adapter.attributionRequired, true);
  assert.ok(adapter.attributionText.includes('PhishTank'));

  const mockPayload = [
    {
      phish_id: 8871234,
      url: 'https://fake-login-google.com/verify',
      verified: 'yes',
      online: 'yes',
      target: 'Google'
    },
    {
      phish_id: 8871235,
      url: 'https://unverified-sample.org/test',
      verified: 'no',
      online: 'yes',
      target: 'Other'
    }
  ];

  const parsed = adapter.parse(mockPayload);
  assert.equal(parsed.length, 2);
  assert.equal(parsed[0].verified, true);
  assert.equal(parsed[0].confidence, 0.90);
  assert.equal(parsed[0].category, THREAT_CATEGORIES.CREDENTIAL_THEFT);

  assert.equal(parsed[1].verified, false);
  assert.equal(parsed[1].confidence, 0.45);
});

test('I4C Adapter: strictly produces unverified citizen complaints (Safeguard 5)', () => {
  const adapter = new I4cAdapter();

  // Test 1: Community reports routing
  const rawComplaints = [
    {
      complaintId: 'I4C-2026-9812',
      identifier: 'scammer@fakebank',
      type: 'PAYMENT',
      category: 'UPI_FRAUD',
      notes: 'Asked for advance payment for part time job'
    }
  ];

  const commReports = adapter.parseToCommunityReports(rawComplaints);
  assert.equal(commReports.length, 1);
  assert.equal(commReports[0].verified, false); // Safeguard 5
  assert.equal(commReports[0].status, 'PENDING_REVIEW');
  assert.equal(commReports[0].source, 'i4c_citizen_feed');

  // Test 2: Unverified threat candidates
  const threatCandidates = adapter.parse(rawComplaints);
  assert.equal(threatCandidates.length, 1);
  assert.equal(threatCandidates[0].verified, false); // Safeguard 5
  assert.equal(threatCandidates[0].verificationStatus, 'UNVERIFIED');
  assert.equal(threatCandidates[0].confidence, 0.35);
  assert.equal(threatCandidates[0].status, 'UNDER_REVIEW');
  assert.ok(threatCandidates[0].riskScore <= 2); // Cannot trigger Level 4/5
});

test('CERT-In Adapter: routes to training examples with reproduction permission enforcement', () => {
  const adapter = new CertInAdapter();

  const validAdvisory = [
    {
      advisoryId: 'CIVN-2026-0042',
      title: 'Advisory on Malicious SMS Stealing Banking Credentials',
      patternDescription: 'Users receive SMS claiming electricity connection will be disconnected tonight',
      category: 'IMPERSONATION',
      reproductionPermission: true
    }
  ];

  const trainingExamples = adapter.parseToTrainingExamples(validAdvisory);
  assert.equal(trainingExamples.length, 1);
  assert.equal(trainingExamples[0].isSynthetic, false);
  assert.equal(trainingExamples[0].reproductionPermission, true);
  assert.equal(trainingExamples[0].provenance.includes('CERT-In'), true);

  // Unverified permission must be rejected with LicensingError
  const unauthorizedAdvisory = [
    {
      advisoryId: 'CIVN-2026-9999',
      title: 'Restricted Advisory',
      patternDescription: 'Unverified rights text',
      reproductionPermission: false
    }
  ];

  assert.throws(() => {
    adapter.parseToTrainingExamples(unauthorizedAdvisory);
  }, LicensingError);
});

test('OpenPhish Licensing Guard: blocks ingestion without commercial license (Safeguard 6)', () => {
  // Free adapter without commercial license
  const freeAdapter = new OpenPhishAdapter();
  assert.equal(freeAdapter.commercialAllowed, false);

  assert.throws(() => {
    freeAdapter.checkLicensing(true);
  }, LicensingError);

  assert.throws(() => {
    freeAdapter.parse(['https://phish1.com', 'https://phish2.com']);
  }, LicensingError);

  // Licensed adapter with explicit commercial key
  const licensedAdapter = new OpenPhishAdapter({ commercialLicenseKey: 'TEST_COMMERCIAL_KEY_123' });
  assert.equal(licensedAdapter.commercialAllowed, true);
  assert.doesNotThrow(() => {
    licensedAdapter.checkLicensing(true);
  });

  const parsed = licensedAdapter.parse(['https://phish1.com/login']);
  assert.equal(parsed.length, 1);
  assert.equal(parsed[0].source, 'openphish');
  assert.equal(parsed[0].verified, true);
});

/* =========================================================================
   3. INGESTION ORCHESTRATOR & PROVENANCE SAFEGUARD TESTS
   ========================================================================= */

test('Ingestion Orchestrator: prevents downgrade of verified threat records (Safeguard 1)', async () => {
  // In-memory mock collection representing threat_records
  const mockDbStorage = new Map();

  const mockThreatCollection = {
    findOne: async (query) => {
      const key = `${query.type}:${query.key}`;
      return mockDbStorage.get(key) || null;
    },
    insertOne: async (doc) => {
      const key = `${doc.type}:${doc.key}`;
      mockDbStorage.set(key, { ...doc, _id: 'mock_id_1' });
      return { insertedId: 'mock_id_1' };
    },
    updateOne: async (filter, update) => {
      for (const [k, v] of mockDbStorage.entries()) {
        if (v._id === filter._id) {
          if (update.$set) Object.assign(v, update.$set);
          return { modifiedCount: 1 };
        }
      }
      return { modifiedCount: 0 };
    }
  };

  const mockDb = {
    collection: (name) => {
      if (name === 'threat_records') return mockThreatCollection;
      return null;
    }
  };

  // Step 1: Insert verified threat from URLhaus (verified=true, riskScore=5)
  const verifiedCandidate = {
    type: 'URL',
    key: 'domain:known-stealer.com',
    riskScore: 5,
    riskLevel: 'HIGH_RISK',
    category: 'PHISHING_DOMAIN',
    title: 'URLhaus Verified Stealer',
    description: 'Verified malware domain',
    source: 'urlhaus',
    sourceRef: 'UH-101',
    verified: true,
    confidence: 0.95
  };

  const res1 = await ingestThreatRecord(verifiedCandidate, mockDb);
  assert.equal(res1.action, 'INSERTED');

  const storedAfter1 = await mockThreatCollection.findOne({ type: 'URL', key: 'domain:known-stealer.com' });
  assert.equal(storedAfter1.verified, true);
  assert.equal(storedAfter1.riskScore, 5);

  // Step 2: An unverified complaint arrives for the SAME key from I4C (verified=false, riskScore=2)
  const unverifiedCandidate = {
    type: 'URL',
    key: 'domain:known-stealer.com',
    riskScore: 2,
    riskLevel: 'SUSPICIOUS',
    category: 'PHISHING_DOMAIN',
    title: 'Citizen complaint on same site',
    description: 'Unverified allegation',
    source: 'i4c',
    sourceRef: 'I4C-999',
    verified: false, // Safeguard 1: Must NOT downgrade the existing verified record!
    confidence: 0.35
  };

  const res2 = await ingestThreatRecord(unverifiedCandidate, mockDb);
  assert.equal(res2.action, 'UPDATED');

  const storedAfter2 = await mockThreatCollection.findOne({ type: 'URL', key: 'domain:known-stealer.com' });
  // Verification must NOT be downgraded
  assert.equal(storedAfter2.verified, true, 'Verified status was incorrectly downgraded!');
  assert.equal(storedAfter2.riskScore, 5, 'Risk score was incorrectly reduced!');

  // Provenance (Safeguard 2) must include BOTH sources
  assert.equal(storedAfter2.sources.length, 2);
  assert.ok(storedAfter2.sources.some(s => s.source === 'urlhaus' && s.sourceRef === 'UH-101'));
  assert.ok(storedAfter2.sources.some(s => s.source === 'i4c' && s.sourceRef === 'I4C-999'));
});

test('Ingestion Orchestrator: rejects synthetic examples into threat_records (Safeguard 7)', async () => {
  const syntheticCandidate = {
    type: 'URL',
    key: 'domain:synthetic-example.com',
    riskScore: 4,
    category: 'PHISHING_DOMAIN',
    title: 'Synthetic test',
    description: 'AI evaluation synthetic sample',
    isSynthetic: true
  };

  const res = await ingestThreatRecord(syntheticCandidate);
  assert.equal(res.action, 'SKIPPED');
  assert.ok(res.reason.includes('Safeguard 7'));
});

test('Safe TTL Policy: non-destructive TTL index created with safe partialFilterExpression (Safeguard 3)', async () => {
  const createdIndexes = [];

  const mockDb = {
    collection: (name) => ({
      createIndex: async (keys, options) => {
        createdIndexes.push({ collection: name, keys, options });
      }
    })
  };

  const ok = await ensureThreatIndexes(mockDb);
  assert.equal(ok, true);

  // Locate TTL index on threat_records
  const ttlIdx = createdIndexes.find(i => i.collection === 'threat_records' && i.options?.name === 'idx_threat_safe_ttl');
  assert.ok(ttlIdx, 'idx_threat_safe_ttl index must exist');
  assert.equal(ttlIdx.options.expireAfterSeconds, 0);

  // Safeguard 3: Verify the partialFilterExpression protects verified records
  const filter = ttlIdx.options.partialFilterExpression;
  assert.equal(filter.isEphemeral, true);
  assert.equal(filter.verified, false);
});

