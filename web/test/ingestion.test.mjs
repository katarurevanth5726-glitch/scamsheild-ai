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
import {
  UrlhausAdapter,
  parseUrlhausCsv,
  splitCsvLine,
  MIN_EXPORT_INTERVAL_MS,
  TRUSTED_URLHAUS_EXPORT_TEMPLATE
} from '../services/adapters/urlhaus.adapter.mjs';
import { PhishTankAdapter } from '../services/adapters/phishtank.adapter.mjs';
import { I4cAdapter } from '../services/adapters/i4c.adapter.mjs';
import { CertInAdapter } from '../services/adapters/certin.adapter.mjs';
import { OpenPhishAdapter } from '../services/adapters/openphish.adapter.mjs';
import zlib from 'node:zlib';
import {
  ingestThreatRecord,
  ingestCommunityReports,
  ingestTrainingExamples,
  runIngestionBatch,
  runChunkedIngestion,
  generateBatchId,
  DEFAULT_CHUNK_SIZE,
  MAX_CHUNK_SIZE
} from '../services/ingestion.service.mjs';
import { parseBatchSize, MAX_BATCH_SIZE } from '../scripts/bulk-urlhaus.mjs';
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

/* =========================================================================
   4. DAY 3.5 URLHAUS PILOT PREPARATION & CONTROLLED INGESTION TESTS
   ========================================================================= */

function createMockUrlhausFeed(count = 35) {
  const urls = [];
  for (let i = 1; i <= count; i++) {
    urls.push({
      id: 5000 + i,
      url: `https://test-threat-domain-${i}.com/malicious/file.apk`,
      url_status: i % 2 === 0 ? 'online' : 'offline',
      threat: 'malware_download',
      tags: ['apk', 'android'],
      reporter: 'abuse_ch_tester',
      dateadded: '2026-11-07 12:00:00'
    });
  }
  return {
    query_status: 'ok',
    urls
  };
}

test('Day 3.5 URLhaus fetchLive: default limit is 25 and clamps higher requests', async () => {
  const mockPayload = createMockUrlhausFeed(40);
  let requestedUrl = null;

  const mockFetch = async (url) => {
    requestedUrl = url;
    return {
      ok: true,
      status: 200,
      json: async () => mockPayload
    };
  };

  const adapter = new UrlhausAdapter();

  // Test 1: Default limit is 25
  const defaultBatch = await adapter.fetchLive(undefined, { fetchFn: mockFetch });
  assert.equal(defaultBatch.length, 25);
  assert.equal(requestedUrl, 'https://urlhaus-api.abuse.ch/v1/urls/recent/');

  // Test 2: Limit above 25 is clamped to 25
  const clampedBatch = await adapter.fetchLive(100, { fetchFn: mockFetch });
  assert.equal(clampedBatch.length, 25);

  // Test 3: Valid limit below 25 is respected
  const smallBatch = await adapter.fetchLive(5, { fetchFn: mockFetch });
  assert.equal(smallBatch.length, 5);

  // Test 4: Invalid limit formats (NaN, 0, negative, string) safely fall back to 25
  const nanBatch = await adapter.fetchLive(NaN, { fetchFn: mockFetch });
  assert.equal(nanBatch.length, 25);

  const zeroBatch = await adapter.fetchLive(0, { fetchFn: mockFetch });
  assert.equal(zeroBatch.length, 25);

  const negBatch = await adapter.fetchLive(-10, { fetchFn: mockFetch });
  assert.equal(negBatch.length, 25);
});

test('Day 3.5 URLhaus fetchLive: rejects untrusted endpoints (SSRF Protection)', async () => {
  const adapter = new UrlhausAdapter();
  const mockFetch = async () => ({ ok: true, json: async () => ({ query_status: 'ok', urls: [] }) });

  await assert.rejects(
    async () => {
      await adapter.fetchLive(25, {
        endpointUrl: 'https://attacker-controlled.site/fake-feed',
        fetchFn: mockFetch
      });
    },
    /Untrusted URLhaus feed endpoint rejected/
  );
});

test('Day 3.5 URLhaus fetchLive: handles network timeout with AbortController', async () => {
  const adapter = new UrlhausAdapter();

  // Mock fetch simulating an AbortError due to timeout
  const hangingFetch = async (url, { signal }) => {
    return new Promise((_, reject) => {
      signal.addEventListener('abort', () => {
        const err = new Error('The operation was aborted');
        err.name = 'AbortError';
        reject(err);
      });
    });
  };

  await assert.rejects(
    async () => {
      await adapter.fetchLive(25, {
        fetchFn: hangingFetch,
        timeoutMs: 50
      });
    },
    /URLhaus feed request timed out after 50ms/
  );
});

test('Day 3.5 URLhaus fetchLive: handles upstream HTTP errors gracefully', async () => {
  const adapter = new UrlhausAdapter();

  const errorFetch = async () => ({
    ok: false,
    status: 503,
    statusText: 'Service Unavailable'
  });

  await assert.rejects(
    async () => {
      await adapter.fetchLive(25, { fetchFn: errorFetch });
    },
    /URLhaus feed HTTP error: 503/
  );
});

test('Day 3.5 URLhaus fetchLive: rejects malformed JSON and invalid query_status', async () => {
  const adapter = new UrlhausAdapter();

  // Case 1: Non-JSON body
  const badJsonFetch = async () => ({
    ok: true,
    status: 200,
    json: async () => { throw new SyntaxError('Unexpected token < in JSON at position 0'); }
  });

  await assert.rejects(
    async () => {
      await adapter.fetchLive(25, { fetchFn: badJsonFetch });
    },
    /URLhaus response parsing failed: Invalid JSON/
  );

  // Case 2: query_status is not 'ok'
  const queryFailedFetch = async () => ({
    ok: true,
    status: 200,
    json: async () => ({ query_status: 'no_results' })
  });

  await assert.rejects(
    async () => {
      await adapter.fetchLive(25, { fetchFn: queryFailedFetch });
    },
    /URLhaus query status not ok: no_results/
  );

  // Case 3: Missing urls array
  const missingUrlsFetch = async () => ({
    ok: true,
    status: 200,
    json: async () => ({ query_status: 'ok', entries: [] })
  });

  await assert.rejects(
    async () => {
      await adapter.fetchLive(25, { fetchFn: missingUrlsFetch });
    },
    /Missing urls array in feed payload/
  );
});

test('Day 3.5 URLhaus fetchLive: verifies zero network requests to target suspect URLs', async () => {
  const fetchedEndpoints = [];
  const mockPayload = createMockUrlhausFeed(5);

  const mockFetch = async (url) => {
    fetchedEndpoints.push(url);
    return {
      ok: true,
      status: 200,
      json: async () => mockPayload
    };
  };

  const adapter = new UrlhausAdapter();
  const candidates = await adapter.fetchLive(5, { fetchFn: mockFetch });

  assert.equal(candidates.length, 5);
  // Verify fetch was ONLY called for the trusted API feed
  assert.equal(fetchedEndpoints.length, 1);
  assert.equal(fetchedEndpoints[0], 'https://urlhaus-api.abuse.ch/v1/urls/recent/');

  // None of the malicious URLs were ever requested
  for (const cand of candidates) {
    assert.equal(fetchedEndpoints.includes(cand.metadata.rawUrl), false);
  }
});

/* =========================================================================
   5. PHASE 1 URLHAUS BULK DATA ACQUISITION & SAFEGUARD TESTS
   ========================================================================= */

function createMockBulkUrlhausPayload(count = 500) {
  const list = [];
  for (let i = 1; i <= count; i++) {
    const isApk = i % 3 === 0;
    const isOffline = i % 5 === 0;
    list.push({
      id: 800000 + i,
      url: isApk
        ? `https://active-malware-drop-${i}.com/downloads/trojan-stealer-${i}.apk`
        : `https://phish-login-portal-${i}.org/account/verify`,
      url_status: isOffline ? 'offline' : 'online',
      threat: isApk ? 'malware_download' : 'phishing',
      tags: isApk ? ['apk', 'android', 'spyware'] : ['credential_stealer'],
      reporter: `analyst_${i}`,
      dateadded: '2026-11-07 15:00:00'
    });
  }
  return list;
}

function createMockBulkUrlhausCsv(count = 35) {
  const lines = [
    '################################################################',
    '# URLhaus Database Export (Recent URLs)                        #',
    '# Filter: recent URLs (added within the past 30 days)          #',
    '# Terms of use: CC0 1.0 Universal                              #',
    '################################################################',
    '# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter'
  ];
  for (let i = 1; i <= count; i++) {
    const isApk = i % 3 === 0;
    const isOffline = i % 5 === 0;
    const url = isApk
      ? `https://active-malware-drop-${i}.com/downloads/trojan-stealer-${i}.apk`
      : `https://phish-login-portal-${i}.org/account/verify`;
    const urlStatus = isOffline ? 'offline' : 'online';
    const threat = isApk ? 'malware_download' : 'phishing';
    const tags = isApk ? 'apk,android,spyware' : 'credential_stealer';
    lines.push(`"${800000 + i}","2026-11-07 15:00:00","${url}","${urlStatus}","2026-11-07 14:00:00","${threat}","${tags}","https://urlhaus.abuse.ch/url/${800000 + i}/","analyst_${i}"`);
  }
  return lines.join('\n');
}

test('Phase 1 URLhaus fetchBulk: clamps to 2,500 records and defaults to 2,500 using v2 export endpoint', async () => {
  const mockCsv = createMockBulkUrlhausCsv(3000);
  let requestedEndpoint = null;

  const mockFetch = async (url) => {
    requestedEndpoint = url;
    return {
      ok: true,
      status: 200,
      text: async () => mockCsv
    };
  };

  const adapter = new UrlhausAdapter();

  // Test 1: Requested limit of 3,000 is clamped to 2,500
  const clampedCandidates = await adapter.fetchBulk(3000, {
    fetchFn: mockFetch,
    authKey: 'MOCK_AUTH_KEY_123',
    ignoreInterval: true
  });
  assert.equal(clampedCandidates.length, 2500);
  assert.equal(requestedEndpoint, 'https://urlhaus-api.abuse.ch/v2/files/exports/MOCK_AUTH_KEY_123/recent.csv');

  // Test 2: Default invocation targets 2,500
  const defaultCandidates = await adapter.fetchBulk(undefined, {
    fetchFn: mockFetch,
    authKey: 'MOCK_AUTH_KEY_123',
    ignoreInterval: true
  });
  assert.equal(defaultCandidates.length, 2500);

  // Test 3: Smaller custom limit (e.g. 100) is honored
  const customCandidates = await adapter.fetchBulk(100, {
    fetchFn: mockFetch,
    authKey: 'MOCK_AUTH_KEY_123',
    ignoreInterval: true
  });
  assert.equal(customCandidates.length, 100);
});

test('Phase 1 URLhaus fetchBulk: supports secure Auth-Key and gzip decompression of CSV export', async () => {
  let requestedUrl = null;
  const mockCsv = createMockBulkUrlhausCsv(50);
  const compressedBuffer = zlib.gzipSync(Buffer.from(mockCsv, 'utf8'));

  const mockGzipFetch = async (url) => {
    requestedUrl = url;
    return {
      ok: true,
      status: 200,
      arrayBuffer: async () => compressedBuffer
    };
  };

  const adapter = new UrlhausAdapter();
  const candidates = await adapter.fetchBulk(50, {
    fetchFn: mockGzipFetch,
    authKey: 'TEST_SECRET_AUTH_KEY_XYZ_999',
    ignoreInterval: true
  });

  assert.equal(candidates.length, 50);
  // Verify authenticated v2 CSV export endpoint was called with Auth-Key in path
  assert.equal(requestedUrl, 'https://urlhaus-api.abuse.ch/v2/files/exports/TEST_SECRET_AUTH_KEY_XYZ_999/recent.csv');
});

test('Phase 1 URLhaus fetchBulk: enforces 5-minute interval between bulk exports', async () => {
  const adapter = new UrlhausAdapter();
  const mockFetch = async () => ({
    ok: true,
    status: 200,
    text: async () => createMockBulkUrlhausCsv(10)
  });

  // Call 1: succeeds and updates lastBulkExportAt
  await adapter.fetchBulk(10, {
    fetchFn: mockFetch,
    authKey: 'TEST_KEY',
    ignoreInterval: true
  });

  // Call 2: immediate call without ignoreInterval must be blocked with cooldown message
  await assert.rejects(
    async () => {
      await adapter.fetchBulk(10, {
        fetchFn: mockFetch,
        authKey: 'TEST_KEY'
      });
    },
    /URLhaus export download cooldown active: Please wait \d+s before requesting another export/
  );
});

test('Phase 1 URLhaus fetchBulk: rejects untrusted hosts, timeouts, and HTTP errors without exposing authKey', async () => {
  const adapter = new UrlhausAdapter();
  const secretKey = 'TOP_SECRET_AUTH_KEY_NEVER_LEAK_99';

  // Case 1: Untrusted host rejected
  await assert.rejects(
    async () => {
      await adapter.fetchBulk(50, {
        endpointUrl: 'https://malicious-mirror.org/feed.csv',
        fetchFn: async () => ({ ok: true, text: async () => '' }),
        authKey: secretKey,
        ignoreInterval: true
      });
    },
    /Untrusted URLhaus feed endpoint rejected/
  );

  // Case 2: Missing URLHAUS_AUTH_KEY
  await assert.rejects(
    async () => {
      const origEnv = process.env.URLHAUS_AUTH_KEY;
      delete process.env.URLHAUS_AUTH_KEY;
      try {
        const noKeyAdapter = new UrlhausAdapter();
        await noKeyAdapter.fetchBulk(50, {
          fetchFn: async () => ({ ok: true, text: async () => '' }),
          ignoreInterval: true
        });
      } finally {
        if (origEnv) process.env.URLHAUS_AUTH_KEY = origEnv;
      }
    },
    /Missing required environment variable URLHAUS_AUTH_KEY/
  );

  // Case 3: Network timeout
  const timeoutFetch = async (url, { signal }) => {
    return new Promise((_, reject) => {
      signal.addEventListener('abort', () => {
        const err = new Error('The operation was aborted');
        err.name = 'AbortError';
        reject(err);
      });
    });
  };

  await assert.rejects(
    async () => {
      await adapter.fetchBulk(50, {
        fetchFn: timeoutFetch,
        authKey: secretKey,
        timeoutMs: 40,
        ignoreInterval: true
      });
    },
    /URLhaus bulk feed request timed out after 40ms/
  );

  // Case 4: HTTP 401 / 403
  await assert.rejects(
    async () => {
      await adapter.fetchBulk(50, {
        fetchFn: async () => ({ ok: false, status: 401 }),
        authKey: secretKey,
        ignoreInterval: true
      });
    },
    (err) => {
      assert.ok(err.message.includes('HTTP 401'));
      assert.ok(!err.message.includes(secretKey), 'Must not leak secretKey');
      return true;
    }
  );

  // Case 5: HTTP 410 Gone
  await assert.rejects(
    async () => {
      await adapter.fetchBulk(50, {
        fetchFn: async () => ({ ok: false, status: 410 }),
        authKey: secretKey,
        ignoreInterval: true
      });
    },
    /HTTP 410 Gone/
  );

  // Case 6: HTTP 429 Too Many Requests
  await assert.rejects(
    async () => {
      await adapter.fetchBulk(50, {
        fetchFn: async () => ({ ok: false, status: 429 }),
        authKey: secretKey,
        ignoreInterval: true
      });
    },
    /HTTP 429 Too Many Requests/
  );

  // Case 7: HTTP 500 Server Error
  await assert.rejects(
    async () => {
      await adapter.fetchBulk(50, {
        fetchFn: async () => ({ ok: false, status: 500 }),
        authKey: secretKey,
        ignoreInterval: true
      });
    },
    /HTTP 500/
  );
});

test('Phase 1 URLhaus parseUrlhausCsv: parses comment-prefixed CSV and validates structure', () => {
  const sampleCsv = [
    '################################################################',
    '# URLhaus Database Export (Recent URLs)                        #',
    '################################################################',
    '# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter',
    '"9001","2026-11-08 12:00:00","https://drop-zone.com/stealer.apk","online","2026-11-08 12:00:00","malware_download","apk,trojan","https://urlhaus.abuse.ch/url/9001/","analyst_one"',
    '"9002","2026-11-08 12:05:00","https://phish-bank.org/login","offline","2026-11-08 11:00:00","phishing","credentials,banking","https://urlhaus.abuse.ch/url/9002/","analyst_two"'
  ].join('\n');

  const rows = parseUrlhausCsv(sampleCsv);
  assert.equal(rows.length, 2);
  assert.equal(rows[0].id, '9001');
  assert.equal(rows[0].url, 'https://drop-zone.com/stealer.apk');
  assert.equal(rows[0].threat, 'malware_download');
  assert.equal(rows[0].tags, 'apk,trojan');

  // Verify adapter parse() handles rows into threat records
  const adapter = new UrlhausAdapter();
  const parsed = adapter.parse(rows);
  assert.equal(parsed.length, 2);
  assert.equal(parsed[0].riskScore, 5); // APK -> Level 5
  assert.equal(parsed[1].riskScore, 3); // Offline -> Level 3
});

test('Phase 1 URLhaus: enforces rubric risk scoring and distinguishes indicator scope', () => {
  const adapter = new UrlhausAdapter();

  const testPayload = [
    {
      id: 9901,
      url: 'https://direct-payload.com/stealer.apk',
      url_status: 'online',
      threat: 'malware_download',
      tags: ['apk', 'trojan']
    },
    {
      id: 9902,
      url: 'https://phishing-portal.com/login.html',
      url_status: 'online',
      threat: 'phishing',
      tags: ['credentials']
    },
    {
      id: 9903,
      url: 'https://dormant-malware.org/old-payload.exe',
      url_status: 'offline', // Offline indicator
      threat: 'malware_download',
      tags: ['exe']
    }
  ];

  const parsed = adapter.parse(testPayload);
  assert.equal(parsed.length, 3);

  // Item 1: Active malware download -> Level 5 (Critical)
  assert.equal(parsed[0].riskScore, 5);
  assert.equal(parsed[0].riskLevel, 'HIGH_RISK');
  assert.equal(parsed[0].category, THREAT_CATEGORIES.MALICIOUS_APK);

  // Item 2: Active phishing domain / credential theft -> Level 4 (High Risk)
  assert.equal(parsed[1].riskScore, 4);
  assert.equal(parsed[1].riskLevel, 'HIGH_RISK');
  assert.equal(parsed[1].category, THREAT_CATEGORIES.CREDENTIAL_THEFT);

  // Item 3: Offline threat -> Level 3 (Suspicious)
  assert.equal(parsed[2].riskScore, 3);
  assert.equal(parsed[2].riskLevel, 'SUSPICIOUS');

  // Verify indicatorScope metadata
  assert.ok(parsed[0].metadata.indicatorScope === 'DOMAIN' || parsed[0].metadata.indicatorScope === 'URL');
});

test('Phase 1 Chunked Ingestion: processes batches of 250 records with dry-run support', async () => {
  const adapter = new UrlhausAdapter();
  const mockCandidates = [];
  for (let i = 1; i <= 600; i++) {
    mockCandidates.push({
      type: 'URL',
      key: `domain:chunk-test-${i}.xyz`,
      riskScore: 5,
      riskLevel: 'HIGH_RISK',
      category: 'PHISHING_DOMAIN',
      title: `Threat ${i}`,
      description: `Test threat description ${i}`,
      source: 'urlhaus',
      verified: true
    });
  }

  // Test in dryRun mode: processes 600 records across 3 batches (250 + 250 + 100)
  const result = await runChunkedIngestion(adapter, mockCandidates, {
    batchSize: 250,
    dryRun: true
  });

  assert.equal(result.totalFetched, 600);
  assert.equal(result.totalInserted, 600);
  assert.equal(result.chunksCount, 3);
  assert.equal(result.batchSummaries.length, 3);
  assert.equal(result.batchSummaries[0].fetchedCount, 250);
  assert.equal(result.batchSummaries[1].fetchedCount, 250);
  assert.equal(result.batchSummaries[2].fetchedCount, 100);
  assert.equal(result.dryRun, true);
});

test('Phase 1 Ingestion Batch: handles partial batch failures with accurate audit counts', async () => {
  const adapter = new UrlhausAdapter();
  const mockStorage = new Map();

  const mockDb = {
    collection: (name) => {
      if (name === 'threat_records') {
        return {
          findOne: async (q) => mockStorage.get(`${q.type}:${q.key}`) || null,
          insertOne: async (doc) => {
            mockStorage.set(`${doc.type}:${doc.key}`, doc);
            return { insertedId: 'mock_id' };
          },
          updateOne: async () => ({ modifiedCount: 1 })
        };
      }
      return null;
    }
  };

  const mixedCandidates = [
    {
      type: 'URL',
      key: 'domain:valid-threat-1.com',
      riskScore: 4,
      category: 'PHISHING_DOMAIN',
      title: 'Valid threat 1',
      description: 'Valid test record 1',
      source: 'urlhaus'
    },
    {
      // Malformed candidate (missing key)
      type: 'URL',
      riskScore: 4,
      category: 'PHISHING_DOMAIN',
      title: 'Malformed threat',
      description: 'Missing key'
    },
    {
      type: 'URL',
      key: 'domain:valid-threat-2.com',
      riskScore: 5,
      category: 'MALICIOUS_APK',
      title: 'Valid threat 2',
      description: 'Valid test record 2',
      source: 'urlhaus'
    }
  ];

  const batchSummary = await runIngestionBatch(adapter, mixedCandidates, { customDb: mockDb });

  assert.equal(batchSummary.status, 'PARTIAL');
  assert.equal(batchSummary.fetchedCount, 3);
  assert.equal(batchSummary.insertedCount, 2);
  assert.equal(batchSummary.skippedCount, 1); // Malformed item skipped
  assert.equal(batchSummary.errorCount, 0); // Validation failure handled as skipped
  assert.equal(batchSummary.errors.length, 1);
  assert.ok(batchSummary.errors[0].message.includes('Key is required'));
});

test('Phase 1 Batch Safety: enforces 250 ceiling on CLI and service batch sizes', async () => {
  // 1. Default batch size = 250
  assert.equal(DEFAULT_CHUNK_SIZE, 250);
  assert.equal(MAX_CHUNK_SIZE, 250);
  assert.equal(MAX_BATCH_SIZE, 250);
  assert.equal(parseBatchSize([]), 250);
  assert.equal(parseBatchSize(['--limit', '1000']), 250);

  // 2. Requested batch size 500 is capped at 250
  assert.equal(parseBatchSize(['--batch-size', '500']), 250);

  // 3. Requested batch size 1000 is capped at 250
  assert.equal(parseBatchSize(['--batch-size', '1000']), 250);

  // Lower valid batch size is respected
  assert.equal(parseBatchSize(['--batch-size', '100']), 100);

  // 4. Ingestion service strictly clamps and guarantees no generated batch contains > 250 records
  const adapter = new UrlhausAdapter();
  const mockCandidates = [];
  for (let i = 1; i <= 600; i++) {
    mockCandidates.push({
      type: 'URL',
      key: `domain:batch-cap-test-${i}.xyz`,
      riskScore: 4,
      category: 'PHISHING_DOMAIN',
      title: `Threat ${i}`,
      description: `Test record ${i}`,
      source: 'urlhaus'
    });
  }

  // Attempting batchSize of 500
  const res500 = await runChunkedIngestion(adapter, mockCandidates, {
    batchSize: 500,
    dryRun: true
  });

  assert.equal(res500.chunksCount, 3); // Must be 3 chunks (250, 250, 100), not 2 chunks (500, 100)
  assert.equal(res500.batchSummaries.length, 3);
  for (const b of res500.batchSummaries) {
    assert.ok(b.fetchedCount <= 250, `Batch size ${b.fetchedCount} must not exceed 250`);
  }
  assert.equal(res500.batchSummaries[0].fetchedCount, 250);
  assert.equal(res500.batchSummaries[1].fetchedCount, 250);
  assert.equal(res500.batchSummaries[2].fetchedCount, 100);

  // Attempting batchSize of 1000
  const res1000 = await runChunkedIngestion(adapter, mockCandidates, {
    batchSize: 1000,
    dryRun: true
  });
  assert.equal(res1000.chunksCount, 3);
  for (const b of res1000.batchSummaries) {
    assert.ok(b.fetchedCount <= 250, `Batch size ${b.fetchedCount} must not exceed 250`);
  }
});




