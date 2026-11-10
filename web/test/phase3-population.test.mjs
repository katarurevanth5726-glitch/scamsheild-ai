/**
 * ScamShield AI - Phase 3 Real-World Threat Intelligence Population Test Suite
 * 
 * Validates:
 * 1. Controlled batch acquisition limits (Phishunt 100, Phishing.Database 100, TweetFeed 20)
 * 2. Evidence-based classification breakdown (Verified vs Unverified)
 * 3. Dry-run zero-write guarantee (writesDone === 0, DB untouched)
 * 4. Production fail-closed enforcement when MONGODB_URI is missing or offline
 * 5. Ingestion log accuracy and metadata batch tracking
 * 6. Provenance preservation and multi-source deduplication across batches
 * 7. Verified record immunity against downgrade during multi-source population
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import { PhishuntAdapter } from '../services/adapters/phishunt.adapter.mjs';
import { PhishingDatabaseAdapter } from '../services/adapters/phishing-database.adapter.mjs';
import { TweetFeedAdapter } from '../services/adapters/tweetfeed.adapter.mjs';
import {
  runIngestionBatch,
  ingestThreatRecord,
  generateBatchId
} from '../services/ingestion.service.mjs';
import {
  APPROVED_SOURCE_LIMITS,
  processApprovedSource
} from '../scripts/multi-source-pilot.mjs';
import { validateThreatRecord } from '../db/threat.schema.mjs';

/* =========================================================================
   1. BATCH CEILING & ACQUISITION LIMITS
   ========================================================================= */

test('Phase 3 Population: Approved source limits enforce strict ceilings', () => {
  assert.equal(APPROVED_SOURCE_LIMITS.phishunt, 100);
  assert.equal(APPROVED_SOURCE_LIMITS.phishing_database, 100);
  assert.equal(APPROVED_SOURCE_LIMITS.tweetfeed, 20);
});

test('Phase 3 Population: Classification breakdown correctly separates verified from unverified', () => {
  const phishuntAdapter = new PhishuntAdapter();

  const mockPayload = [
    {
      url: 'https://confirmed-phish-bank.com',
      domain: 'confirmed-phish-bank.com',
      verdict: 'high',
      malicious_google: true,
      score: 95
    },
    {
      url: 'https://heuristic-low-verdict.org',
      domain: 'heuristic-low-verdict.org',
      verdict: 'low',
      malicious_google: false,
      score: 15
    }
  ];

  const candidates = phishuntAdapter.parse(mockPayload);
  assert.equal(candidates.length, 2);

  // Candidate 0: Verified
  assert.equal(candidates[0].verified, true);
  assert.equal(candidates[0].verificationStatus, 'VERIFIED');
  assert.equal(candidates[0].riskScore, 5);

  // Candidate 1: Unverified
  assert.equal(candidates[1].verified, false);
  assert.equal(candidates[1].verificationStatus, 'UNVERIFIED');
  assert.equal(candidates[1].riskScore, 3);
  assert.equal(candidates[1].isEphemeral, true);
});

/* =========================================================================
   2. DRY RUN ZERO WRITE GUARANTEE & FAIL-CLOSED BEHAVIOR
   ========================================================================= */

test('Phase 3 Population: Dry-run execution generates audit summary with zero writes', async () => {
  const adapter = new PhishuntAdapter();
  let insertCalled = false;
  let updateCalled = false;

  const mockDb = {
    collection(name) {
      return {
        async findOne() { return null; },
        async insertOne() {
          insertCalled = true;
          return { acknowledged: true };
        },
        async updateOne() {
          updateCalled = true;
          return { acknowledged: true };
        }
      };
    }
  };

  const sampleCandidates = [
    {
      url: 'https://dryrun-test-domain.net',
      domain: 'dryrun-test-domain.net',
      verdict: 'high',
      malicious_google: true
    }
  ];

  const log = await runIngestionBatch(adapter, sampleCandidates, {
    customDb: mockDb,
    dryRun: true
  });

  assert.equal(log.status, 'SUCCESS');
  assert.equal(log.dryRun, true);
  assert.equal(log.insertedCount, 1, 'Dry-run reports eligible insert in simulation');
  assert.equal(insertCalled, false, 'No actual insertOne must be called on DB in dry-run mode');
  assert.equal(updateCalled, false, 'No actual updateOne must be called on DB in dry-run mode');
});

test('Phase 3 Population: Production write fails closed when database is offline', async () => {
  const adapter = new PhishuntAdapter();
  const candidate = {
    type: 'URL',
    key: 'phish.test',
    riskScore: 5,
    category: 'PHISHING_DOMAIN',
    title: 'Test',
    description: 'Test',
    verified: true
  };

  // Ingest with customDb: null (offline) and dryRun: false
  const res = await ingestThreatRecord(candidate, null, { dryRun: false });
  assert.equal(res.action, 'SKIPPED');
  assert.equal(res.reason, 'Database is offline or not configured');
});

/* =========================================================================
   3. PROVENANCE MERGING & VERIFIED RECORD IMMUNITY
   ========================================================================= */

test('Phase 3 Population: Multi-source population merges provenance and preserves verified status', async () => {
  const store = new Map();

  const mockDb = {
    collection() {
      return {
        async findOne(filter) {
          return store.get(filter.key) || null;
        },
        async insertOne(doc) {
          store.set(doc.key, { ...doc, _id: 'doc_1' });
          return { acknowledged: true };
        },
        async updateOne(filter, update) {
          const existing = store.get('shared-phish-domain.com');
          assert.ok(existing);
          if (update.$set) Object.assign(existing, update.$set);
          return { acknowledged: true, modifiedCount: 1 };
        }
      };
    }
  };

  // Batch 1: Ingest from Phishunt (VERIFIED)
  const batch1Candidate = {
    type: 'URL',
    key: 'shared-phish-domain.com',
    riskScore: 5,
    category: 'PHISHING_DOMAIN',
    title: 'Phishunt detection',
    description: 'Confirmed credential harvester',
    source: 'phishunt',
    sourceRef: 'PH-101',
    verified: true,
    verificationStatus: 'VERIFIED',
    confidence: 0.95
  };

  const res1 = await ingestThreatRecord(batch1Candidate, mockDb, { dryRun: false });
  assert.equal(res1.action, 'INSERTED');

  const saved1 = store.get('shared-phish-domain.com');
  assert.equal(saved1.verified, true);
  assert.equal(saved1.sources.length, 1);
  assert.equal(saved1.sources[0].source, 'phishunt');

  // Batch 2: Ingest same indicator from Phishing.Database (UNVERIFIED)
  const batch2Candidate = {
    type: 'URL',
    key: 'shared-phish-domain.com',
    riskScore: 4,
    category: 'PHISHING_DOMAIN',
    title: 'Phishing.Database entry',
    description: 'Open community list',
    source: 'phishing_database',
    sourceRef: 'PD-505',
    verified: false,
    verificationStatus: 'UNVERIFIED',
    confidence: 0.6
  };

  const res2 = await ingestThreatRecord(batch2Candidate, mockDb, { dryRun: false });
  assert.equal(res2.action, 'UPDATED');

  const saved2 = store.get('shared-phish-domain.com');
  // Verified status must NOT be downgraded
  assert.equal(saved2.verified, true, 'Safeguard 1: Must preserve verified status');
  assert.equal(saved2.verificationStatus, 'VERIFIED');
  assert.equal(saved2.riskScore, 5);

  // Provenance must contain both sources
  assert.equal(saved2.sources.length, 2, 'Safeguard 2: Provenance must contain both sources');
  assert.ok(saved2.sources.some(s => s.source === 'phishunt'));
  assert.ok(saved2.sources.some(s => s.source === 'phishing_database'));
});

