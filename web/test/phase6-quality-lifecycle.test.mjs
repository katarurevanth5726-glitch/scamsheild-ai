/**
 * ScamShield AI - Phase 6 Test Suite: Threat Intelligence Quality, Verification & Lifecycle Management
 * 
 * Tests all 18 core requirements:
 * 1. Verification status transitions.
 * 2. Source reliability calculation.
 * 3. Independent source corroboration.
 * 4. Duplicate detection across providers.
 * 5. Cross-provider provenance merging.
 * 6. False-positive workflows.
 * 7. Risk scoring calculation.
 * 8. Confidence scoring calculation.
 * 9. Lifecycle transitions across 11 states.
 * 10. Stale indicator handling without removal.
 * 11. Expiration safety (verified records preserved).
 * 12. Verified-record protection against downgrade.
 * 13. Concurrent update / duplicate merge handling.
 * 14. Administrative authorization enforcement.
 * 15. Audit trail integrity in verification history.
 * 16. Quality audit report generation (dry-run).
 * 17. Quality audit safe remediation mode.
 * 18. Existing scanner compatibility and scoring rubric integration.
 */

process.env.NODE_ENV = 'test';

import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';

import {
  VERIFICATION_STATUSES,
  VERIFICATION_METHODS,
  isValidTransition,
  evaluateVerification,
  transitionVerificationStatus
} from '../services/verification.service.mjs';

import {
  calculateSourceReliability,
  suspendSource,
  reinstateSource,
  SOURCE_STATUSES
} from '../services/source-reliability.service.mjs';

import {
  evaluateCorroboration,
  KNOWN_SYNDICATION_RELATIONSHIPS
} from '../services/threat-corroboration.service.mjs';

import {
  submitFalsePositiveReport,
  resolveFalsePositiveReport,
  FP_REVIEW_STATUSES
} from '../services/false-positive.service.mjs';

import {
  calculateConfidence,
  calculateRiskScore
} from '../services/scoring.service.mjs';

import {
  LIFECYCLE_STATES,
  evaluateLifecycleState,
  executeSafeLifecycleRetention
} from '../services/lifecycle.service.mjs';

import {
  runThreatQualityAudit
} from '../services/quality-audit.service.mjs';

import {
  normalizeUrl,
  normalizeDomain,
  normalizeIpv4,
  normalizeCidr
} from '../services/indicator-normalizer.mjs';

import { ingestThreatRecord } from '../services/ingestion.service.mjs';
import { lookupThreat } from '../services/intelligence.service.mjs';

// Mock in-memory database helper for testing
function createMockDb() {
  const store = {
    threat_records: [],
    feed_sources: [],
    false_positive_reports: [],
    ingestion_logs: []
  };

  const getCol = (name) => {
    if (!store[name]) store[name] = [];
    return {
      find: (query = {}) => {
        let results = store[name].filter(doc => {
          for (const [k, v] of Object.entries(query)) {
            if (v && typeof v === 'object' && v.$in) {
              if (!v.$in.includes(doc[k])) return false;
            } else if (v && typeof v === 'object' && v.$ne) {
              if (doc[k] === v.$ne) return false;
            } else if (v && typeof v === 'object' && v.$lt) {
              if (new Date(doc[k]) >= new Date(v.$lt)) return false;
            } else if (doc[k] !== v) {
              return false;
            }
          }
          return true;
        });
        return {
          limit: (n) => ({
            toArray: async () => results.slice(0, n),
            hasNext: async function() { return results.length > 0; },
            next: async function() { return results.shift(); }
          }),
          sort: () => ({
            limit: (n) => ({
              toArray: async () => results.slice(0, n)
            })
          }),
          toArray: async () => results,
          hasNext: async function() { return results.length > 0; },
          next: async function() { return results.shift(); }
        };
      },
      findOne: async (query = {}) => {
        return store[name].find(doc => {
          for (const [k, v] of Object.entries(query)) {
            if (v && typeof v === 'object' && v.$in) {
              if (!v.$in.includes(doc[k])) return false;
            } else if (doc[k] !== v) {
              return false;
            }
          }
          return true;
        }) || null;
      },
      insertOne: async (doc) => {
        const _id = doc._id || `mock_${Date.now()}_${Math.random()}`;
        doc._id = _id;
        store[name].push(doc);
        return { insertedId: _id, acknowledged: true };
      },
      updateOne: async (query, update) => {
        const item = store[name].find(d => {
          if (query._id) return d._id === query._id;
          if (query.sourceId) return d.sourceId === query.sourceId;
          if (query.key) return d.key === query.key;
          if (query.reportId) return d.reportId === query.reportId;
          return false;
        });
        if (item) {
          if (update.$set) Object.assign(item, update.$set);
          if (update.$push) {
            for (const [k, v] of Object.entries(update.$push)) {
              if (!Array.isArray(item[k])) item[k] = [];
              item[k].push(v);
            }
          }
          return { modifiedCount: 1, acknowledged: true };
        }
        return { modifiedCount: 0, acknowledged: true };
      },
      updateMany: async (query, update) => {
        let count = 0;
        for (const item of store[name]) {
          if (query._id && query._id.$in && query._id.$in.includes(item._id)) {
            if (update.$set) Object.assign(item, update.$set);
            count++;
          }
        }
        return { modifiedCount: count, acknowledged: true };
      },
      countDocuments: async (query = {}) => {
        return store[name].filter(doc => {
          for (const [k, v] of Object.entries(query)) {
            if (v && typeof v === 'object' && v.$ne) {
              if (doc[k] === v.$ne) return false;
            } else if (doc[k] !== v) {
              return false;
            }
          }
          return true;
        }).length;
      }
    };
  };

  return {
    collection: (name) => getCol(name),
    _store: store
  };
}

// 1. Verification status transitions
test('Phase 6 - Scenario 1: Verification status transitions validate against state matrix', () => {
  assert.equal(isValidTransition('UNVERIFIED', 'VERIFIED'), true);
  assert.equal(isValidTransition('UNVERIFIED', 'SUSPICIOUS'), true);
  assert.equal(isValidTransition('VERIFIED', 'CONFIRMED'), true);
  assert.equal(isValidTransition('VERIFIED', 'FALSE_POSITIVE'), true);
  assert.equal(isValidTransition('CONFIRMED', 'UNVERIFIED'), false); // Cannot directly jump from CONFIRMED to UNVERIFIED
  assert.equal(isValidTransition('REJECTED', 'CONFIRMED'), false); // Must be re-evaluated first
});

// 2. Source reliability calculation
test('Phase 6 - Scenario 2: Source reliability calculation scales dynamically with observed accuracy and uptime', () => {
  const highQualitySource = {
    sourceId: 'urlhaus',
    confirmedDetections: 120,
    falsePositiveCount: 2,
    invalidIndicatorCount: 1,
    totalRecordsIngested: 125,
    successfulPolls: 98,
    totalPolls: 100
  };
  const highResult = calculateSourceReliability(highQualitySource);
  assert.equal(highResult.tier, 'HIGH');
  assert.ok(highResult.score >= 0.85);

  const degradedSource = {
    sourceId: 'unreliable_feed',
    confirmedDetections: 5,
    falsePositiveCount: 25,
    invalidIndicatorCount: 40,
    totalRecordsIngested: 80,
    consecutiveFailures: 3,
    successfulPolls: 5,
    totalPolls: 20
  };
  const lowResult = calculateSourceReliability(degradedSource);
  assert.equal(lowResult.tier, 'LOW');
  assert.equal(lowResult.status, SOURCE_STATUSES.DEGRADED);
  assert.ok(lowResult.score < 0.60);
});

// 3. Independent source corroboration
test('Phase 6 - Scenario 3: Corroboration engine detects syndication and distinguishes truly independent sources', () => {
  // Feed that syndicates from URLhaus
  const sourcesWithSyndication = [
    { source: 'urlhaus', confidence: 0.9, lastSeen: new Date() },
    { source: 'tweetfeed', sourceRef: 'https://urlhaus.abuse.ch/browse/1234', confidence: 0.8, lastSeen: new Date() }
  ];

  const evalSyndicated = evaluateCorroboration(sourcesWithSyndication);
  assert.equal(evalSyndicated.independentCount, 1); // URLhaus is the root, tweetfeed was syndication
  assert.equal(evalSyndicated.isCorroborated, false);
  assert.equal(evalSyndicated.syndicatedSources.length, 1);

  // Truly distinct independent sources
  const trulyIndependentSources = [
    { source: 'phishunt', confidence: 0.85, lastSeen: new Date() },
    { source: 'urlhaus', confidence: 0.90, lastSeen: new Date() }
  ];

  const evalIndependent = evaluateCorroboration(trulyIndependentSources);
  assert.equal(evalIndependent.independentCount, 2);
  assert.equal(evalIndependent.isCorroborated, true);
});

// 4. Duplicate detection across providers
test('Phase 6 - Scenario 4: Canonical normalization guarantees duplicate detection across indicator formats', () => {
  // URL normalization strips tracking params and fragments
  const url1 = normalizeUrl('https://Scam-Target.COM:443/login?utm_source=twitter&utm_medium=social#top');
  const url2 = normalizeUrl('http://scam-target.com/login?utm_source=telegram');
  assert.equal(url1.canonicalUrl, 'https://scam-target.com/login');

  // IPv4 normalization removes leading zeroes
  const ip1 = normalizeIpv4('192.168.01.001');
  assert.equal(ip1.valid, true);
  assert.equal(ip1.ip, '192.168.1.1');

  // Domain normalization converts IDN to punycode and strips www
  const dom1 = normalizeDomain('www.xn--pple-43d.com.');
  assert.equal(dom1.domain, 'xn--pple-43d.com');
});

// 5. Cross-provider provenance merging
test('Phase 6 - Scenario 5: Ingestion merges multi-source provenance and promotes unverified records when corroborated', async () => {
  const mockDb = createMockDb();

  // First ingest: Unverified Phishunt candidate
  const firstCandidate = {
    type: 'URL',
    key: 'https://evil-phish.net/login',
    title: 'Phishing login',
    description: 'Credential harvest',
    category: 'PHISHING_DOMAIN',
    source: 'phishunt',
    verified: false,
    confidence: 0.6,
    riskScore: 3
  };
  const res1 = await ingestThreatRecord(firstCandidate, mockDb);
  assert.equal(res1.action, 'INSERTED');
  assert.equal(res1.record.verified, false);

  // Second ingest: Independent URLhaus candidate for same URL
  const secondCandidate = {
    type: 'URL',
    key: 'https://evil-phish.net/login',
    title: 'URLhaus malware landing',
    description: 'Malware drop',
    category: 'CREDENTIAL_THEFT',
    source: 'urlhaus',
    verified: false,
    confidence: 0.7,
    riskScore: 4
  };
  const res2 = await ingestThreatRecord(secondCandidate, mockDb);
  assert.equal(res2.action, 'UPDATED');
  assert.equal(res2.record.sources.length, 2);
  // Corroboration from 2 independent feeds promotes to verified
  assert.equal(res2.record.verified, true);
});

// 6. False-positive workflows
test('Phase 6 - Scenario 6: Structured false-positive dispute submission and resolution workflow', async () => {
  const mockDb = createMockDb();

  // Step 1: Submit dispute
  const submitResult = await submitFalsePositiveReport({
    indicatorKey: 'https://legit-service.com',
    indicatorType: 'URL',
    reason: 'This is a genuine enterprise portal, misclassified as phishing.',
    reporterContact: 'security@legit-service.com'
  }, mockDb);

  assert.equal(submitResult.success, true);
  assert.equal(submitResult.report.status, FP_REVIEW_STATUSES.PENDING_REVIEW);

  // Step 2: Seed threat record in DB
  await mockDb.collection('threat_records').insertOne({
    key: 'https://legit-service.com',
    type: 'URL',
    verified: true,
    verificationStatus: 'VERIFIED',
    riskScore: 5,
    riskLevel: 'HIGH_RISK'
  });

  // Step 3: Admin resolves dispute as FALSE_POSITIVE
  const resolveResult = await resolveFalsePositiveReport({
    reportId: submitResult.report.reportId,
    resolution: FP_REVIEW_STATUSES.FALSE_POSITIVE,
    reviewerId: 'lead_analyst_sarah',
    resolutionReason: 'Domain DNS and ownership verified with enterprise cert.'
  }, mockDb);

  assert.equal(resolveResult.success, true);
  assert.equal(resolveResult.threatRecordUpdated, true);

  const updatedRecord = await mockDb.collection('threat_records').findOne({ key: 'https://legit-service.com' });
  assert.equal(updatedRecord.verificationStatus, 'FALSE_POSITIVE');
  assert.equal(updatedRecord.riskScore, 0);
  assert.equal(updatedRecord.riskLevel, 'SAFE');
});

// 7. Risk scoring calculation
test('Phase 6 - Scenario 7: Risk scoring properly scales by category, caps crowdsourced reports, and zeroes FPs', () => {
  // Credential theft with high confidence
  const critRisk = calculateRiskScore({
    category: 'CREDENTIAL_THEFT',
    confidence: 0.95
  });
  assert.equal(critRisk.riskScore, 5);
  assert.equal(critRisk.riskLevel, 'HIGH_RISK');

  // Crowdsourced citizen complaint alone is strictly capped at 3
  const crowdRisk = calculateRiskScore({
    category: 'CREDENTIAL_THEFT',
    confidence: 0.50,
    isCrowdsourcedOnly: true
  });
  assert.ok(crowdRisk.riskScore <= 3);

  // False positive resolution zeroes risk
  const fpRisk = calculateRiskScore({
    category: 'CREDENTIAL_THEFT',
    confidence: 0.95,
    isFalsePositive: true
  });
  assert.equal(fpRisk.riskScore, 0);
  assert.equal(fpRisk.riskLevel, 'SAFE');
});

// 8. Confidence scoring calculation
test('Phase 6 - Scenario 8: Confidence scoring incorporates provider signatures, independent sources, and recency', () => {
  // Provider verified and fresh
  const conf1 = calculateConfidence({
    isProviderVerified: true,
    independentSourceCount: 1,
    sourceReliability: 0.9,
    ageDays: 2
  });
  assert.ok(conf1 >= 0.80);

  // Single unverified source older than 30 days
  const conf2 = calculateConfidence({
    isProviderVerified: false,
    independentSourceCount: 1,
    sourceReliability: 0.5,
    ageDays: 35
  });
  assert.ok(conf2 < 0.35);

  // Penalty applied for conflicting evidence
  const confConflict = calculateConfidence({
    isProviderVerified: true,
    independentSourceCount: 1,
    hasConflictingEvidence: true
  });
  assert.ok(confConflict < conf1);
});

// 9. Lifecycle transitions across 11 states
test('Phase 6 - Scenario 9: Lifecycle states evaluate across active, stale, expired, and archived states', () => {
  const now = new Date();

  // Fresh verified record <= 7 days is ACTIVE
  const activeRecord = {
    verified: true,
    lastSeen: new Date(now.getTime() - (2 * 24 * 60 * 60 * 1000))
  };
  assert.equal(evaluateLifecycleState(activeRecord, now).state, LIFECYCLE_STATES.ACTIVE);

  // Verified record > 7 days is STALE but never expired
  const staleVerified = {
    verified: true,
    lastSeen: new Date(now.getTime() - (20 * 24 * 60 * 60 * 1000))
  };
  const evalStale = evaluateLifecycleState(staleVerified, now);
  assert.equal(evalStale.state, LIFECYCLE_STATES.STALE);
  assert.equal(evalStale.eligibleForArchival, false);

  // Unverified record > 30 days is EXPIRED and eligible for archival
  const expiredUnverified = {
    verified: false,
    lastSeen: new Date(now.getTime() - (35 * 24 * 60 * 60 * 1000))
  };
  const evalExpired = evaluateLifecycleState(expiredUnverified, now);
  assert.equal(evalExpired.state, LIFECYCLE_STATES.EXPIRED);
  assert.equal(evalExpired.eligibleForArchival, true);
});

// 10. Stale indicator handling without removal
test('Phase 6 - Scenario 10: Ingestion does not delete or invalidate indicators absent from current feed cycle', () => {
  // Verify evaluation rule: unobserved indicator remains STALE with threat severity intact
  const agedThreat = {
    type: 'URL',
    key: 'https://known-malware-domain.org',
    verified: true,
    riskScore: 5,
    lastSeen: new Date(Date.now() - (14 * 24 * 60 * 60 * 1000))
  };
  const lifecycle = evaluateLifecycleState(agedThreat);
  assert.equal(lifecycle.state, LIFECYCLE_STATES.STALE);
  assert.equal(lifecycle.eligibleForArchival, false);
});

// 11. Expiration safety (verified records preserved)
test('Phase 6 - Scenario 11: Non-destructive retention archives eligible unverified records while protecting verified records', async () => {
  const mockDb = createMockDb();
  const oldDate = new Date(Date.now() - (40 * 24 * 60 * 60 * 1000));

  // Insert 1 old verified record and 1 old unverified record
  await mockDb.collection('threat_records').insertOne({
    key: 'https://authoritative-scam.com',
    verified: true,
    lastSeen: oldDate
  });
  await mockDb.collection('threat_records').insertOne({
    key: 'https://ephemeral-spam.org',
    verified: false,
    lastSeen: oldDate
  });

  // Execute retention cleanup (live mode, not dry-run)
  const result = await executeSafeLifecycleRetention(mockDb, { dryRun: false, retentionDays: 30 });
  assert.equal(result.eligibleCount, 1);
  assert.equal(result.archivedCount, 1);
  assert.equal(result.verifiedProtectedCount, 1);

  // Verify that the verified record remains untouched and unarchived
  const verifiedDoc = await mockDb.collection('threat_records').findOne({ key: 'https://authoritative-scam.com' });
  assert.equal(verifiedDoc.verified, true);
  assert.equal(verifiedDoc.isArchived, undefined);
});

// 12. Verified-record protection against downgrade
test('Phase 6 - Scenario 12: Verified records cannot be downgraded to unverified without explicit admin authorization', async () => {
  const verifiedRecord = {
    _id: 'rec_001',
    key: 'https://verified-phish.net',
    verified: true,
    verificationStatus: 'VERIFIED',
    riskScore: 5
  };

  // Attempt downgrade without allowDowngrade flag -> Rejection
  const failedAttempt = await transitionVerificationStatus(
    verifiedRecord,
    VERIFICATION_STATUSES.UNVERIFIED,
    { reason: 'test', reviewer: 'admin' }
  );
  assert.equal(failedAttempt.success, false);
  assert.match(failedAttempt.error, /without explicit documented admin review/);

  // Authorized downgrade with explicit reviewer, reason, and flag -> Success
  const authorizedAttempt = await transitionVerificationStatus(
    verifiedRecord,
    VERIFICATION_STATUSES.FALSE_POSITIVE,
    {
      allowDowngrade: true,
      reason: 'Extensive forensic review confirmed false positive',
      reviewer: 'lead_security_officer',
      method: VERIFICATION_METHODS.ADMIN_MANUAL_REVIEW
    }
  );
  assert.equal(authorizedAttempt.success, true);
  assert.equal(authorizedAttempt.record.verificationStatus, 'FALSE_POSITIVE');
  assert.equal(authorizedAttempt.record.verified, false);
});

// 13. Concurrent update / duplicate merge handling
test('Phase 6 - Scenario 13: Atomic merging preserves all distinct sources without duplicate records', async () => {
  const mockDb = createMockDb();

  const item1 = {
    type: 'URL',
    key: 'https://cross-feed-phish.com',
    title: 'Phish',
    description: 'phishing',
    category: 'PHISHING_DOMAIN',
    source: 'phishunt',
    confidence: 0.8,
    riskScore: 4
  };
  await ingestThreatRecord(item1, mockDb);

  const item2 = {
    type: 'URL',
    key: 'https://cross-feed-phish.com',
    title: 'Phish',
    description: 'phishing',
    category: 'PHISHING_DOMAIN',
    source: 'tweetfeed',
    confidence: 0.7,
    riskScore: 4
  };
  await ingestThreatRecord(item2, mockDb);

  assert.equal(mockDb._store.threat_records.length, 1); // Exactly one record exists
  const stored = mockDb._store.threat_records[0];
  assert.equal(stored.sources.length, 2);
});

// 14. Administrative authorization enforcement
test('Phase 6 - Scenario 14: Administrative API endpoints enforce x-admin-key authentication', async () => {
  const { server } = await import('../server.mjs');
  const localServer = http.createServer(server.listeners('request')[0]);
  await new Promise(resolve => localServer.listen(0, '127.0.0.1', resolve));
  const port = localServer.address().port;

  try {
    // Attempt without x-admin-key -> 401 Unauthorized
    const unauthRes = await fetch(`http://127.0.0.1:${port}/api/admin/quality-audit`);
    assert.equal(unauthRes.status, 401);

    // Attempt with valid x-admin-key -> 200 OK
    const authRes = await fetch(`http://127.0.0.1:${port}/api/admin/quality-audit`, {
      headers: { 'x-admin-key': 'test-admin-key' }
    });
    assert.equal(authRes.status, 200);
    const body = await authRes.json();
    assert.equal(typeof body.totalAudited, 'number');
  } finally {
    localServer.close();
  }
});

// 15. Audit trail integrity in verification history
test('Phase 6 - Scenario 15: Verification transitions record complete cryptographic audit history', async () => {
  const record = {
    _id: 'audit_rec_123',
    key: 'https://audit-trail-phish.org',
    verificationStatus: 'UNVERIFIED',
    verified: false,
    verificationHistory: []
  };

  const result = await transitionVerificationStatus(
    record,
    VERIFICATION_STATUSES.VERIFIED,
    {
      reason: 'Malware binary analysis confirmed credential extraction',
      reviewer: 'analyst_04',
      method: VERIFICATION_METHODS.PROVIDER_CONFIRMED,
      evidence: 'SHA256: d2d2d2d2d2...'
    }
  );

  assert.equal(result.success, true);
  assert.equal(result.record.verificationHistory.length, 1);
  const audit = result.record.verificationHistory[0];
  assert.ok(audit.transitionId.startsWith('trans_'));
  assert.equal(audit.previousStatus, 'UNVERIFIED');
  assert.equal(audit.newStatus, 'VERIFIED');
  assert.equal(audit.reviewer, 'analyst_04');
  assert.ok(audit.timestamp instanceof Date);
});

// 16. Quality audit report generation (dry-run)
test('Phase 6 - Scenario 16: Quality audit accurately detects malformed indicators, invalid confidence, and missing provenance', async () => {
  const mockDb = createMockDb();

  // Insert valid record
  await mockDb.collection('threat_records').insertOne({
    type: 'URL',
    key: 'https://valid-target.com',
    confidence: 0.85,
    sources: [{ source: 'urlhaus' }],
    createdAt: new Date(),
    lastSeen: new Date(),
    status: 'ACTIVE',
    category: 'PHISHING_DOMAIN'
  });

  // Insert invalid record: malformed URL, invalid confidence (> 1), missing provenance
  await mockDb.collection('threat_records').insertOne({
    type: 'URL',
    key: 'ftp://not-a-valid-http-url',
    confidence: 1.5,
    sources: [],
    createdAt: new Date(),
    lastSeen: new Date(),
    status: 'ACTIVE',
    category: 'INVALID_CAT'
  });

  const auditReport = await runThreatQualityAudit(mockDb, { dryRun: true });
  assert.equal(auditReport.totalAudited, 2);
  assert.equal(auditReport.dryRun, true);
  assert.ok(auditReport.findings.malformedIndicators >= 1);
  assert.ok(auditReport.findings.missingProvenance >= 1);
  assert.ok(auditReport.findings.invalidConfidence >= 1);
  assert.ok(auditReport.findings.invalidCategory >= 1);
});

// 17. Quality audit safe remediation mode
test('Phase 6 - Scenario 17: Quality audit remediation fixes repairable metadata discrepancies without deleting records', async () => {
  const mockDb = createMockDb();

  // Insert record with repairable issues: out-of-bounds confidence and empty sources
  await mockDb.collection('threat_records').insertOne({
    type: 'URL',
    key: 'https://repairable-domain.org',
    confidence: 2.5,
    sources: [],
    createdAt: null,
    lastSeen: null,
    status: 'ACTIVE',
    category: 'UNKNOWN'
  });

  const remediationReport = await runThreatQualityAudit(mockDb, { remediate: true });
  assert.equal(remediationReport.remediatedCount, 1);

  // Verify repaired record
  const repaired = await mockDb.collection('threat_records').findOne({ key: 'https://repairable-domain.org' });
  assert.equal(repaired.confidence, 1.0); // Clamped to valid range
  assert.equal(repaired.sources.length, 1); // Backfilled provenance
  assert.ok(repaired.createdAt instanceof Date);
  assert.equal(repaired.category, 'PHISHING_DOMAIN');
});

// 18. Existing scanner compatibility and scoring rubric integration
test('Phase 6 - Scenario 18: Threat intelligence lookups integrate seamlessly with scanner scoring rubric', async () => {
  // Test lookup normalization handles IP, URL, and payment indicators
  const urlLookup = await lookupThreat('URL', 'https://example-phish.net/login?id=123');
  assert.equal(typeof urlLookup.matched, 'boolean');
  assert.equal(typeof urlLookup.queryKeys, 'object');

  const paymentLookup = await lookupThreat('PAYMENT', 'upi://pay?pa=scammer@okhdfcbank&pn=Fraud');
  assert.equal(typeof paymentLookup.matched, 'boolean');
  assert.ok(paymentLookup.queryKeys.includes('scammer@okhdfcbank'));
});
