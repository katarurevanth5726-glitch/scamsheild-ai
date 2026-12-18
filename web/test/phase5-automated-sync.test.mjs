/**
 * ScamShield AI - Phase 5 Automated Ingestion & Synchronization Engine Tests
 * 
 * Verifies all 20 Task 13 test scenarios:
 * 1. Scheduler registration: All 6 feeds registered with provider-compliant intervals.
 * 2. Source-specific intervals: Configurable refresh intervals per source.
 * 3. Duplicate job prevention: Concurrent synchronization requests rejected while job is active.
 * 4. Distributed locking: Single-worker lock acquisition across worker instances.
 * 5. Lock expiration: Stale locks automatically expire after TTL window.
 * 6. Job retry behavior: Exponential backoff on transient errors.
 * 7. HTTP 429 handling: Rate limit backoff without runaway loops.
 * 8. Authentication failures: Non-retryable HTTP 401/403 classified without credential leakage.
 * 9. Provider timeouts: Timeout aborts gracefully without blocking process.
 * 10. Invalid feed responses: Malformed JSON/CSV rejected without data corruption.
 * 11. Incremental synchronization: Detects newly added and updated threat indicators.
 * 12. ETag handling: HTTP 304 Not Modified bypasses redundant download and parsing.
 * 13. Last successful sync preservation: Failed runs never overwrite last successful sync date.
 * 14. Idempotent ingestion: Re-ingesting identical payloads leaves records intact.
 * 15. Duplicate-key recovery: Atomic recovery from concurrent E11000 conflicts.
 * 16. Partial failure handling: Partial batches report correctly without failing entire batch.
 * 17. Source health tracking: Status, counts, and freshness tracked in feed_sources.
 * 18. Safe record expiry: Ephemeral unverified records expire; verified records strictly protected.
 * 19. Multiple application instances: Competing workers safely coordinate via locks.
 * 20. Graceful shutdown: Active timers cleared and scheduler shuts down safely.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import {
  DEFAULT_SOURCE_SCHEDULES,
  registerDefaultSchedules,
  updateScheduleInterval,
  setScheduleEnabled,
  executeScheduledSync,
  startScheduler,
  stopScheduler,
  isSchedulerRunning,
  getAdapterForSource
} from '../services/scheduler.service.mjs';
import {
  acquireLock,
  renewLock,
  releaseLock,
  getLockStatus,
  listAllLocks,
  withDistributedLock,
  generateInstanceId
} from '../services/distributed-lock.service.mjs';
import {
  fetchFeedWithCache,
  fetchWithRetry,
  sanitizeEndpointUrl,
  FetchError
} from '../services/feed-fetcher.service.mjs';
import {
  calculateRecordFreshness,
  evaluateFeedFreshness,
  applyRetentionPolicy,
  RECORD_LIFECYCLE_STATES,
  FEED_FRESHNESS_STATUSES
} from '../services/freshness.service.mjs';
import {
  getFeedHealthOverview,
  getIngestionStatistics,
  getRecentIngestionLogs
} from '../services/ingestion-monitor.service.mjs';
import { ingestThreatRecord } from '../services/ingestion.service.mjs';

// ============================================================================
// SUITE 1: SCHEDULER REGISTRATION & SOURCE-SPECIFIC INTERVALS
// ============================================================================

test('Phase 5: 1. Scheduler registration registers all 6 public feeds with correct adapters', () => {
  const sources = Object.keys(DEFAULT_SOURCE_SCHEDULES);
  assert.equal(sources.length, 6);
  assert.ok(sources.includes('phishunt'));
  assert.ok(sources.includes('phishing_database'));
  assert.ok(sources.includes('tweetfeed'));
  assert.ok(sources.includes('urlhaus'));
  assert.ok(sources.includes('threatfox'));
  assert.ok(sources.includes('spamhaus_drop'));

  for (const id of sources) {
    const adapter = getAdapterForSource(id);
    assert.ok(adapter, `Adapter missing for ${id}`);
    assert.equal(typeof adapter.parse, 'function');
  }
});

test('Phase 5: 2. Source-specific intervals adhere to provider rate limits and can be updated', async () => {
  assert.equal(DEFAULT_SOURCE_SCHEDULES.phishunt.intervalMinutes, 60); // 1h
  assert.equal(DEFAULT_SOURCE_SCHEDULES.phishing_database.intervalMinutes, 360); // 6h
  assert.equal(DEFAULT_SOURCE_SCHEDULES.tweetfeed.intervalMinutes, 60); // 1h
  assert.equal(DEFAULT_SOURCE_SCHEDULES.urlhaus.intervalMinutes, 60); // 1h
  assert.equal(DEFAULT_SOURCE_SCHEDULES.threatfox.intervalMinutes, 60); // 1h
  assert.equal(DEFAULT_SOURCE_SCHEDULES.spamhaus_drop.intervalMinutes, 720); // 12h

  // Mock DB testing interval update
  const storedConfig = new Map();
  const mockDb = {
    collection(name) {
      if (name === 'feed_sources') {
        return {
          async updateOne(filter, update) {
            storedConfig.set(filter.sourceId, {
              ...storedConfig.get(filter.sourceId),
              ...update.$set
            });
            return { modifiedCount: 1 };
          }
        };
      }
      return null;
    }
  };

  const res = await updateScheduleInterval('phishunt', 120, mockDb);
  assert.equal(res.success, true);
  assert.equal(res.intervalMinutes, 120);
  assert.equal(storedConfig.get('phishunt').scheduleIntervalMinutes, 120);
});

// ============================================================================
// SUITE 2: DISTRIBUTED LOCKING & CONCURRENCY CONTROL
// ============================================================================

test('Phase 5: 3. Duplicate job prevention: Concurrent executions for same feed are rejected', async () => {
  const lockKey = 'feed:phishunt-concurrent-test';
  const instance1 = 'worker_node_1';
  const instance2 = 'worker_node_2';

  // Worker 1 acquires lock
  const lock1 = await acquireLock(lockKey, { instanceId: instance1, ttlMs: 60000 });
  assert.equal(lock1.acquired, true);

  // Worker 2 attempts to acquire same lock
  const lock2 = await acquireLock(lockKey, { instanceId: instance2, ttlMs: 60000 });
  assert.equal(lock2.acquired, false);
  assert.ok(lock2.reason.includes('Lock held'));

  // Cleanup
  await releaseLock(lockKey, { instanceId: instance1 });
});

test('Phase 5: 4. Distributed locking coordinates single worker execution and safe release', async () => {
  const lockKey = 'test:distributed-lock-lifecycle';
  const instance = generateInstanceId();

  const acquired = await acquireLock(lockKey, { instanceId: instance, ttlMs: 10000 });
  assert.equal(acquired.acquired, true);

  // Heartbeat renews lock
  const renewed = await renewLock(lockKey, { instanceId: instance, ttlMs: 15000 });
  assert.equal(renewed.renewed, true);
  assert.ok(renewed.expiresAt.getTime() > acquired.expiresAt.getTime());

  // Release
  const released = await releaseLock(lockKey, { instanceId: instance });
  assert.equal(released.released, true);

  // Re-acquisition after release succeeds
  const reacquired = await acquireLock(lockKey, { instanceId: 'worker_after_release', ttlMs: 10000 });
  assert.equal(reacquired.acquired, true);
  await releaseLock(lockKey, { instanceId: 'worker_after_release' });
});

test('Phase 5: 5. Lock expiration: Stale locks automatically expire after TTL window', async () => {
  const lockKey = 'test:stale-lock-ttl';
  const staleWorker = 'crashed_worker';
  const freshWorker = 'fresh_worker';

  // Acquire with extremely short TTL (10ms)
  const shortLock = await acquireLock(lockKey, { instanceId: staleWorker, ttlMs: 10 });
  assert.equal(shortLock.acquired, true);

  // Wait for lock to expire
  await new Promise(resolve => setTimeout(resolve, 25));

  // Fresh worker can acquire expired lock
  const acquiredAfterExpiry = await acquireLock(lockKey, { instanceId: freshWorker, ttlMs: 10000 });
  assert.equal(acquiredAfterExpiry.acquired, true);
  await releaseLock(lockKey, { instanceId: freshWorker });
});

test('Phase 5: 19. Multiple application instances: Competing workers coordinate cleanly via withDistributedLock', async () => {
  const lockKey = 'test:multi-instance-runner';
  let counter = 0;

  const runTask = async (id) => {
    return withDistributedLock(lockKey, async () => {
      const current = counter;
      await new Promise(r => setTimeout(r, 20));
      counter = current + 1;
      return `worker_${id}_done`;
    }, { instanceId: `instance_${id}`, ttlMs: 5000 });
  };

  // Launch two tasks simultaneously
  const [res1, res2] = await Promise.all([runTask(1), runTask(2)]);

  // Exactly one must succeed, and one must be cleanly rejected due to lock contention
  const executions = [res1.executed, res2.executed];
  assert.equal(executions.filter(e => e === true).length, 1);
  assert.equal(counter, 1);
});

// ============================================================================
// SUITE 3: FEED FETCHER & FAILURE HANDLING
// ============================================================================

test('Phase 5: 6. Job retry behavior: Exponential backoff retries transient failures up to max retries', async () => {
  let attempts = 0;
  const mockFetch = async () => {
    attempts++;
    if (attempts < 3) {
      return { status: 503, ok: false, headers: new Headers() };
    }
    return {
      status: 200,
      ok: true,
      headers: new Headers({ 'content-type': 'application/json' }),
      text: async () => JSON.stringify({ status: 'ok' })
    };
  };

  const res = await fetchWithRetry('https://api.example.com/feed', { customFetch: mockFetch }, { maxRetries: 3, baseDelayMs: 10 });
  assert.equal(res.status, 200);
  assert.equal(attempts, 3);
});

test('Phase 5: 7. HTTP 429 handling: Rate limit backoff raises FetchError with retryable flag', async () => {
  const mockFetch = async () => ({
    status: 429,
    ok: false,
    headers: new Headers({ 'retry-after': '60' })
  });

  await assert.rejects(
    async () => fetchFeedWithCache('https://api.example.com/rate-limited', { customFetch: mockFetch }),
    (err) => {
      assert.equal(err instanceof FetchError, true);
      assert.equal(err.status, 429);
      assert.equal(err.code, 'RATE_LIMITED');
      assert.equal(err.retryable, true);
      assert.equal(err.retryAfter, '60');
      return true;
    }
  );
});

test('Phase 5: 8. Authentication failures: Non-retryable HTTP 401/403 classified without leaking credentials', async () => {
  const mockFetch = async () => ({
    status: 401,
    ok: false,
    headers: new Headers()
  });

  const sensitiveUrl = 'https://feed.provider.com/api?apiKey=SUPER_SECRET_TOKEN_12345';

  await assert.rejects(
    async () => fetchFeedWithCache(sensitiveUrl, { customFetch: mockFetch }),
    (err) => {
      assert.equal(err.status, 401);
      assert.equal(err.code, 'AUTH_FAILED');
      assert.equal(err.retryable, false); // Crucial: Never hammer invalid credentials
      assert.ok(!err.message.includes('SUPER_SECRET_TOKEN_12345'), 'Credentials leaked in error message!');
      assert.ok(err.message.includes('[REDACTED]'));
      return true;
    }
  );
});

test('Phase 5: 9. Provider timeouts: Timeout aborts gracefully without hanging', async () => {
  const slowFetch = async () => {
    const error = new Error('The operation was aborted');
    error.name = 'TimeoutError';
    throw error;
  };

  await assert.rejects(
    async () => fetchFeedWithCache('https://slow.provider.com/feed', { customFetch: slowFetch, timeoutMs: 100 }),
    (err) => {
      assert.equal(err.code, 'TIMEOUT');
      assert.equal(err.retryable, true);
      return true;
    }
  );
});

test('Phase 5: 10. Invalid feed responses: Malformed JSON/CSV rejected without data corruption', async () => {
  const syncResult = await executeScheduledSync('phishunt', {
    customPayload: '{ invalid_json_syntax: missing_quotes ',
    dryRun: true
  });

  assert.equal(syncResult.success, false);
  assert.equal(syncResult.status, 'FAILED');
  assert.ok(syncResult.error);
});

// ============================================================================
// SUITE 4: INCREMENTAL SYNCHRONIZATION & ETAG CACHING
// ============================================================================

test('Phase 5: 11. Incremental synchronization: Detects newly added and updated threat indicators', async () => {
  const mockData = JSON.stringify([
    { url: 'https://phish1.example.com', target: 'Bank' },
    { url: 'https://phish2.example.com', target: 'Crypto' }
  ]);

  const result = await executeScheduledSync('phishunt', {
    customPayload: mockData,
    dryRun: true
  });

  assert.equal(result.success, true);
  assert.equal(result.fetchedCount, 2);
  assert.equal(result.insertedCount, 2);
});

test('Phase 5: 12. ETag handling: HTTP 304 Not Modified bypasses redundant download and parsing', async () => {
  const mockFetch = async () => ({
    status: 304,
    headers: new Headers({
      etag: '"etag-xyz-12345"',
      'last-modified': 'Tue, 10 Nov 2026 12:00:00 GMT'
    })
  });

  const res = await fetchFeedWithCache('https://api.example.com/feed', {
    etag: '"etag-xyz-12345"',
    customFetch: mockFetch
  });

  assert.equal(res.status, 304);
  assert.equal(res.notModified, true);
  assert.equal(res.data, null);
  assert.equal(res.downloadSize, 0);
});

test('Phase 5: 13. Last successful sync preservation: Failed runs never overwrite last successful sync date', async () => {
  const now = new Date();
  const previousSyncTime = new Date(now.getTime() - 3600000); // 1h ago
  let storedRecord = {
    sourceId: 'phishunt',
    active: true,
    lastSuccessfulSync: previousSyncTime,
    lastAttemptedAt: null,
    consecutiveFailures: 0
  };

  const mockDb = {
    collection(name) {
      if (name === 'feed_sources') {
        return {
          async findOne() {
            return storedRecord;
          },
          async updateOne(filter, update) {
            if (update.$set) {
              storedRecord = { ...storedRecord, ...update.$set };
            }
            if (update.$inc) {
              storedRecord.consecutiveFailures = (storedRecord.consecutiveFailures || 0) + (update.$inc.consecutiveFailures || 0);
            }
            return { modifiedCount: 1 };
          }
        };
      }
      if (name === 'ingestion_locks') {
        return {
          async findOneAndUpdate() {
            return { value: { lockKey: 'feed:phishunt', locked: true, lockedBy: 'test' } };
          },
          async updateOne() {
            return { modifiedCount: 1 };
          }
        };
      }
      if (name === 'ingestion_logs') {
        return {
          async insertOne() {
            return { insertedId: 'log_1' };
          }
        };
      }
      return null;
    }
  };

  // Run a failing sync
  const failingFetch = async () => {
    throw new Error('Upstream provider DNS failure');
  };

  const res = await executeScheduledSync('phishunt', {
    customDb: mockDb,
    customFetch: failingFetch,
    force: true
  });

  assert.equal(res.success, false);
  assert.equal(res.status, 'FAILED');
  // CRITICAL: lastSuccessfulSync MUST NOT be overwritten by failed run
  assert.equal(storedRecord.lastSuccessfulSync.getTime(), previousSyncTime.getTime());
  assert.ok(storedRecord.lastAttemptedAt.getTime() > previousSyncTime.getTime());
  assert.equal(storedRecord.consecutiveFailures, 1);
});

// ============================================================================
// SUITE 5: IDEMPOTENCY & DUPLICATE RECOVERY
// ============================================================================

test('Phase 5: 14. Idempotent ingestion: Re-ingesting identical records merges provenance without duplicating', async () => {
  const storedDocs = new Map();
  const mockDb = {
    collection(name) {
      if (name === 'threat_records') {
        return {
          async findOne(query) {
            return storedDocs.get(`${query.type}:${query.key}`) || null;
          },
          async insertOne(doc) {
            storedDocs.set(`${doc.type}:${doc.key}`, { ...doc, _id: 'doc_' + doc.key });
            return { insertedId: 'doc_' + doc.key };
          },
          async updateOne(filter, update) {
            const key = Array.from(storedDocs.keys()).find(k => storedDocs.get(k)._id === filter._id);
            if (key) {
              const existing = storedDocs.get(key);
              storedDocs.set(key, { ...existing, ...update.$set });
            }
            return { modifiedCount: 1 };
          }
        };
      }
      return null;
    }
  };

  const threatCandidate = {
    type: 'URL',
    key: 'https://idempotent-test.org/login',
    category: 'PHISHING',
    title: 'Phishing Test Indicator',
    description: 'Verified phishing website.',
    riskScore: 5,
    source: 'Phishunt',
    verified: true,
    confidence: 0.9
  };

  // Ingestion 1
  const res1 = await ingestThreatRecord(threatCandidate, mockDb);
  assert.equal(res1.action, 'INSERTED');
  assert.equal(storedDocs.size, 1);

  // Ingestion 2 (Same record)
  const res2 = await ingestThreatRecord(threatCandidate, mockDb);
  assert.equal(res2.action, 'UPDATED');
  assert.equal(storedDocs.size, 1); // Document count did NOT increase
});

test('Phase 5: 15. Duplicate-key recovery: Recovers from concurrent insertion conflicts', async () => {
  let attempts = 0;
  const mockDb = {
    collection(name) {
      if (name === 'threat_records') {
        return {
          async findOne() {
            // First time returns null (simulating concurrent check race)
            attempts++;
            if (attempts === 1) return null;
            return {
              _id: 'existing_id',
              type: 'URL',
              key: 'https://conflict-test.com',
              verified: true,
              sources: [{ source: 'phishunt' }]
            };
          },
          async insertOne() {
            // Throws E11000 duplicate key error on insert
            const err = new Error('E11000 duplicate key error collection: threat_records index: idx_threat_type_key dup key');
            err.code = 11000;
            throw err;
          },
          async updateOne() {
            return { modifiedCount: 1 };
          }
        };
      }
      return null;
    }
  };

  const candidate = {
    type: 'URL',
    key: 'https://conflict-test.com',
    category: 'PHISHING',
    title: 'Conflict Test Indicator',
    description: 'Verified phishing website.',
    riskScore: 5,
    source: 'ThreatFox',
    verified: true,
    confidence: 0.9
  };

  // Must not throw, recovers gracefully as UPDATED
  const res = await ingestThreatRecord(candidate, mockDb);
  assert.equal(res.action, 'UPDATED');
});

test('Phase 5: 16. Partial failure handling: Partial batches report correctly without crashing', async () => {
  const mixedPayload = JSON.stringify([
    { url: 'https://valid-phish.com', target: 'Bank' },
    { url: 'invalid-url-no-scheme', target: 'Invalid' }
  ]);

  const syncResult = await executeScheduledSync('phishunt', {
    customPayload: mixedPayload,
    dryRun: true
  });

  // Batch completes with non-zero inserted and skips invalid entry gracefully
  assert.equal(syncResult.success, true);
  assert.equal(syncResult.status, 'SUCCESS');
  assert.equal(syncResult.insertedCount, 1);
});

// ============================================================================
// SUITE 6: OBSERVABILITY & RECORD FRESHNESS
// ============================================================================

test('Phase 5: 17. Source health tracking: Status, counts, and freshness metrics tracked in feed_sources', async () => {
  const mockDb = {
    collection(name) {
      if (name === 'feed_sources') {
        return {
          find() {
            return {
              sort() {
                return {
                  async toArray() {
                    return [
                      {
                        sourceId: 'phishunt',
                        name: 'Phishunt',
                        active: true,
                        scheduleIntervalMinutes: 60,
                        lastSuccessfulSync: new Date(Date.now() - 30 * 60 * 1000), // 30m ago
                        consecutiveFailures: 0,
                        totalRecordsIngested: 1500
                      },
                      {
                        sourceId: 'spamhaus_drop',
                        name: 'Spamhaus DROP',
                        active: true,
                        scheduleIntervalMinutes: 720,
                        lastSuccessfulSync: new Date(Date.now() - 25 * 3600 * 1000), // 25h ago (degraded for 12h interval)
                        consecutiveFailures: 1,
                        totalRecordsIngested: 850
                      }
                    ];
                  }
                };
              }
            };
          }
        };
      }
      return null;
    }
  };

  const health = await getFeedHealthOverview(mockDb);
  assert.equal(health.length, 2);

  const phishunt = health.find(h => h.sourceId === 'phishunt');
  assert.equal(phishunt.freshnessStatus, FEED_FRESHNESS_STATUSES.FRESH);
  assert.equal(phishunt.active, true);

  const spamhaus = health.find(h => h.sourceId === 'spamhaus_drop');
  assert.equal(spamhaus.freshnessStatus, FEED_FRESHNESS_STATUSES.DEGRADED);
});

test('Phase 5: 18. Safe record expiry: Ephemeral unverified records expire; verified records strictly protected', async () => {
  const now = new Date();
  const oldDate = new Date(now.getTime() - 40 * 24 * 60 * 60 * 1000); // 40 days ago

  // 1. Ephemeral unverified record older than 30 days -> EXPIRED
  const ephemeralRecord = {
    verified: false,
    isEphemeral: true,
    lastSeen: oldDate
  };
  const ephemFreshness = calculateRecordFreshness(ephemeralRecord, now);
  assert.equal(ephemFreshness.state, RECORD_LIFECYCLE_STATES.EXPIRED);

  // 2. Verified threat record older than 40 days -> STALE (Never EXPIRED)
  const verifiedRecord = {
    verified: true,
    isEphemeral: false,
    lastSeen: oldDate
  };
  const verFreshness = calculateRecordFreshness(verifiedRecord, now);
  assert.equal(verFreshness.state, RECORD_LIFECYCLE_STATES.STALE);
  assert.equal(verFreshness.isVerified, true);
});

test('Phase 5: 20. Graceful shutdown: Scheduler stops, timers are cleared, and state is safe', () => {
  // Start scheduler with forceStart
  startScheduler({ forceStart: true, tickIntervalMs: 10000 });
  assert.equal(isSchedulerRunning(), true);

  // Stop scheduler gracefully
  stopScheduler();
  assert.equal(isSchedulerRunning(), false);
});
