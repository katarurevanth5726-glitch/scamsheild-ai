/**
 * ScamShield AI - Memory Safety, Bounded Ingestion & Scheduler Concurrency Tests
 *
 * Verifies production-safety fixes for Render Free tier heap limits:
 * 1. Oversized feed responses rejected via Content-Length and streaming byte counter BEFORE buffering full payload.
 * 2. Line-delimited streaming cap stops reading large text feeds without OOM.
 * 3. Malformed and unexpected feed payloads rejected cleanly without crashes or retries.
 * 4. Bounded batch ingestion (arrays, iterables, streaming text/JSON/NDJSON) preserves deduplication,
 *    corroboration, provenance, validation, and bounded error audit logs.
 * 5. Single-flight scheduler tick guard prevents overlapping ticks.
 * 6. Concurrency guard caps active feed jobs at MAX_CONCURRENT_FEED_JOBS.
 * 7. Lock release, heartbeat timer cleanup, and state reset occur reliably on failures and shutdown.
 */

process.env.NODE_ENV = 'test';

import test from 'node:test';
import assert from 'node:assert/strict';
import {
  fetchFeedWithCache,
  fetchWithRetry,
  readResponseTextWithLimit,
  FetchError,
  DEFAULT_MAX_SIZE_BYTES
} from '../services/feed-fetcher.service.mjs';
import {
  runIngestionBatch,
  runChunkedIngestion,
  runBoundedFeedIngestion,
  MAX_LOG_ERRORS
} from '../services/ingestion.service.mjs';
import {
  executeScheduledSync,
  tickScheduler,
  startScheduler,
  stopScheduler,
  isTickRunning,
  getSchedulerRuntimeState,
  MAX_CONCURRENT_FEED_JOBS
} from '../services/scheduler.service.mjs';
import { getLockStatus, releaseLock } from '../services/distributed-lock.service.mjs';
import { PhishuntAdapter } from '../services/adapters/phishunt.adapter.mjs';
import { PhishingDatabaseAdapter } from '../services/adapters/phishing-database.adapter.mjs';
import { SpamhausDropAdapter } from '../services/adapters/spamhaus-drop.adapter.mjs';
import { ThreatFoxAdapter } from '../services/adapters/threatfox.adapter.mjs';

function createMockDb() {
  const store = {
    threat_records: [],
    feed_sources: [],
    ingestion_logs: [],
    ingestion_locks: [],
    network_ranges: []
  };

  return {
    _store: store,
    collection(name) {
      if (!store[name]) store[name] = [];
      return {
        async findOne(query = {}) {
          return store[name].find(doc =>
            Object.entries(query).every(([k, v]) => doc[k] === v)
          ) || null;
        },
        find(query = {}) {
          const results = store[name].filter(doc => {
            for (const [k, v] of Object.entries(query)) {
              if (k === '$or' && Array.isArray(v)) {
                const matchedOr = v.some(cond => {
                  if (cond.nextRunAt === null) return doc.nextRunAt === null || doc.nextRunAt === undefined;
                  if (cond.nextRunAt?.$lte) return doc.nextRunAt && new Date(doc.nextRunAt) <= new Date(cond.nextRunAt.$lte);
                  return false;
                });
                if (!matchedOr) return false;
              } else if (doc[k] !== v) {
                return false;
              }
            }
            return true;
          });
          return {
            sort() {
              return {
                async toArray() { return results; }
              };
            },
            async toArray() { return results; }
          };
        },
        async insertOne(doc) {
          const copy = { ...doc, _id: doc._id || `id_${store[name].length + 1}` };
          store[name].push(copy);
          return { insertedId: copy._id, acknowledged: true };
        },
        async updateOne(filter, update, opts = {}) {
          let doc = store[name].find(d => {
            if (filter._id) return d._id === filter._id;
            if (filter.lockKey && filter.lockedBy) return d.lockKey === filter.lockKey && d.lockedBy === filter.lockedBy;
            if (filter.lockKey) return d.lockKey === filter.lockKey;
            if (filter.sourceId) return d.sourceId === filter.sourceId;
            if (filter.cidr) return d.cidr === filter.cidr;
            return false;
          });
          if (!doc && opts.upsert) {
            doc = { ...filter };
            store[name].push(doc);
          }
          if (!doc) return { matchedCount: 0, modifiedCount: 0 };
          if (update.$set) {
            for (const [k, v] of Object.entries(update.$set)) {
              if (k.startsWith('metadata.')) {
                const sub = k.slice('metadata.'.length);
                doc.metadata = doc.metadata || {};
                doc.metadata[sub] = v;
              } else {
                doc[k] = v;
              }
            }
          }
          if (update.$inc) {
            for (const [k, v] of Object.entries(update.$inc)) {
              doc[k] = (doc[k] || 0) + v;
            }
          }
          return { matchedCount: 1, modifiedCount: 1 };
        },
        async findOneAndUpdate(filter, update, opts = {}) {
          let doc = store[name].find(d => d.lockKey === filter.lockKey);
          const now = new Date();
          const available = !doc || !doc.locked || (doc.expiresAt && new Date(doc.expiresAt) < now) || doc.lockedBy === update.$set?.lockedBy;
          if (!available) return { value: doc };
          if (!doc && opts.upsert) {
            doc = { lockKey: filter.lockKey };
            store[name].push(doc);
          }
          if (doc && update.$set) Object.assign(doc, update.$set);
          return { value: doc };
        }
      };
    }
  };
}

// ============================================================================
// 1. OVERSIZED FEED RESPONSE PROTECTION
// ============================================================================

test('Memory Safety: DEFAULT_MAX_SIZE_BYTES is conservative for Render Free tier', () => {
  assert.ok(DEFAULT_MAX_SIZE_BYTES <= 10 * 1024 * 1024, `Expected <= 10MB, got ${DEFAULT_MAX_SIZE_BYTES}`);
});

test('Memory Safety: Rejects oversized Content-Length before reading response stream', async () => {
  let readerCalled = false;
  const mockFetch = async () => ({
    status: 200,
    ok: true,
    headers: new Headers({
      'content-type': 'application/json',
      'content-length': String(25 * 1024 * 1024)
    }),
    body: {
      getReader() {
        readerCalled = true;
        return {
          async read() { return { done: true }; },
          async cancel() {}
        };
      },
      async cancel() {}
    }
  });

  await assert.rejects(
    () => fetchFeedWithCache('https://example.com/huge.json', {
      maxSizeBytes: 1024,
      customFetch: mockFetch
    }),
    (err) => {
      assert.equal(err instanceof FetchError, true);
      assert.equal(err.code, 'PAYLOAD_TOO_LARGE');
      assert.equal(err.retryable, false);
      return true;
    }
  );
  assert.equal(readerCalled, false, 'Stream reader must not be read when Content-Length exceeds limit');
});

test('Memory Safety: Aborts streaming response mid-flight before exceeding maxSizeBytes (no Content-Length)', async () => {
  let chunksPulled = 0;
  let streamCancelled = false;
  let abortTriggered = false;

  const mockFetch = async (url, init) => {
    init.signal.addEventListener('abort', () => { abortTriggered = true; });
    const chunk = new Uint8Array(600); // 600 bytes per chunk
    chunk.fill(65); // 'A'

    const stream = new ReadableStream({
      pull(controller) {
        chunksPulled++;
        if (chunksPulled > 100) {
          controller.close();
          return;
        }
        controller.enqueue(chunk);
      },
      cancel() {
        streamCancelled = true;
      }
    });

    return {
      status: 200,
      ok: true,
      headers: new Headers({ 'content-type': 'text/plain' }),
      body: stream
    };
  };

  await assert.rejects(
    () => fetchWithRetry('https://example.com/chunked-huge.txt', {
      maxSizeBytes: 1000,
      customFetch: mockFetch
    }, { maxRetries: 2, baseDelayMs: 5 }),
    (err) => {
      assert.equal(err instanceof FetchError, true);
      assert.equal(err.code, 'PAYLOAD_TOO_LARGE');
      assert.equal(err.retryable, false);
      return true;
    }
  );

  assert.ok(chunksPulled <= 3, `Expected early abort after ~2 chunks, pulled ${chunksPulled}`);
  assert.equal(streamCancelled, true, 'ReadableStream must be cancelled on size limit overflow');
  assert.equal(abortTriggered, true, 'AbortController must abort underlying request');
});

test('Memory Safety: maxLines streaming cap stops reading large line-delimited feeds early', async () => {
  let chunksPulled = 0;
  let streamCancelled = false;
  const encoder = new TextEncoder();

  const stream = new ReadableStream({
    pull(controller) {
      chunksPulled++;
      if (chunksPulled > 50) {
        controller.close();
        return;
      }
      const block = Array.from({ length: 10 }, (_, i) => `evil-${chunksPulled}-${i}.example.com`).join('\n') + '\n';
      controller.enqueue(encoder.encode(block));
    },
    cancel() {
      streamCancelled = true;
    }
  });

  const res = {
    status: 200,
    ok: true,
    headers: new Headers({ 'content-type': 'text/plain' }),
    body: stream
  };

  const result = await readResponseTextWithLimit(res, 1024 * 1024, { maxLines: 15 });
  assert.equal(result.truncatedByLines, true);
  assert.equal(streamCancelled, true);
  assert.equal(result.text.trim().split('\n').length, 15);
  assert.ok(chunksPulled <= 3);
});

// ============================================================================
// 2. MALFORMED & UNEXPECTED FEED RESPONSES
// ============================================================================

test('Malformed Payloads: Rejects non-string text, invalid JSON, unexpected objects, and missing bodies safely', async () => {
  // 1. Response missing body and text()
  await assert.rejects(
    () => fetchFeedWithCache('https://example.com/empty', {
      customFetch: async () => ({ status: 200, ok: true, headers: new Headers() })
    }),
    (err) => err instanceof FetchError && err.code === 'INVALID_RESPONSE' && err.retryable === false
  );

  // 2. Non-string text() return
  await assert.rejects(
    () => fetchFeedWithCache('https://example.com/bad-text', {
      customFetch: async () => ({
        status: 200,
        ok: true,
        headers: new Headers({ 'content-type': 'application/json' }),
        text: async () => ({ unexpected: 'object' })
      })
    }),
    (err) => err instanceof FetchError && err.code === 'INVALID_PAYLOAD' && err.retryable === false
  );

  // 3. Invalid Content-Type cancels body and throws non-retryable error
  let bodyCancelled = false;
  await assert.rejects(
    () => fetchFeedWithCache('https://example.com/html-error-page', {
      expectedContentType: 'application/json',
      customFetch: async () => ({
        status: 200,
        ok: true,
        headers: new Headers({ 'content-type': 'text/html' }),
        body: { cancel: async () => { bodyCancelled = true; } }
      })
    }),
    (err) => err instanceof FetchError && err.code === 'INVALID_CONTENT_TYPE'
  );
  assert.equal(bodyCancelled, true);

  // 4. Adapter parsing on malformed inputs never crashes
  assert.deepEqual(new PhishuntAdapter().parse(null), []);
  assert.deepEqual(new PhishuntAdapter().parse({ unexpected: 123 }), []);
  assert.deepEqual(new PhishingDatabaseAdapter().parse(null), []);
  assert.deepEqual(new ThreatFoxAdapter({ requireKeyStrict: false }).parse('not-an-object'), []);
  assert.deepEqual(new SpamhausDropAdapter().parse('garbage line without cidr\n{broken json'), []);
});

test('Malformed Payloads: executeScheduledSync marks malformed JSON as FAILED and releases lock', async () => {
  const db = createMockDb();
  const res = await executeScheduledSync('phishunt', {
    customDb: db,
    customFetch: async () => ({
      status: 200,
      ok: true,
      headers: new Headers({ 'content-type': 'application/json' }),
      text: async () => '{bad json'
    })
  });

  assert.equal(res.success, false);
  assert.equal(res.status, 'FAILED');
  assert.ok(res.error);

  const lockDoc = await getLockStatus('feed:phishunt', db);
  assert.equal(lockDoc.locked, false, 'Distributed lock must be released after parse failure');
  assert.equal(getSchedulerRuntimeState().activeTimerCount, 0);
  assert.equal(getSchedulerRuntimeState().activeRunningJobCount, 0);
});

// ============================================================================
// 3. BOUNDED BATCH INGESTION, DEDUPLICATION, CORROBORATION & LOGGING
// ============================================================================

test('Batch Processing: runBoundedFeedIngestion processes 600 records in 250-record batches with deduplication & provenance', async () => {
  const db = createMockDb();
  const adapter = new PhishuntAdapter();

  const items = [];
  for (let i = 0; i < 600; i++) {
    items.push({
      url: `https://batch-phish-${i}.example.com/login`,
      domain: `batch-phish-${i}.example.com`,
      company: 'TestBank',
      verdict: 'high',
      malicious_google: true,
      uuid: `uuid-${i}`
    });
  }
  // Add an intra-feed duplicate across batch boundary
  items.push({
    url: 'https://batch-phish-5.example.com/login',
    domain: 'batch-phish-5.example.com',
    company: 'TestBank',
    verdict: 'high',
    malicious_google: true,
    uuid: 'uuid-dup'
  });

  const summary = await runBoundedFeedIngestion(adapter, JSON.stringify(items), {
    customDb: db,
    batchSize: 250,
    isJson: true
  });

  assert.equal(summary.fetchedCount, 600);
  assert.equal(summary.insertedCount, 600);
  assert.equal(summary.chunksCount, 3); // 250 + 250 + 100
  assert.equal(db._store.threat_records.length, 600);
  assert.equal(db._store.ingestion_logs.length, 3);

  // Re-ingest overlapping domain from another independent source -> corroboration & provenance merge preserved
  const db2Adapter = new PhishingDatabaseAdapter();
  const secondSummary = await runBoundedFeedIngestion(db2Adapter, 'batch-phish-5.example.com\n', {
    customDb: db,
    batchSize: 250,
    isJson: false
  });
  assert.equal(secondSummary.updatedCount, 1);

  const stored = db._store.threat_records.find(r => r.key === 'batch-phish-5.example.com');
  assert.equal(stored.verified, true, 'Safeguard 1: verified record must not be downgraded');
  assert.equal(stored.sources.length, 2, 'Safeguard 2: multi-source provenance preserved');
});

test('Batch Processing: runChunkedIngestion supports iterable generators and caps logged errors at MAX_LOG_ERRORS', async () => {
  const db = createMockDb();
  const adapter = new PhishuntAdapter();

  function* candidateGenerator() {
    for (let i = 0; i < 80; i++) {
      yield {
        type: 'URL',
        key: '', // invalid key -> skipped with validation error
        category: 'PHISHING_DOMAIN',
        title: 'Invalid',
        description: 'Missing key',
        riskScore: 4,
        source: 'phishunt'
      };
    }
  }

  const chunkRes = await runChunkedIngestion(adapter, candidateGenerator(), {
    customDb: db,
    batchSize: 250,
    retainBatchSummaries: true
  });

  assert.equal(chunkRes.totalFetched, 80);
  assert.equal(chunkRes.totalSkipped, 80);
  assert.equal(chunkRes.chunksCount, 1);
  assert.equal(chunkRes.batchSummaries[0].errors.length, MAX_LOG_ERRORS);
});

test('Batch Processing: Spamhaus DROP NDJSON ingests via bounded batches without single-JSON crash', async () => {
  const db = createMockDb();
  const ndjson = [
    '{"cidr":"198.51.100.0/24","sblid":"SBL100","rir":"arin"}',
    '{"cidr":"203.0.113.0/24","sblid":"SBL200","rir":"ripe"}',
    '{"type":"metadata","timestamp":12345}'
  ].join('\n');

  const res = await executeScheduledSync('spamhaus_drop', {
    customDb: db,
    customPayload: ndjson
  });

  assert.equal(res.success, true);
  assert.equal(res.status, 'SUCCESS');
  assert.equal(res.fetchedCount, 2);
  assert.equal(res.insertedCount, 2);
  assert.equal(db._store.network_ranges.length, 2);
});

// ============================================================================
// 4. SCHEDULER SINGLE-FLIGHT GUARD, CONCURRENCY LIMIT & CLEANUP
// ============================================================================

test('Scheduler Safety: Single-flight tick guard blocks overlapping tickScheduler calls and resets on error', async () => {
  const db = createMockDb();
  await db.collection('feed_sources').insertOne({
    sourceId: 'phishunt',
    active: true,
    nextRunAt: new Date(Date.now() - 60000)
  });

  let fetchCount = 0;
  let releaseFirstFetch;
  const firstFetchBlocked = new Promise(resolve => { releaseFirstFetch = resolve; });

  const slowFetch = async () => {
    fetchCount++;
    await firstFetchBlocked;
    return {
      status: 200,
      ok: true,
      headers: new Headers({ 'content-type': 'application/json' }),
      text: async () => JSON.stringify([{ url: 'https://single-flight-test.com', domain: 'single-flight-test.com' }])
    };
  };

  // Start tick #1 (will block on slowFetch)
  const tick1Promise = tickScheduler({ customDb: db, customFetch: slowFetch });

  // Wait a microtask so tick1 enters slowFetch
  await new Promise(r => setTimeout(r, 15));
  assert.equal(isTickRunning(), true);

  // Start overlapping tick #2 while tick #1 is still running -> must immediately return []
  const tick2Results = await tickScheduler({ customDb: db, customFetch: slowFetch });
  assert.deepEqual(tick2Results, []);
  assert.equal(fetchCount, 1, 'Overlapping tick must not start a second fetch');

  // Unblock tick #1 and verify state resets cleanly
  releaseFirstFetch();
  const tick1Results = await tick1Promise;
  assert.equal(tick1Results.length, 1);
  assert.equal(tick1Results[0].status, 'SUCCESS');
  assert.equal(isTickRunning(), false);
  assert.equal(getSchedulerRuntimeState().activeRunningJobCount, 0);
});

test('Scheduler Safety: Concurrency limit prevents more than MAX_CONCURRENT_FEED_JOBS running simultaneously', async () => {
  const db = createMockDb();
  let releaseSlowJob;
  const slowGate = new Promise(r => { releaseSlowJob = r; });

  const slowFetch = async () => {
    await slowGate;
    return {
      status: 200,
      ok: true,
      headers: new Headers({ 'content-type': 'application/json' }),
      text: async () => '[]'
    };
  };

  const job1 = executeScheduledSync('phishunt', { customDb: db, customFetch: slowFetch });
  await new Promise(r => setTimeout(r, 15));

  assert.equal(getSchedulerRuntimeState().activeRunningJobCount, MAX_CONCURRENT_FEED_JOBS);

  // Second concurrent sync for a DIFFERENT source must be skipped while job1 holds the slot
  const job2 = await executeScheduledSync('urlhaus', { customDb: db, customFetch: slowFetch });
  assert.equal(job2.status, 'SKIPPED');
  assert.match(job2.error, /Maximum concurrent feed jobs/);

  releaseSlowJob();
  const res1 = await job1;
  assert.equal(res1.status, 'SUCCESS');
  assert.equal(getSchedulerRuntimeState().activeRunningJobCount, 0);
});

test('Scheduler Safety: Failure cleanup releases locks, clears timers, and allows subsequent ticks', async () => {
  const db = createMockDb();
  await db.collection('feed_sources').insertOne({
    sourceId: 'phishunt',
    active: true,
    nextRunAt: new Date(Date.now() - 60000)
  });

  const failingFetch = async () => {
    throw new Error('Simulated fatal network crash');
  };

  const tickResults = await tickScheduler({ customDb: db, customFetch: failingFetch });
  assert.equal(tickResults.length, 1);
  assert.equal(tickResults[0].status, 'FAILED');
  assert.equal(isTickRunning(), false);
  assert.equal(getSchedulerRuntimeState().activeTimerCount, 0);
  assert.equal(getSchedulerRuntimeState().activeLockCount, 0);
  assert.equal(getSchedulerRuntimeState().activeRunningJobCount, 0);

  const lockDoc = await getLockStatus('feed:phishunt', db);
  assert.equal(lockDoc.locked, false, 'Lock must be released on failure');

  // Subsequent tick can acquire lock and succeed
  await db.collection('feed_sources').updateOne(
    { sourceId: 'phishunt' },
    { $set: { nextRunAt: new Date(Date.now() - 1000) } }
  );

  const recoveryResults = await tickScheduler({
    customDb: db,
    customFetch: async () => ({
      status: 200,
      ok: true,
      headers: new Headers({ 'content-type': 'application/json' }),
      text: async () => JSON.stringify([{ url: 'https://recovered-phish.org', domain: 'recovered-phish.org' }])
    })
  });
  assert.equal(recoveryResults.length, 1);
  assert.equal(recoveryResults[0].status, 'SUCCESS');
});

test('Scheduler Safety: stopScheduler clears all timers and resets runtime state', async () => {
  const db = createMockDb();
  startScheduler({ forceStart: true, tickIntervalMs: 5000, customDb: db });
  assert.equal(getSchedulerRuntimeState().isRunning, true);

  stopScheduler();
  const state = getSchedulerRuntimeState();
  assert.equal(state.isRunning, false);
  assert.equal(state.isTickInProgress, false);
  assert.equal(state.activeTimerCount, 0);
  assert.equal(state.activeLockCount, 0);
  assert.equal(state.activeRunningJobCount, 0);
});
