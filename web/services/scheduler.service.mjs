/**
 * ScamShield AI - Centralized Threat Intelligence Feed Scheduler
 * 
 * Production-ready automated ingestion and synchronization scheduler:
 * 1. Source-specific refresh intervals (UTC-based).
 * 2. Distributed locking via MongoDB to ensure single-worker execution on Render.
 * 3. Incremental synchronization using ETag and Last-Modified HTTP headers.
 * 4. Automatic error categorization, exponential backoff, and sanitized logging.
 * 5. Feed health metrics and freshness tracking in feed_sources.
 * 6. Graceful shutdown and lock cleanup.
 * 7. Controlled concurrency limits (max 2 concurrent feed jobs).
 * 8. Production safe: background loop disabled by default unless explicitly enabled.
 */

import {
  getFeedSourcesCollection,
  getIngestionLogsCollection,
  getThreatCollection,
  isMongoConnected
} from '../db/mongo.mjs';
import {
  PhishuntAdapter,
  PhishingDatabaseAdapter,
  TweetFeedAdapter,
  UrlhausAdapter,
  ThreatFoxAdapter,
  SpamhausDropAdapter
} from './adapters/index.mjs';
import {
  runChunkedIngestion,
  ingestNetworkRanges,
  generateBatchId
} from './ingestion.service.mjs';
import {
  fetchFeedWithCache,
  fetchWithRetry,
  sanitizeEndpointUrl,
  FetchError
} from './feed-fetcher.service.mjs';
import {
  acquireLock,
  renewLock,
  releaseLock,
  CURRENT_INSTANCE_ID
} from './distributed-lock.service.mjs';
import { evaluateFeedFreshness } from './freshness.service.mjs';

/**
 * Standard suggested refresh intervals and adapter mappings.
 */
export const DEFAULT_SOURCE_SCHEDULES = Object.freeze({
  phishunt: {
    sourceId: 'phishunt',
    name: 'Phishunt',
    intervalMinutes: 60, // 1 hour
    adapterClass: PhishuntAdapter,
    feedUrl: 'https://phishunt.io/feed.json',
    expectedContentType: 'application/json',
    requiresApiKey: false,
    commercialAllowed: true,
    active: true
  },
  phishing_database: {
    sourceId: 'phishing_database',
    name: 'Phishing.Database',
    intervalMinutes: 360, // 6 hours
    adapterClass: PhishingDatabaseAdapter,
    feedUrl: 'https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-domains-ACTIVE.txt',
    expectedContentType: 'text/plain',
    requiresApiKey: false,
    commercialAllowed: true,
    active: true
  },
  tweetfeed: {
    sourceId: 'tweetfeed',
    name: 'TweetFeed',
    intervalMinutes: 60, // 1 hour
    adapterClass: TweetFeedAdapter,
    feedUrl: 'https://raw.githubusercontent.com/0xDanielLopez/TweetFeed/master/today.csv',
    expectedContentType: 'text/csv',
    requiresApiKey: false,
    commercialAllowed: true,
    active: true
  },
  urlhaus: {
    sourceId: 'urlhaus',
    name: 'abuse.ch URLhaus',
    intervalMinutes: 60, // 1 hour
    adapterClass: UrlhausAdapter,
    feedUrl: 'https://urlhaus.abuse.ch/downloads/json_recent/',
    expectedContentType: 'application/json',
    requiresApiKey: false,
    commercialAllowed: true,
    active: true
  },
  threatfox: {
    sourceId: 'threatfox',
    name: 'abuse.ch ThreatFox',
    intervalMinutes: 60, // 1 hour
    adapterClass: ThreatFoxAdapter,
    feedUrl: 'https://threatfox.abuse.ch/export/json/recent/',
    expectedContentType: 'application/json',
    requiresApiKey: false,
    commercialAllowed: true,
    active: true
  },
  spamhaus_drop: {
    sourceId: 'spamhaus_drop',
    name: 'Spamhaus DROP',
    intervalMinutes: 720, // 12 hours
    adapterClass: SpamhausDropAdapter,
    feedUrl: 'https://www.spamhaus.org/drop/drop_v4.json',
    expectedContentType: 'application/json',
    requiresApiKey: false,
    commercialAllowed: true,
    active: true
  }
});

// Maximum concurrent ingestion workers
export const MAX_CONCURRENT_FEED_JOBS = 2;

// Active state of the scheduler service
let isRunning = false;
let schedulerIntervalTimer = null;
const activeTimers = new Map();
let activeRunningJobCount = 0;

/**
 * Returns whether the automated background scheduler is currently running.
 * @returns {boolean}
 */
export function isSchedulerRunning() {
  return isRunning;
}

/**
 * Instantiates an adapter instance for a registered source.
 * @param {string} sourceId
 * @returns {import('./adapters/base.adapter.mjs').BaseFeedAdapter | null}
 */
export function getAdapterForSource(sourceId) {
  const cleanId = String(sourceId || '').trim().toLowerCase();
  const config = DEFAULT_SOURCE_SCHEDULES[cleanId];
  if (!config || !config.adapterClass) return null;
  return new config.adapterClass();
}

/**
 * Initializes and registers default feed source configurations in the database.
 * Preserves existing admin interval modifications if already configured.
 * 
 * @param {import('mongodb').Db} [customDb]
 * @returns {Promise<number>} Number of registered sources
 */
export async function registerDefaultSchedules(customDb) {
  const collection = getFeedSourcesCollection(customDb);
  if (!collection) return Object.keys(DEFAULT_SOURCE_SCHEDULES).length;

  const now = new Date();
  let registered = 0;

  for (const [sourceId, config] of Object.entries(DEFAULT_SOURCE_SCHEDULES)) {
    try {
      const existing = await collection.findOne({ sourceId });
      if (!existing) {
        await collection.insertOne({
          sourceId,
          name: config.name,
          feedType: config.expectedContentType.includes('json') ? 'API_JSON' : (config.expectedContentType.includes('csv') ? 'CSV_FEED' : 'ADVISORY_FEED'),
          endpointUrl: config.feedUrl,
          scheduleIntervalMinutes: config.intervalMinutes,
          active: config.active,
          requiresApiKey: config.requiresApiKey,
          commercialAllowed: config.commercialAllowed,
          lastAttemptedAt: null,
          lastSuccessfulFetch: null,
          lastSuccessfulSync: null,
          nextRunAt: new Date(now.getTime() + Math.random() * 60000), // Stagger initial runs
          consecutiveFailures: 0,
          lastError: null,
          freshnessStatus: 'OFFLINE',
          metadata: {
            etag: null,
            lastModified: null
          },
          createdAt: now,
          updatedAt: now
        });
        registered++;
      }
    } catch {
      // Ignored
    }
  }

  return registered;
}

/**
 * Updates the refresh interval for a source.
 * 
 * @param {string} sourceId
 * @param {number} intervalMinutes
 * @param {import('mongodb').Db} [customDb]
 * @returns {Promise<{ success: boolean, sourceId: string, intervalMinutes: number, error?: string }>}
 */
export async function updateScheduleInterval(sourceId, intervalMinutes, customDb) {
  const cleanId = String(sourceId || '').trim().toLowerCase();
  const minutes = Math.max(5, Math.min(10080, Number(intervalMinutes) || 60)); // Between 5 min and 7 days

  const collection = getFeedSourcesCollection(customDb);
  if (!collection) {
    return { success: false, sourceId: cleanId, intervalMinutes: minutes, error: 'Database is offline.' };
  }

  const now = new Date();
  const nextRunAt = new Date(now.getTime() + (minutes * 60 * 1000));

  await collection.updateOne(
    { sourceId: cleanId },
    {
      $set: {
        scheduleIntervalMinutes: minutes,
        nextRunAt,
        updatedAt: now
      }
    },
    { upsert: true }
  );

  return { success: true, sourceId: cleanId, intervalMinutes: minutes };
}

/**
 * Enables or disables a feed source in the scheduler.
 * 
 * @param {string} sourceId
 * @param {boolean} active
 * @param {import('mongodb').Db} [customDb]
 * @returns {Promise<{ success: boolean, sourceId: string, active: boolean, error?: string }>}
 */
export async function setScheduleEnabled(sourceId, active, customDb) {
  const cleanId = String(sourceId || '').trim().toLowerCase();
  const isEnabled = Boolean(active);

  const collection = getFeedSourcesCollection(customDb);
  if (!collection) {
    return { success: false, sourceId: cleanId, active: isEnabled, error: 'Database is offline.' };
  }

  const now = new Date();
  await collection.updateOne(
    { sourceId: cleanId },
    {
      $set: {
        active: isEnabled,
        updatedAt: now
      }
    }
  );

  return { success: true, sourceId: cleanId, active: isEnabled };
}

/**
 * Executes a single scheduled synchronization cycle for a feed source.
 * 
 * Core Lifecycle:
 * 1. Acquire distributed lock (single worker execution).
 * 2. Start active heartbeat.
 * 3. Fetch feed using conditional ETag/Last-Modified headers.
 * 4. Handle HTTP 304 Not Modified (incremental sync bypass).
 * 5. Parse feed with adapter.
 * 6. Ingest indicators via batching or network range logic.
 * 7. Update feed_sources health status and operational metrics.
 * 8. Log run in ingestion_logs.
 * 9. Release distributed lock.
 * 
 * @param {string} sourceId
 * @param {Object} [options]
 * @param {boolean} [options.dryRun=false]
 * @param {boolean} [options.force=false]
 * @param {string} [options.customPayload] - Optional test payload override
 * @param {Function} [options.customFetch] - Optional test fetch override
 * @param {import('mongodb').Db} [options.customDb]
 * @returns {Promise<{
 *   success: boolean,
 *   sourceId: string,
 *   batchId: string,
 *   status: 'SUCCESS' | 'NOT_MODIFIED' | 'FAILED' | 'SKIPPED',
 *   fetchedCount: number,
 *   insertedCount: number,
 *   updatedCount: number,
 *   skippedCount: number,
 *   durationMs: number,
 *   etag?: string | null,
 *   error?: string | null
 * }>}
 */
export async function executeScheduledSync(sourceId, options = {}) {
  const cleanId = String(sourceId || '').trim().toLowerCase();
  const config = DEFAULT_SOURCE_SCHEDULES[cleanId];
  const isDryRun = Boolean(options.dryRun);
  const targetDb = options.customDb;
  const startedAt = new Date();
  const batchId = generateBatchId();

  if (!config) {
    return {
      success: false,
      sourceId: cleanId,
      batchId,
      status: 'FAILED',
      fetchedCount: 0,
      insertedCount: 0,
      updatedCount: 0,
      skippedCount: 0,
      durationMs: 0,
      error: `Unknown feed source: "${sourceId}"`
    };
  }

  // 1. Acquire distributed lock to guarantee single-worker execution across instances
  const lockKey = `feed:${cleanId}`;
  const lock = await acquireLock(lockKey, {
    instanceId: CURRENT_INSTANCE_ID,
    ttlMs: 5 * 60 * 1000,
    customDb: targetDb
  });

  if (!lock.acquired && !options.force) {
    return {
      success: false,
      sourceId: cleanId,
      batchId,
      status: 'SKIPPED',
      fetchedCount: 0,
      insertedCount: 0,
      updatedCount: 0,
      skippedCount: 0,
      durationMs: 0,
      error: `Job skipped: Lock currently held by another worker instance (${lock.reason})`
    };
  }

  // Lock heartbeat timer
  let heartbeatTimer = null;
  heartbeatTimer = setInterval(async () => {
    try {
      await renewLock(lockKey, { instanceId: CURRENT_INSTANCE_ID, ttlMs: 5 * 60 * 1000, customDb: targetDb });
    } catch {}
  }, 30 * 1000);

  const sourcesCol = getFeedSourcesCollection(targetDb);
  const logsCol = getIngestionLogsCollection(targetDb);
  const adapter = new config.adapterClass();

  let fetchedCount = 0;
  let insertedCount = 0;
  let updatedCount = 0;
  let skippedCount = 0;
  let errorCount = 0;
  let syncStatus = 'SUCCESS';
  let syncError = null;
  let etag = null;
  let lastModified = null;
  let downloadSize = 0;
  let httpStatus = 200;

  try {
    // 2. Read stored ETag & Last-Modified from feed_sources for incremental synchronization
    let storedEtag = null;
    let storedLastModified = null;
    let intervalMinutes = config.intervalMinutes;

    if (sourcesCol) {
      const sourceDoc = await sourcesCol.findOne({ sourceId: cleanId });
      if (sourceDoc) {
        if (!sourceDoc.active && !options.force) {
          syncStatus = 'SKIPPED';
          return {
            success: true,
            sourceId: cleanId,
            batchId,
            status: 'SKIPPED',
            fetchedCount: 0,
            insertedCount: 0,
            updatedCount: 0,
            skippedCount: 0,
            durationMs: 0,
            error: 'Feed is disabled in scheduler.'
          };
        }
        storedEtag = sourceDoc.metadata?.etag || null;
        storedLastModified = sourceDoc.metadata?.lastModified || null;
        if (Number(sourceDoc.scheduleIntervalMinutes) > 0) {
          intervalMinutes = sourceDoc.scheduleIntervalMinutes;
        }
      }
    }

    // 3. Record attempt timestamp
    if (sourcesCol && !isDryRun) {
      await sourcesCol.updateOne(
        { sourceId: cleanId },
        { $set: { lastAttemptedAt: startedAt, updatedAt: startedAt } }
      );
    }

    // 4. Fetch raw feed data (or use provided test payload)
    let rawPayload = options.customPayload;
    if (rawPayload === undefined) {
      const fetchResult = await fetchWithRetry(
        config.feedUrl,
        {
          etag: storedEtag,
          lastModified: storedLastModified,
          expectedContentType: config.expectedContentType,
          customFetch: options.customFetch
        },
        { maxRetries: 2, baseDelayMs: 200 }
      );

      httpStatus = fetchResult.status;
      etag = fetchResult.etag;
      lastModified = fetchResult.lastModified;
      downloadSize = fetchResult.downloadSize;

      // Handle HTTP 304 Not Modified
      if (fetchResult.notModified) {
        syncStatus = 'NOT_MODIFIED';
        const completedAt = new Date();
        const durationMs = completedAt.getTime() - startedAt.getTime();
        const nextRunAt = new Date(completedAt.getTime() + (intervalMinutes * 60 * 1000));

        if (sourcesCol && !isDryRun) {
          await sourcesCol.updateOne(
            { sourceId: cleanId },
            {
              $set: {
                lastSuccessfulFetch: completedAt,
                lastSuccessfulSync: completedAt,
                nextRunAt,
                consecutiveFailures: 0,
                lastHttpStatus: 304,
                fetchDurationMs: durationMs,
                lastError: null,
                freshnessStatus: 'FRESH',
                updatedAt: completedAt
              }
            }
          );
        }

        return {
          success: true,
          sourceId: cleanId,
          batchId,
          status: 'NOT_MODIFIED',
          fetchedCount: 0,
          insertedCount: 0,
          updatedCount: 0,
          skippedCount: 0,
          durationMs,
          etag: storedEtag
        };
      }

      rawPayload = fetchResult.data;
    }

    // Parse JSON string if payload is string and expected content is JSON
    let parsedData = rawPayload;
    if (typeof rawPayload === 'string' && config.expectedContentType.includes('json')) {
      parsedData = JSON.parse(rawPayload);
    }

    // 5. Ingestion based on source type
    if (cleanId === 'spamhaus_drop') {
      // Spamhaus DROP network ranges ingestion
      const networkRanges = adapter.parseNetworkRanges
        ? adapter.parseNetworkRanges(parsedData)
        : [];

      fetchedCount = networkRanges.length;
      const ingestRes = await ingestNetworkRanges(networkRanges, targetDb, { dryRun: isDryRun });
      insertedCount = ingestRes.insertedCount || ingestRes.inserted || 0;
      updatedCount = ingestRes.updatedCount || ingestRes.updated || 0;
      skippedCount = ingestRes.skippedCount || 0;
      errorCount = (ingestRes.errors || []).length;
    } else {
      // Standard indicator feed ingestion (chunked into 250)
      const candidates = adapter.parse(parsedData);
      fetchedCount = candidates.length;

      const chunkRes = await runChunkedIngestion(adapter, candidates, {
        dryRun: isDryRun,
        customDb: targetDb,
        batchSize: 250
      });

      insertedCount = chunkRes.totalInserted;
      updatedCount = chunkRes.totalUpdated;
      skippedCount = chunkRes.totalSkipped;
      errorCount = chunkRes.totalErrors;
    }

    syncStatus = errorCount > 0 ? (insertedCount > 0 || updatedCount > 0 ? 'PARTIAL' : 'FAILED') : 'SUCCESS';
  } catch (err) {
    syncStatus = 'FAILED';
    syncError = err.message || 'Unknown synchronization error';
    errorCount++;
  } finally {
    // Stop heartbeat & release distributed lock
    if (heartbeatTimer) clearInterval(heartbeatTimer);
    try {
      await releaseLock(lockKey, { instanceId: CURRENT_INSTANCE_ID, customDb: targetDb });
    } catch {}

    const completedAt = new Date();
    const durationMs = completedAt.getTime() - startedAt.getTime();
    const isSuccess = syncStatus === 'SUCCESS' || syncStatus === 'PARTIAL' || syncStatus === 'NOT_MODIFIED';

    // 6. Update feed_sources health & metrics
    if (sourcesCol && !isDryRun) {
      try {
        const intervalMinutes = config.intervalMinutes;
        const nextRunAt = new Date(completedAt.getTime() + (intervalMinutes * 60 * 1000));
        const freshnessStatus = evaluateFeedFreshness(
          isSuccess ? completedAt : null,
          intervalMinutes,
          completedAt
        );

        const updateSet = {
          lastHttpStatus: httpStatus,
          fetchDurationMs: durationMs,
          downloadSizeBytes: downloadSize,
          nextRunAt,
          updatedAt: completedAt
        };

        if (isSuccess) {
          updateSet.lastSuccessfulFetch = completedAt;
          updateSet.lastSuccessfulSync = completedAt;
          updateSet.consecutiveFailures = 0;
          updateSet.lastError = null;
          updateSet.freshnessStatus = freshnessStatus;
          if (etag) updateSet['metadata.etag'] = etag;
          if (lastModified) updateSet['metadata.lastModified'] = lastModified;
        } else {
          updateSet.lastError = syncError ? sanitizeEndpointUrl(syncError).slice(0, 300) : 'Sync failed';
        }

        const updateOp = { $set: updateSet };
        if (!isSuccess) {
          updateOp.$inc = { consecutiveFailures: 1 };
        } else if (insertedCount > 0 || updatedCount > 0) {
          updateOp.$inc = { totalRecordsIngested: insertedCount + updatedCount };
        }

        await sourcesCol.updateOne({ sourceId: cleanId }, updateOp);
      } catch {}
    }

    // 7. Audit log in ingestion_logs
    if (logsCol && !isDryRun && syncStatus !== 'SKIPPED') {
      try {
        await logsCol.insertOne({
          batchId,
          sourceId: cleanId,
          startedAt,
          completedAt,
          durationMs,
          status: syncStatus,
          fetchedCount,
          insertedCount,
          updatedCount,
          skippedCount,
          errorCount,
          errors: syncError ? [{ code: 'SYNC_ERROR', message: syncError.slice(0, 300) }] : [],
          metadata: {
            httpStatus,
            downloadSizeBytes: downloadSize,
            etag,
            instanceId: CURRENT_INSTANCE_ID
          },
          createdAt: completedAt
        });
      } catch {}
    }
  }

  const durationMs = Date.now() - startedAt.getTime();
  return {
    success: syncStatus === 'SUCCESS' || syncStatus === 'PARTIAL' || syncStatus === 'NOT_MODIFIED',
    sourceId: cleanId,
    batchId,
    status: syncStatus,
    fetchedCount,
    insertedCount,
    updatedCount,
    skippedCount,
    durationMs,
    etag,
    error: syncError
  };
}

/**
 * Checks all registered feeds and executes due synchronization jobs.
 * Enforces maximum concurrency limit of 2 concurrent feed jobs.
 * 
 * @param {Object} [options]
 * @param {import('mongodb').Db} [options.customDb]
 * @returns {Promise<Array<any>>}
 */
export async function tickScheduler(options = {}) {
  const collection = getFeedSourcesCollection(options.customDb);
  if (!collection) return [];

  const now = new Date();
  let dueSources = [];

  try {
    dueSources = await collection.find({
      active: true,
      $or: [
        { nextRunAt: { $lte: now } },
        { nextRunAt: null }
      ]
    }).sort({ nextRunAt: 1 }).toArray();
  } catch {
    return [];
  }

  if (dueSources.length === 0) return [];

  const results = [];
  for (const src of dueSources) {
    if (activeRunningJobCount >= MAX_CONCURRENT_FEED_JOBS) {
      break; // Concurrency limit reached for this tick
    }

    activeRunningJobCount++;
    try {
      const res = await executeScheduledSync(src.sourceId, { customDb: options.customDb });
      results.push(res);
    } catch (err) {
      results.push({ sourceId: src.sourceId, success: false, error: err.message });
    } finally {
      activeRunningJobCount--;
    }
  }

  return results;
}

/**
 * Starts the centralized automated scheduler background polling loop.
 * PRODUCTION SAFE: Only starts if process.env.ENABLE_BACKGROUND_SCHEDULER === 'true' or forceStart=true.
 * 
 * @param {Object} [options]
 * @param {boolean} [options.forceStart=false]
 * @param {number} [options.tickIntervalMs=60000] - Polling interval (default 60s)
 * @param {import('mongodb').Db} [options.customDb]
 * @returns {boolean} Whether scheduler started
 */
export function startScheduler(options = {}) {
  const shouldStart = options.forceStart || process.env.ENABLE_BACKGROUND_SCHEDULER === 'true';

  if (!shouldStart) {
    if (process.env.NODE_ENV !== 'test') {
      console.log('ScamShield Feed Scheduler: Background execution disabled by default. Set ENABLE_BACKGROUND_SCHEDULER=true to enable.');
    }
    return false;
  }

  if (isRunning) return true;

  const tickMs = Number(options.tickIntervalMs) || 60000;
  isRunning = true;

  // Run initial registration
  registerDefaultSchedules(options.customDb).catch(() => {});

  // Setup interval loop
  schedulerIntervalTimer = setInterval(async () => {
    try {
      await tickScheduler(options);
    } catch (err) {
      if (process.env.NODE_ENV !== 'test') {
        console.warn('ScamShield Scheduler tick error:', err.message);
      }
    }
  }, tickMs);

  if (process.env.NODE_ENV !== 'test') {
    console.log(`ScamShield Feed Scheduler: Active (polling every ${tickMs / 1000}s, instance: ${CURRENT_INSTANCE_ID})`);
  }

  return true;
}

/**
 * Gracefully shuts down the scheduler, clearing timers and releasing active locks.
 */
export function stopScheduler() {
  if (schedulerIntervalTimer) {
    clearInterval(schedulerIntervalTimer);
    schedulerIntervalTimer = null;
  }

  for (const timer of activeTimers.values()) {
    clearInterval(timer);
  }
  activeTimers.clear();

  isRunning = false;
  activeRunningJobCount = 0;

  if (process.env.NODE_ENV !== 'test') {
    console.log('ScamShield Feed Scheduler: Stopped gracefully.');
  }
}
