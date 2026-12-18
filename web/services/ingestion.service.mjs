/**
 * ScamShield AI - Threat Intelligence Ingestion Orchestrator
 * 
 * Safely ingests, normalizes, deduplicates, and stores external threat intelligence.
 * 
 * Core Safeguards Enforced:
 * 1. Never downgrade or overwrite an existing verified threat record with unverified data.
 * 2. Preserve multiple source references and provenance when duplicate indicators arrive.
 * 3. Safe non-destructive TTL expiry policy.
 * 4. Ingestion is decoupled from the scanner request lifecycle.
 * 5. Keep I4C complaints unverified.
 * 6. Enforce OpenPhish commercial licensing restrictions.
 * 7. Strictly isolate synthetic examples from real threat records.
 * 8. Never visit suspicious destination URLs.
 */

import crypto from 'node:crypto';
import {
  getThreatCollection,
  getTrainingExamplesCollection,
  getCommunityReportsCollection,
  getFeedSourcesCollection,
  getIngestionLogsCollection,
  getNetworkRangesCollection,
  isMongoConnected
} from '../db/mongo.mjs';
import { validateThreatRecord, sanitizeThreatRecord } from '../db/threat.schema.mjs';
import { evaluateCorroboration } from './threat-corroboration.service.mjs';
import { threatIntelligenceCache } from './intelligence-cache.service.mjs';
import {
  validateCommunityReport,
  sanitizeCommunityReport,
  validateTrainingExample,
  sanitizeTrainingExample,
  validateFeedSource,
  sanitizeFeedSource,
  validateIngestionLog,
  sanitizeIngestionLog
} from '../db/intelligence-collections.schema.mjs';

export const DEFAULT_CHUNK_SIZE = 250;
export const MAX_CHUNK_SIZE = 250;
export const MAX_LOG_ERRORS = 50;

function yieldToEventLoop() {
  return new Promise(resolve => setImmediate(resolve));
}

function pushBoundedError(errors, entry) {
  if (errors.length < MAX_LOG_ERRORS) {
    errors.push(entry);
  }
}

/**
 * Generates a unique batch execution identifier.
 * @returns {string}
 */
export function generateBatchId() {
  return `batch_${Date.now()}_${crypto.randomBytes(4).toString('hex')}`;
}

/**
 * Ingests a single threat indicator candidate into threat_records with deduplication & provenance preservation.
 * Supports dry-run mode (validates and determines inserted/updated without database mutations).
 * 
 * Safeguard 1: Never downgrade verified records to unverified.
 * Safeguard 2: Preserve multiple sources and provenance.
 * Safeguard 7: Synthetic examples rejected.
 * 
 * @param {Record<string, any>} candidate
 * @param {import('mongodb').Db|Object} [customDb]
 * @param {Object} [options]
 * @param {boolean} [options.dryRun=false]
 * @returns {Promise<{ action: 'INSERTED' | 'UPDATED' | 'SKIPPED', record?: Record<string, any>, reason?: string, dryRun?: boolean }>}
 */
export async function ingestThreatRecord(candidate, customDb, options = {}) {
  const isDryRun = Boolean(options.dryRun || (customDb && customDb.dryRun));
  const targetDb = customDb && typeof customDb.collection === 'function' ? customDb : (customDb?.customDb || null);

  // Safeguard 7: Strict isolation of synthetic examples
  if (candidate?.isSynthetic === true) {
    return {
      action: 'SKIPPED',
      reason: 'Synthetic examples cannot be added to threat_records (Safeguard 7).'
    };
  }

  const validation = validateThreatRecord(candidate);
  if (!validation.valid) {
    return {
      action: 'SKIPPED',
      reason: `Validation failed: ${validation.errors.join('; ')}`
    };
  }

  const sanitized = sanitizeThreatRecord(candidate);
  const includeRecord = options.includeRecord !== false;

  // In dryRun without a DB connection, report as inserted simulation
  const collection = getThreatCollection(targetDb);
  if (!collection) {
    if (isDryRun) {
      return includeRecord
        ? { action: 'INSERTED', record: sanitized, dryRun: true }
        : { action: 'INSERTED', dryRun: true };
    }
    return {
      action: 'SKIPPED',
      reason: 'Database is offline or not configured'
    };
  }

  let existing = await collection.findOne({ type: sanitized.type, key: sanitized.key });

  if (!existing) {
    if (isDryRun) {
      return includeRecord
        ? { action: 'INSERTED', record: sanitized, dryRun: true }
        : { action: 'INSERTED', dryRun: true };
    }
    if (options.batchId) {
      if (!sanitized.metadata || typeof sanitized.metadata !== 'object') {
        sanitized.metadata = {};
      }
      sanitized.metadata.batchId = options.batchId;
    }
    try {
      await collection.insertOne(sanitized);
      return includeRecord
        ? { action: 'INSERTED', record: sanitized }
        : { action: 'INSERTED' };
    } catch (insertErr) {
      if (insertErr.code === 11000) {
        // Concurrency race condition recovery: Another worker or batch thread inserted this key
        // moments ago. Gracefully recover by refetching and falling through to provenance merge.
        existing = await collection.findOne({ type: sanitized.type, key: sanitized.key });
        if (!existing) {
          throw insertErr;
        }
      } else {
        throw insertErr;
      }
    }
  }

  // Duplicate indicator arrived: Deduplicate and preserve provenance (Safeguard 1 & 2)
  const now = new Date();

  // Safeguard 1: Do NOT downgrade existing verified status with unverified candidate
  const shouldPreserveVerified = existing.verified === true && sanitized.verified === false;
  const verified = shouldPreserveVerified ? existing.verified : (sanitized.verified || existing.verified);
  const verificationStatus = shouldPreserveVerified ? existing.verificationStatus : sanitized.verificationStatus;
  const riskScore = shouldPreserveVerified ? existing.riskScore : Math.max(existing.riskScore || 0, sanitized.riskScore || 0);
  const riskLevel = riskScore >= 4 ? 'HIGH_RISK' : riskScore >= 2 ? 'SUSPICIOUS' : 'LOW';

  // Safeguard 2: Preserve and merge source references
  const existingSources = Array.isArray(existing.sources) ? existing.sources : [{
    source: existing.source,
    sourceRef: existing.sourceRef || null,
    confidence: existing.confidence || 0.8,
    lastSeen: existing.lastSeen || existing.updatedAt || now
  }];

  const incomingSourceSlug = sanitized.source.toLowerCase();
  let sourceFound = false;

  const mergedSources = existingSources.map(s => {
    if (s.source.toLowerCase() === incomingSourceSlug) {
      sourceFound = true;
      return {
        ...s,
        sourceRef: sanitized.sourceRef || s.sourceRef,
        confidence: Math.max(s.confidence || 0, sanitized.confidence || 0),
        lastSeen: now
      };
    }
    return s;
  });

  if (!sourceFound) {
    mergedSources.push({
      source: sanitized.source,
      sourceRef: sanitized.sourceRef,
      confidence: sanitized.confidence,
      lastSeen: now
    });
  }

  // Merge tags
  const mergedTags = Array.from(new Set([...(existing.tags || []), ...(sanitized.tags || [])]));

  // Multi-Source Corroboration (Phase 6 Task 4)
  const corroboration = evaluateCorroboration(mergedSources);
  let updatedVerificationStatus = verificationStatus;
  let updatedVerified = verified;
  let updatedLifecycleStatus = existing.lifecycleStatus || (verified ? 'VERIFIED' : 'UNVERIFIED');

  if (corroboration.isCorroborated && !verified) {
    updatedVerificationStatus = 'VERIFIED';
    updatedVerified = true;
    updatedLifecycleStatus = 'CORROBORATED';
  }

  if (isDryRun) {
    return includeRecord
      ? { action: 'UPDATED', record: { ...existing, sources: mergedSources, verified: updatedVerified }, dryRun: true }
      : { action: 'UPDATED', dryRun: true };
  }

  // Update in place
  await collection.updateOne(
    { _id: existing._id },
    {
      $set: {
        verified: updatedVerified,
        verificationStatus: updatedVerificationStatus,
        lifecycleStatus: updatedLifecycleStatus,
        riskScore,
        riskLevel,
        sources: mergedSources,
        tags: mergedTags,
        lastSeen: now,
        updatedAt: now,
        confidence: Math.max(existing.confidence || 0, sanitized.confidence || 0)
      }
    }
  );

  threatIntelligenceCache.invalidate(sanitized.type, sanitized.key);

  return includeRecord
    ? { action: 'UPDATED', record: { ...existing, sources: mergedSources, verified: updatedVerified } }
    : { action: 'UPDATED' };
}

/**
 * Ingests community reports into the community_reports collection.
 * Safeguard 5: I4C and user reports strictly stored as unverified.
 * 
 * @param {Array<Record<string, any>>} reports
 * @param {import('mongodb').Db} [customDb]
 * @returns {Promise<{ insertedCount: number, updatedCount: number, skippedCount: number, errors: string[] }>}
 */
export async function ingestCommunityReports(reports, customDb) {
  const list = Array.isArray(reports) ? reports : [];
  const collection = getCommunityReportsCollection(customDb);
  if (!collection) {
    return { insertedCount: 0, updatedCount: 0, skippedCount: list.length, errors: ['Database offline'] };
  }

  let insertedCount = 0;
  let updatedCount = 0;
  let skippedCount = 0;
  const errors = [];

  for (let i = 0; i < list.length; i += DEFAULT_CHUNK_SIZE) {
    const end = Math.min(list.length, i + DEFAULT_CHUNK_SIZE);
    for (let j = i; j < end; j++) {
      const report = list[j];
      const val = validateCommunityReport(report);
      if (!val.valid) {
        skippedCount++;
        pushBoundedError(errors, val.errors.join('; '));
        continue;
      }

      const sanitized = sanitizeCommunityReport(report);
      const existing = await collection.findOne({ normalizedKey: sanitized.normalizedKey });

      if (existing) {
        await collection.updateOne(
          { _id: existing._id },
          {
            $inc: { reportCount: 1 },
            $set: { lastReportedAt: new Date(), updatedAt: new Date() }
          }
        );
        updatedCount++;
      } else {
        await collection.insertOne(sanitized);
        insertedCount++;
      }
    }
    if (end < list.length) await yieldToEventLoop();
  }

  return { insertedCount, updatedCount, skippedCount, errors };
}

/**
 * Ingests training examples into the training_examples collection.
 * Strictly checks reproduction permission and label validity.
 * 
 * @param {Array<Record<string, any>>} examples
 * @param {import('mongodb').Db} [customDb]
 * @returns {Promise<{ insertedCount: number, skippedCount: number, errors: string[] }>}
 */
export async function ingestTrainingExamples(examples, customDb) {
  const list = Array.isArray(examples) ? examples : [];
  const collection = getTrainingExamplesCollection(customDb);
  if (!collection) {
    return { insertedCount: 0, skippedCount: list.length, errors: ['Database offline'] };
  }

  let insertedCount = 0;
  let skippedCount = 0;
  const errors = [];

  for (let i = 0; i < list.length; i += DEFAULT_CHUNK_SIZE) {
    const end = Math.min(list.length, i + DEFAULT_CHUNK_SIZE);
    for (let j = i; j < end; j++) {
      const item = list[j];
      const val = validateTrainingExample(item);
      if (!val.valid) {
        skippedCount++;
        pushBoundedError(errors, val.errors.join('; '));
        continue;
      }

      const sanitized = sanitizeTrainingExample(item);
      const existing = await collection.findOne({ exampleId: sanitized.exampleId });

      if (existing) {
        skippedCount++;
      } else {
        await collection.insertOne(sanitized);
        insertedCount++;
      }
    }
    if (end < list.length) await yieldToEventLoop();
  }

  return { insertedCount, skippedCount, errors };
}

/**
 * Ingests network CIDR ranges into the network_ranges collection with deduplication and provenance merging.
 * Processes records in bounded batches to avoid heap spikes.
 * Phase 4 Advanced Network Intelligence.
 * 
 * @param {Array<Record<string, any>>} ranges
 * @param {import('mongodb').Db} [customDb]
 * @param {Object} [options]
 * @param {boolean} [options.dryRun=false]
 * @param {number} [options.batchSize=250]
 * @returns {Promise<{ received: number, inserted: number, updated: number, insertedCount: number, updatedCount: number, skippedCount: number, deduplicated: number, errors: string[] }>}
 */
export async function ingestNetworkRanges(ranges, customDb, options = {}) {
  const list = Array.isArray(ranges) ? ranges : [];
  const collection = getNetworkRangesCollection(customDb);
  const isDryRun = Boolean(options.dryRun);
  const batchSize = Math.max(1, Math.min(MAX_CHUNK_SIZE, Number.isInteger(options.batchSize) && options.batchSize > 0 ? options.batchSize : DEFAULT_CHUNK_SIZE));

  if (!collection) {
    if (isDryRun) {
      return {
        received: list.length,
        inserted: list.length,
        updated: 0,
        insertedCount: list.length,
        updatedCount: 0,
        skippedCount: 0,
        deduplicated: 0,
        errors: []
      };
    }
    return {
      received: list.length,
      inserted: 0,
      updated: 0,
      insertedCount: 0,
      updatedCount: 0,
      skippedCount: list.length,
      deduplicated: 0,
      errors: ['Database offline']
    };
  }

  let insertedCount = 0;
  let updatedCount = 0;
  let skippedCount = 0;
  const errors = [];
  const now = new Date();

  for (let i = 0; i < list.length; i += batchSize) {
    const end = Math.min(list.length, i + batchSize);
    for (let j = i; j < end; j++) {
      const range = list[j];
      if (!range || !range.cidr) {
        skippedCount++;
        continue;
      }

      try {
        const existing = await collection.findOne({ cidr: range.cidr });

        if (!existing) {
          if (!isDryRun) {
            await collection.insertOne({
              ...range,
              createdAt: now,
              updatedAt: now
            });
          }
          insertedCount++;
        } else {
          if (!isDryRun) {
            const existingSources = Array.isArray(existing.sources) ? existing.sources : [];
            const incomingSource = range.sourceId || range.source || 'spamhaus_drop';
            let found = false;

            const mergedSources = existingSources.map(s => {
              if (s.source === incomingSource) {
                found = true;
                return { ...s, lastSeen: now, sourceRef: range.sblId || s.sourceRef };
              }
              return s;
            });

            if (!found) {
              mergedSources.push({
                source: incomingSource,
                sourceRef: range.sblId || range.sourceRef || null,
                confidence: range.confidence || 0.85,
                lastSeen: now
              });
            }

            await collection.updateOne(
              { _id: existing._id },
              {
                $set: {
                  sources: mergedSources,
                  lastSeen: now,
                  updatedAt: now,
                  confidence: Math.max(existing.confidence || 0, range.confidence || 0)
                }
              }
            );
          }
          updatedCount++;
        }
      } catch (err) {
        skippedCount++;
        pushBoundedError(errors, `[${range.cidr}] ${err.message}`);
      }
    }
    if (end < list.length) await yieldToEventLoop();
  }

  return {
    received: list.length,
    inserted: insertedCount,
    updated: updatedCount,
    insertedCount,
    updatedCount,
    skippedCount,
    deduplicated: updatedCount,
    errors
  };
}

/**
 * Orchestrates a complete ingestion batch run for an adapter.
 * Handles licensing checks, parsing, deduplicated storage, error auditing, and logging.
 * 
 * @param {import('./adapters/base.adapter.mjs').BaseFeedAdapter} adapter
 * @param {any} rawFeedData
 * @param {Object} [options]
 * @param {boolean} [options.isCommercialProduction=true]
 * @param {import('mongodb').Db} [options.customDb]
 * @returns {Promise<Record<string, any>>} Ingestion log summary
 */
export async function runIngestionBatch(adapter, rawFeedData, options = {}) {
  const batchId = generateBatchId();
  const startedAt = new Date();
  const isCommercial = options.isCommercialProduction !== false;
  const targetDb = options.customDb;
  const isDryRun = Boolean(options.dryRun);

  let status = 'SUCCESS';
  let fetchedCount = 0;
  let insertedCount = 0;
  let updatedCount = 0;
  let skippedCount = 0;
  let errorCount = 0;
  const errors = [];

  try {
    // 1. Enforce Feed Licensing Guardrails (Safeguard 6 for OpenPhish, etc.)
    adapter.checkLicensing(isCommercial);

    // 2. Parse payload into threat candidates (Safeguard 8: URL parsing only, no network calls)
    const isPreParsed = options.preParsed === true || (
      Array.isArray(rawFeedData) &&
      rawFeedData.length > 0 &&
      typeof rawFeedData[0]?.type === 'string' &&
      typeof rawFeedData[0]?.key === 'string'
    );
    let candidates = isPreParsed
      ? rawFeedData
      : await adapter.parse(rawFeedData);
    fetchedCount = Array.isArray(candidates) ? candidates.length : 0;

    // 3. Ingest candidates with deduplication and provenance preservation (Safeguard 1 & 2)
    if (Array.isArray(candidates)) {
      const ingestOpts = { ...options, batchId, includeRecord: false };
      for (let i = 0; i < candidates.length; i++) {
        const cand = candidates[i];
        try {
          const result = await ingestThreatRecord(cand, targetDb, ingestOpts);
          if (result.action === 'INSERTED') insertedCount++;
          else if (result.action === 'UPDATED') updatedCount++;
          else {
            skippedCount++;
            if (result.reason) {
              pushBoundedError(errors, { code: 'SKIPPED', message: result.reason, sample: cand?.key });
            }
          }
        } catch (err) {
          errorCount++;
          pushBoundedError(errors, { code: 'INGEST_ERROR', message: err.message, sample: cand?.key });
        }
      }
      if (!isPreParsed) {
        candidates = null;
      }
    }

    if ((errorCount > 0 || skippedCount > 0) && (insertedCount > 0 || updatedCount > 0)) {
      status = 'PARTIAL';
    } else if (errorCount > 0 && insertedCount === 0 && updatedCount === 0) {
      status = 'FAILED';
    }
  } catch (err) {
    status = 'FAILED';
    errorCount++;
    pushBoundedError(errors, { code: err.name || 'FATAL_ERROR', message: err.message, sample: null });
  }

  const completedAt = new Date();
  const durationMs = completedAt.getTime() - startedAt.getTime();

  // 4. Record Ingestion Log (Skipped in dry-run mode to avoid database pollution)
  const logCandidate = {
    batchId,
    sourceId: adapter.sourceId,
    startedAt,
    completedAt,
    durationMs,
    status,
    fetchedCount,
    insertedCount,
    updatedCount,
    skippedCount,
    errorCount,
    errors,
    dryRun: isDryRun
  };

  if (!isDryRun) {
    const logsCollection = getIngestionLogsCollection(targetDb);
    if (logsCollection) {
      try {
        const sanitizedLog = sanitizeIngestionLog(logCandidate);
        await logsCollection.insertOne(sanitizedLog);
      } catch {}
    }

    // 5. Update Feed Source stats & metrics (Task 7)
    const sourcesCollection = getFeedSourcesCollection(targetDb);
    if (sourcesCollection) {
      try {
        await sourcesCollection.updateOne(
          { sourceId: adapter.sourceId },
          {
            $set: {
              lastFetchedAt: startedAt,
              lastDurationMs: durationMs,
              status,
              updatedAt: completedAt,
              ...(status !== 'FAILED' ? { lastSuccessAt: completedAt } : {})
            },
            $inc: {
              totalRecords: fetchedCount,
              validRecords: insertedCount + updatedCount,
              rejectedRecords: skippedCount + errorCount,
              totalRecordsIngested: insertedCount,
              ...(status === 'FAILED' ? { failureCount: 1 } : { failureCount: 0 })
            }
          },
          { upsert: true }
        );
      } catch {}
    }
  }

  return logCandidate;
}

/**
 * Enables or disables a feed source in feed_sources without deleting any of its historical records.
 * @param {string} sourceId
 * @param {boolean} active
 * @param {import('mongodb').Db} [customDb]
 * @returns {Promise<{ success: boolean, sourceId: string, active?: boolean, error?: string }>}
 */
export async function setFeedSourceEnabled(sourceId, active, customDb) {
  const collection = getFeedSourcesCollection(customDb);
  if (!collection) {
    return { success: false, error: 'Database is offline.' };
  }
  const cleanId = String(sourceId).toLowerCase().trim();
  const res = await collection.updateOne(
    { sourceId: cleanId },
    { $set: { active: Boolean(active), updatedAt: new Date() } }
  );
  return { success: true, sourceId: cleanId, active: Boolean(active), modifiedCount: res.modifiedCount };
}

/**
 * Registers or updates a feed source configuration in feed_sources.
 * @param {import('./adapters/base.adapter.mjs').BaseFeedAdapter} adapter
 * @param {import('mongodb').Db} [customDb]
 * @returns {Promise<Record<string, any>>}
 */
export async function registerFeedSource(adapter, customDb) {
  const collection = getFeedSourcesCollection(customDb);
  if (!collection) {
    return { success: false, error: 'Database is offline.' };
  }
  const meta = adapter.getSourceMetadata();
  const sanitized = sanitizeFeedSource(meta);
  await collection.updateOne(
    { sourceId: sanitized.sourceId },
    { $set: sanitized },
    { upsert: true }
  );
  return { success: true, source: sanitized };
}

/**
 * Retrieves the current tracking status for a feed source.
 * @param {string} sourceId
 * @param {import('mongodb').Db} [customDb]
 * @returns {Promise<Record<string, any> | null>}
 */
export async function getFeedSourceStatus(sourceId, customDb) {
  const collection = getFeedSourcesCollection(customDb);
  if (!collection) return null;
  return collection.findOne({ sourceId: String(sourceId).toLowerCase().trim() });
}

/**
 * Lists all registered feed sources.
 * @param {import('mongodb').Db} [customDb]
 * @returns {Promise<Array<Record<string, any>>>}
 */
export async function listFeedSources(customDb) {
  const collection = getFeedSourcesCollection(customDb);
  if (!collection) return [];
  return collection.find({}).sort({ sourceId: 1 }).toArray();
}

/**
 * Executes bulk threat ingestion divided into manageable batches of 250 records.
 * Supports arrays and iterables, unified logging, dry-run simulation, and partial-batch error containment.
 * 
 * @param {import('./adapters/base.adapter.mjs').BaseFeedAdapter} adapter
 * @param {Array<Record<string, any>> | Iterable<Record<string, any>>} candidates - Pre-parsed candidates
 * @param {Object} [options]
 * @param {number} [options.batchSize=250]
 * @param {boolean} [options.dryRun=false]
 * @param {boolean} [options.retainBatchSummaries=true]
 * @param {import('mongodb').Db} [options.customDb]
 * @returns {Promise<{ totalFetched: number, totalInserted: number, totalUpdated: number, totalSkipped: number, totalErrors: number, chunksCount: number, batchSummaries: Array<Record<string, any>>, dryRun: boolean, durationMs: number }>}
 */
export async function runChunkedIngestion(adapter, candidates, options = {}) {
  const isArray = Array.isArray(candidates);
  const isIterable = !isArray && candidates && typeof candidates[Symbol.iterator] === 'function';
  const batchSize = Math.max(1, Math.min(MAX_CHUNK_SIZE, Number.isInteger(options.batchSize) && options.batchSize > 0 ? options.batchSize : DEFAULT_CHUNK_SIZE));
  const startedAt = new Date();
  const isDryRun = Boolean(options.dryRun);
  const retainBatchSummaries = options.retainBatchSummaries !== false;

  let totalFetched = isArray ? candidates.length : 0;
  let totalInserted = 0;
  let totalUpdated = 0;
  let totalSkipped = 0;
  let totalErrors = 0;
  let chunksCount = 0;
  const batchSummaries = [];

  if (isArray) {
    for (let i = 0; i < candidates.length; i += batchSize) {
      let chunk = candidates.slice(i, i + batchSize);
      const summary = await runIngestionBatch(adapter, chunk, options);
      chunk = null;
      chunksCount++;
      if (retainBatchSummaries) batchSummaries.push(summary);

      totalInserted += summary.insertedCount;
      totalUpdated += summary.updatedCount;
      totalSkipped += summary.skippedCount;
      totalErrors += summary.errorCount;

      if (i + batchSize < candidates.length) {
        await yieldToEventLoop();
      }
    }
  } else if (isIterable) {
    let chunk = [];
    for (const item of candidates) {
      chunk.push(item);
      totalFetched++;
      if (chunk.length >= batchSize) {
        const summary = await runIngestionBatch(adapter, chunk, options);
        chunk = [];
        chunksCount++;
        if (retainBatchSummaries) batchSummaries.push(summary);

        totalInserted += summary.insertedCount;
        totalUpdated += summary.updatedCount;
        totalSkipped += summary.skippedCount;
        totalErrors += summary.errorCount;
        await yieldToEventLoop();
      }
    }
    if (chunk.length > 0) {
      const summary = await runIngestionBatch(adapter, chunk, options);
      chunk = null;
      chunksCount++;
      if (retainBatchSummaries) batchSummaries.push(summary);

      totalInserted += summary.insertedCount;
      totalUpdated += summary.updatedCount;
      totalSkipped += summary.skippedCount;
      totalErrors += summary.errorCount;
    }
  }

  const completedAt = new Date();
  const durationMs = completedAt.getTime() - startedAt.getTime();

  return {
    totalFetched,
    totalInserted,
    totalUpdated,
    totalSkipped,
    totalErrors,
    chunksCount,
    batchSummaries,
    dryRun: isDryRun,
    durationMs
  };
}

function* iterateRawJsonEntries(data) {
  if (Array.isArray(data)) {
    for (let i = 0; i < data.length; i++) yield data[i];
    return;
  }
  if (!data || typeof data !== 'object') return;

  if (Array.isArray(data.results)) {
    for (let i = 0; i < data.results.length; i++) yield data.results[i];
    return;
  }
  if (Array.isArray(data.urls)) {
    for (let i = 0; i < data.urls.length; i++) yield data.urls[i];
    return;
  }
  if (Array.isArray(data.data)) {
    for (let i = 0; i < data.data.length; i++) yield data.data[i];
    return;
  }
  if (data.query_status === undefined) {
    for (const val of Object.values(data)) {
      if (Array.isArray(val)) {
        for (let i = 0; i < val.length; i++) yield val[i];
      } else if (val && typeof val === 'object') {
        yield val;
      }
    }
  }
}

/**
 * Memory-bounded streaming/chunked feed ingestion.
 * Parses and ingests raw feed payloads in fixed-size batches (max 250 records)
 * without materializing full intermediate line arrays or full candidate object arrays in heap.
 *
 * @param {import('./adapters/base.adapter.mjs').BaseFeedAdapter} adapter
 * @param {any} rawPayload
 * @param {Object} [options]
 * @param {boolean} [options.isCommercialProduction=true]
 * @param {import('mongodb').Db} [options.customDb]
 * @param {boolean} [options.dryRun=false]
 * @param {number} [options.batchSize=250]
 * @param {number} [options.maxRecords=2500]
 * @param {boolean} [options.isJson=false]
 * @param {boolean} [options.isNetworkRanges=false]
 * @returns {Promise<{ fetchedCount: number, insertedCount: number, updatedCount: number, skippedCount: number, errorCount: number, chunksCount: number }>}
 */
export async function runBoundedFeedIngestion(adapter, rawPayload, options = {}) {
  const isCommercial = options.isCommercialProduction !== false;
  adapter.checkLicensing(isCommercial);

  const batchSize = Math.max(1, Math.min(MAX_CHUNK_SIZE, Number.isInteger(options.batchSize) && options.batchSize > 0 ? options.batchSize : DEFAULT_CHUNK_SIZE));
  const maxRecords = Number.isInteger(options.maxRecords) && options.maxRecords > 0 ? options.maxRecords : Infinity;
  const isDryRun = Boolean(options.dryRun);
  const targetDb = options.customDb;

  let fetchedCount = 0;
  let insertedCount = 0;
  let updatedCount = 0;
  let skippedCount = 0;
  let errorCount = 0;
  let chunksCount = 0;
  const seenKeys = new Set();

  const ingestCandidateSlice = async (parsedCandidates) => {
    if (!Array.isArray(parsedCandidates) || parsedCandidates.length === 0) return;

    const deduped = [];
    for (let i = 0; i < parsedCandidates.length; i++) {
      const c = parsedCandidates[i];
      if (!c || !c.key) continue;
      const dedupeKey = `${c.type || 'URL'}:${c.key}`;
      if (seenKeys.has(dedupeKey)) continue;
      seenKeys.add(dedupeKey);
      deduped.push(c);
      if (fetchedCount + deduped.length >= maxRecords) break;
    }

    if (deduped.length === 0) return;
    fetchedCount += deduped.length;

    const summary = await runIngestionBatch(adapter, deduped, {
      ...options,
      customDb: targetDb,
      dryRun: isDryRun
    });
    chunksCount++;
    insertedCount += summary.insertedCount;
    updatedCount += summary.updatedCount;
    skippedCount += summary.skippedCount;
    errorCount += summary.errorCount;
  };

  try {
    // 1. Network CIDR ranges (e.g. Spamhaus DROP NDJSON / JSON / text)
    if (options.isNetworkRanges) {
      if (typeof rawPayload === 'string') {
        let pos = 0;
        const len = rawPayload.length;
        let lineBuffer = [];
        let processed = 0;

        while (pos < len && processed < maxRecords) {
          const nextNl = rawPayload.indexOf('\n', pos);
          const end = nextNl === -1 ? len : nextNl;
          const trimmed = rawPayload.slice(pos, end).trim();
          pos = end + 1;

          if (!trimmed || trimmed.startsWith(';') || trimmed.startsWith('#')) continue;
          lineBuffer.push(trimmed);

          if (lineBuffer.length >= batchSize || pos >= len) {
            let chunkText = lineBuffer.join('\n');
            lineBuffer = [];
            let ranges = adapter.parseNetworkRanges(chunkText, { limit: Math.min(batchSize, maxRecords - processed) });
            chunkText = null;
            if (ranges.length > 0) {
              processed += ranges.length;
              fetchedCount += ranges.length;
              const res = await ingestNetworkRanges(ranges, targetDb, { dryRun: isDryRun, batchSize });
              ranges = null;
              chunksCount++;
              insertedCount += res.insertedCount || res.inserted || 0;
              updatedCount += res.updatedCount || res.updated || 0;
              skippedCount += res.skippedCount || 0;
              errorCount += (res.errors || []).length;
            }
            if (pos < len && processed < maxRecords) await yieldToEventLoop();
          }
        }
        if (lineBuffer.length > 0 && processed < maxRecords) {
          let chunkText = lineBuffer.join('\n');
          lineBuffer = [];
          let ranges = adapter.parseNetworkRanges(chunkText, { limit: Math.min(batchSize, maxRecords - processed) });
          chunkText = null;
          if (ranges.length > 0) {
            fetchedCount += ranges.length;
            const res = await ingestNetworkRanges(ranges, targetDb, { dryRun: isDryRun, batchSize });
            ranges = null;
            chunksCount++;
            insertedCount += res.insertedCount || res.inserted || 0;
            updatedCount += res.updatedCount || res.updated || 0;
            skippedCount += res.skippedCount || 0;
            errorCount += (res.errors || []).length;
          }
        }
      } else {
        let ranges = adapter.parseNetworkRanges ? adapter.parseNetworkRanges(rawPayload, { limit: maxRecords }) : [];
        for (let i = 0; i < ranges.length; i += batchSize) {
          let slice = ranges.slice(i, i + batchSize);
          fetchedCount += slice.length;
          const res = await ingestNetworkRanges(slice, targetDb, { dryRun: isDryRun, batchSize });
          slice = null;
          chunksCount++;
          insertedCount += res.insertedCount || res.inserted || 0;
          updatedCount += res.updatedCount || res.updated || 0;
          skippedCount += res.skippedCount || 0;
          errorCount += (res.errors || []).length;
          if (i + batchSize < ranges.length) await yieldToEventLoop();
        }
        ranges = null;
      }
      return { fetchedCount, insertedCount, updatedCount, skippedCount, errorCount, chunksCount };
    }

    // 2. Line-delimited text or CSV feeds (e.g. Phishing.Database, TweetFeed)
    if (!options.isJson && typeof rawPayload === 'string') {
      let pos = 0;
      const len = rawPayload.length;
      let lineBuffer = [];

      while (pos < len && fetchedCount < maxRecords) {
        const nextNl = rawPayload.indexOf('\n', pos);
        const end = nextNl === -1 ? len : nextNl;
        const trimmed = rawPayload.slice(pos, end).trim();
        pos = end + 1;

        if (!trimmed || trimmed.startsWith('#')) continue;
        lineBuffer.push(trimmed);

        if (lineBuffer.length >= batchSize || pos >= len) {
          let chunkText = lineBuffer.join('\n');
          lineBuffer = [];
          let parsed = await adapter.parse(chunkText, { limit: batchSize });
          chunkText = null;
          await ingestCandidateSlice(parsed);
          parsed = null;
          if (pos < len && fetchedCount < maxRecords) await yieldToEventLoop();
        }
      }

      if (lineBuffer.length > 0 && fetchedCount < maxRecords) {
        let chunkText = lineBuffer.join('\n');
        lineBuffer = [];
        let parsed = await adapter.parse(chunkText, { limit: batchSize });
        chunkText = null;
        await ingestCandidateSlice(parsed);
        parsed = null;
      }

      return { fetchedCount, insertedCount, updatedCount, skippedCount, errorCount, chunksCount };
    }

    // 3. JSON / Object / Array feeds (e.g. Phishunt, URLhaus, ThreatFox)
    let data = typeof rawPayload === 'string' ? JSON.parse(rawPayload) : rawPayload;
    rawPayload = null;
    if (!data || typeof data !== 'object') {
      return { fetchedCount: 0, insertedCount: 0, updatedCount: 0, skippedCount: 0, errorCount: 0, chunksCount: 0 };
    }

    let rawChunk = [];
    for (const item of iterateRawJsonEntries(data)) {
      if (fetchedCount >= maxRecords) break;
      rawChunk.push(item);

      if (rawChunk.length >= batchSize) {
        const isPreParsed = Boolean(rawChunk[0]?.type && rawChunk[0]?.key && !rawChunk[0]?.url && !rawChunk[0]?.ioc);
        let parsed = isPreParsed ? rawChunk : await adapter.parse(rawChunk, { limit: rawChunk.length });
        rawChunk = [];
        await ingestCandidateSlice(parsed);
        parsed = null;
        if (fetchedCount < maxRecords) await yieldToEventLoop();
      }
    }

    if (rawChunk.length > 0 && fetchedCount < maxRecords) {
      const isPreParsed = Boolean(rawChunk[0]?.type && rawChunk[0]?.key && !rawChunk[0]?.url && !rawChunk[0]?.ioc);
      let parsed = isPreParsed ? rawChunk : await adapter.parse(rawChunk, { limit: rawChunk.length });
      rawChunk = [];
      await ingestCandidateSlice(parsed);
      parsed = null;
    }

    data = null;
    return { fetchedCount, insertedCount, updatedCount, skippedCount, errorCount, chunksCount };
  } finally {
    seenKeys.clear();
  }
}

