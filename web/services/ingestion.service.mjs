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
  isMongoConnected
} from '../db/mongo.mjs';
import { validateThreatRecord, sanitizeThreatRecord } from '../db/threat.schema.mjs';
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

  // In dryRun without a DB connection, report as inserted simulation
  const collection = getThreatCollection(targetDb);
  if (!collection) {
    if (isDryRun) {
      return { action: 'INSERTED', record: sanitized, dryRun: true };
    }
    return {
      action: 'SKIPPED',
      reason: 'Database is offline or not configured'
    };
  }

  let existing = await collection.findOne({ type: sanitized.type, key: sanitized.key });

  if (!existing) {
    if (isDryRun) {
      return { action: 'INSERTED', record: sanitized, dryRun: true };
    }
    try {
      await collection.insertOne(sanitized);
      return { action: 'INSERTED', record: sanitized };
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

  if (isDryRun) {
    return { action: 'UPDATED', record: { ...existing, sources: mergedSources, verified }, dryRun: true };
  }

  // Update in place
  await collection.updateOne(
    { _id: existing._id },
    {
      $set: {
        verified,
        verificationStatus,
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

  return { action: 'UPDATED', record: { ...existing, sources: mergedSources, verified } };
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
  const collection = getCommunityReportsCollection(customDb);
  if (!collection) {
    return { insertedCount: 0, updatedCount: 0, skippedCount: reports.length, errors: ['Database offline'] };
  }

  let insertedCount = 0;
  let updatedCount = 0;
  let skippedCount = 0;
  const errors = [];

  for (const report of reports) {
    const val = validateCommunityReport(report);
    if (!val.valid) {
      skippedCount++;
      errors.push(val.errors.join('; '));
      continue;
    }

    const sanitized = sanitizeCommunityReport(report);
    const existing = await collection.findOne({ normalizedKey: sanitized.normalizedKey });

    if (existing) {
      // Increment report count on existing unverified complaint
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
  const collection = getTrainingExamplesCollection(customDb);
  if (!collection) {
    return { insertedCount: 0, skippedCount: examples.length, errors: ['Database offline'] };
  }

  let insertedCount = 0;
  let skippedCount = 0;
  const errors = [];

  for (const item of examples) {
    const val = validateTrainingExample(item);
    if (!val.valid) {
      skippedCount++;
      errors.push(val.errors.join('; '));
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

  return { insertedCount, skippedCount, errors };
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
    const candidates = (Array.isArray(rawFeedData) && rawFeedData.length > 0 && rawFeedData[0]?.type && rawFeedData[0]?.key)
      ? rawFeedData
      : await adapter.parse(rawFeedData);
    fetchedCount = Array.isArray(candidates) ? candidates.length : 0;

    // 3. Ingest candidates with deduplication and provenance preservation (Safeguard 1 & 2)
    for (const cand of candidates) {
      try {
        const result = await ingestThreatRecord(cand, targetDb, options);
        if (result.action === 'INSERTED') insertedCount++;
        else if (result.action === 'UPDATED') updatedCount++;
        else {
          skippedCount++;
          if (result.reason) {
            errors.push({ code: 'SKIPPED', message: result.reason, sample: cand.key });
          }
        }
      } catch (err) {
        errorCount++;
        errors.push({ code: 'INGEST_ERROR', message: err.message, sample: cand?.key });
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
    errors.push({ code: err.name || 'FATAL_ERROR', message: err.message, sample: null });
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

    // 5. Update Feed Source stats
    const sourcesCollection = getFeedSourcesCollection(targetDb);
    if (sourcesCollection) {
      try {
        await sourcesCollection.updateOne(
          { sourceId: adapter.sourceId },
          {
            $set: {
              lastFetchedAt: startedAt,
              ...(status !== 'FAILED' ? { lastSuccessAt: completedAt } : {}),
              updatedAt: completedAt
            },
            $inc: { totalRecordsIngested: insertedCount }
          },
          { upsert: true }
        );
      } catch {}
    }
  }

  return logCandidate;
}

/**
 * Executes bulk threat ingestion divided into manageable batches of 250 records.
 * Supports unified logging, dry-run simulation, and partial-batch error containment.
 * 
 * @param {import('./adapters/base.adapter.mjs').BaseFeedAdapter} adapter
 * @param {Array<Record<string, any>>} candidates - Pre-parsed candidate array (e.g. up to 2500)
 * @param {Object} [options]
 * @param {number} [options.batchSize=250]
 * @param {boolean} [options.dryRun=false]
 * @param {import('mongodb').Db} [options.customDb]
 * @returns {Promise<{ totalFetched: number, totalInserted: number, totalUpdated: number, totalSkipped: number, totalErrors: number, chunksCount: number, batchSummaries: Array<Record<string, any>>, dryRun: boolean, durationMs: number }>}
 */
export async function runChunkedIngestion(adapter, candidates, options = {}) {
  const list = Array.isArray(candidates) ? candidates : [];
  const batchSize = Math.max(1, Math.min(MAX_CHUNK_SIZE, Number.isInteger(options.batchSize) && options.batchSize > 0 ? options.batchSize : DEFAULT_CHUNK_SIZE));
  const startedAt = new Date();
  const isDryRun = Boolean(options.dryRun);

  let totalFetched = list.length;
  let totalInserted = 0;
  let totalUpdated = 0;
  let totalSkipped = 0;
  let totalErrors = 0;
  const batchSummaries = [];

  // Slice candidate array into chunks of batchSize (default 250)
  for (let i = 0; i < list.length; i += batchSize) {
    const chunk = list.slice(i, i + batchSize);
    const summary = await runIngestionBatch(adapter, chunk, options);
    batchSummaries.push(summary);

    totalInserted += summary.insertedCount;
    totalUpdated += summary.updatedCount;
    totalSkipped += summary.skippedCount;
    totalErrors += summary.errorCount;
  }

  const completedAt = new Date();
  const durationMs = completedAt.getTime() - startedAt.getTime();

  return {
    totalFetched,
    totalInserted,
    totalUpdated,
    totalSkipped,
    totalErrors,
    chunksCount: batchSummaries.length,
    batchSummaries,
    dryRun: isDryRun,
    durationMs
  };
}

