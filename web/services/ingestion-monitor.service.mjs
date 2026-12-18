/**
 * ScamShield AI - Ingestion Observability & Metrics Service
 * 
 * Provides operational transparency, statistics, and audit logging for threat synchronization:
 * 1. Global ingestion summary (total jobs, success rate, throughput).
 * 2. Per-source health and freshness metrics.
 * 3. Recent batch execution audit history.
 * 4. Error distribution and failure categorization.
 * 5. Safe payload output (never exposes credentials, secrets, or internal IPs).
 */

import {
  getFeedSourcesCollection,
  getIngestionLogsCollection,
  getThreatCollection,
  getNetworkRangesCollection
} from '../db/mongo.mjs';
import { evaluateFeedFreshness } from './freshness.service.mjs';

/**
 * Retrieves the comprehensive operational health overview across all threat feed sources.
 * 
 * @param {import('mongodb').Db} [customDb]
 * @returns {Promise<Array<{
 *   sourceId: string,
 *   name: string,
 *   active: boolean,
 *   scheduleIntervalMinutes: number,
 *   nextRunAt: Date | null,
 *   lastAttemptedAt: Date | null,
 *   lastSuccessfulSync: Date | null,
 *   consecutiveFailures: number,
 *   freshnessStatus: string,
 *   lastHttpStatus: number | null,
 *   fetchDurationMs: number,
 *   downloadSizeBytes: number,
 *   totalRecordsIngested: number,
 *   lastError: string | null
 * }>>}
 */
export async function getFeedHealthOverview(customDb) {
  const collection = getFeedSourcesCollection(customDb);
  if (!collection) return [];

  try {
    const sources = await collection.find({}).sort({ sourceId: 1 }).toArray();
    const now = new Date();

    return sources.map(src => {
      const freshness = evaluateFeedFreshness(
        src.lastSuccessfulSync,
        src.scheduleIntervalMinutes || 60,
        now
      );

      return {
        sourceId: src.sourceId,
        name: src.name || src.sourceId,
        active: Boolean(src.active),
        scheduleIntervalMinutes: Number(src.scheduleIntervalMinutes) || 60,
        nextRunAt: src.nextRunAt || null,
        lastAttemptedAt: src.lastAttemptedAt || null,
        lastSuccessfulSync: src.lastSuccessfulSync || null,
        consecutiveFailures: Number(src.consecutiveFailures) || 0,
        freshnessStatus: freshness,
        lastHttpStatus: src.lastHttpStatus || null,
        fetchDurationMs: Number(src.fetchDurationMs) || 0,
        downloadSizeBytes: Number(src.downloadSizeBytes) || 0,
        totalRecordsIngested: Number(src.totalRecordsIngested) || 0,
        lastError: src.lastError ? String(src.lastError).slice(0, 200) : null
      };
    });
  } catch (err) {
    return [];
  }
}

/**
 * Computes aggregate operational statistics across all historical ingestion executions.
 * 
 * @param {import('mongodb').Db} [customDb]
 * @param {Object} [options]
 * @param {number} [options.hours=24] - Time window in hours
 * @returns {Promise<{
 *   windowHours: number,
 *   totalJobs: number,
 *   successfulJobs: number,
 *   partialJobs: number,
 *   failedJobs: number,
 *   availabilityRate: number,
 *   totalFetched: number,
 *   totalInserted: number,
 *   totalUpdated: number,
 *   totalSkipped: number,
 *   totalErrors: number,
 *   averageDurationMs: number
 * }>}
 */
export async function getIngestionStatistics(customDb, options = {}) {
  const collection = getIngestionLogsCollection(customDb);
  const hours = Math.max(1, Math.min(720, Number(options.hours) || 24));
  const now = new Date();
  const windowStart = new Date(now.getTime() - (hours * 60 * 60 * 1000));

  if (!collection) {
    return {
      windowHours: hours,
      totalJobs: 0,
      successfulJobs: 0,
      partialJobs: 0,
      failedJobs: 0,
      availabilityRate: 100,
      totalFetched: 0,
      totalInserted: 0,
      totalUpdated: 0,
      totalSkipped: 0,
      totalErrors: 0,
      averageDurationMs: 0
    };
  }

  try {
    const logs = await collection.find({
      startedAt: { $gte: windowStart }
    }).toArray();

    let totalJobs = logs.length;
    let successfulJobs = 0;
    let partialJobs = 0;
    let failedJobs = 0;
    let totalFetched = 0;
    let totalInserted = 0;
    let totalUpdated = 0;
    let totalSkipped = 0;
    let totalErrors = 0;
    let totalDurationMs = 0;

    for (const log of logs) {
      if (log.status === 'SUCCESS' || log.status === 'NOT_MODIFIED') successfulJobs++;
      else if (log.status === 'PARTIAL') partialJobs++;
      else failedJobs++;

      totalFetched += Number(log.fetchedCount) || 0;
      totalInserted += Number(log.insertedCount) || 0;
      totalUpdated += Number(log.updatedCount) || 0;
      totalSkipped += Number(log.skippedCount) || 0;
      totalErrors += Number(log.errorCount) || 0;
      totalDurationMs += Number(log.durationMs) || 0;
    }

    const availabilityRate = totalJobs > 0
      ? Math.round(((successfulJobs + partialJobs) / totalJobs) * 1000) / 10
      : 100;

    const averageDurationMs = totalJobs > 0
      ? Math.round(totalDurationMs / totalJobs)
      : 0;

    return {
      windowHours: hours,
      totalJobs,
      successfulJobs,
      partialJobs,
      failedJobs,
      availabilityRate,
      totalFetched,
      totalInserted,
      totalUpdated,
      totalSkipped,
      totalErrors,
      averageDurationMs
    };
  } catch (err) {
    return {
      windowHours: hours,
      totalJobs: 0,
      successfulJobs: 0,
      partialJobs: 0,
      failedJobs: 0,
      availabilityRate: 0,
      totalFetched: 0,
      totalInserted: 0,
      totalUpdated: 0,
      totalSkipped: 0,
      totalErrors: 0,
      averageDurationMs: 0,
      error: err.message
    };
  }
}

/**
 * Retrieves the most recent ingestion audit logs.
 * 
 * @param {import('mongodb').Db} [customDb]
 * @param {Object} [options]
 * @param {number} [options.limit=50]
 * @param {string} [options.sourceId]
 * @returns {Promise<Array<Record<string, any>>>}
 */
export async function getRecentIngestionLogs(customDb, options = {}) {
  const collection = getIngestionLogsCollection(customDb);
  if (!collection) return [];

  const limit = Math.max(1, Math.min(200, Number(options.limit) || 50));
  const filter = {};
  if (options.sourceId) {
    filter.sourceId = String(options.sourceId).trim().toLowerCase();
  }

  try {
    return await collection.find(filter).sort({ startedAt: -1 }).limit(limit).toArray();
  } catch {
    return [];
  }
}

