/**
 * ScamShield AI - Database Capacity & Growth Management Service
 * 
 * Monitors storage footprint, document growth velocity, average record sizes,
 * and projects capacity forecasts against cluster storage thresholds.
 * 
 * Invariants:
 * - Never executes automatic index drops or database plan alterations.
 * - Forecasts derived from actual document counts and schema metrics.
 */

import { getCollectionAnalytics } from './collection-analytics.service.mjs';

const DEFAULT_STORAGE_CAPACITY_MB = 512; // Standard Atlas Free/M0 tier limit (512MB)
const WARNING_THRESHOLD_PERCENT = 80;

/**
 * Evaluates current capacity utilization and computes growth projections.
 * 
 * @param {import('mongodb').Db} [customDb]
 * @param {Object} [options]
 * @param {number} [options.capacityMb=512]
 * @param {number} [options.dailyIngestionRate=250]
 * @returns {Promise<{
 *   capacityMb: number,
 *   usedStorageMb: number,
 *   usedStoragePct: number,
 *   status: 'NORMAL' | 'WARNING' | 'CRITICAL',
 *   metrics: {
 *     totalDocuments: number,
 *     avgRecordSizeBytes: number,
 *     estimatedDailyGrowthKb: number
 *   },
 *   projection: {
 *     daysUntilThreshold: number,
 *     projectedMonthStorageMb: number
 *   },
 *   warning: string | null
 * }>}
 */
export async function evaluateDatabaseCapacity(customDb, options = {}) {
  const capacityMb = Number(options.capacityMb) || DEFAULT_STORAGE_CAPACITY_MB;
  const analytics = await getCollectionAnalytics(customDb);

  const totalDocuments = analytics.totals.totalDocuments || 0;
  const totalStorageKb = analytics.totals.totalStorageKb || 0;
  const usedStorageMb = Number((totalStorageKb / 1024).toFixed(2));
  const usedStoragePct = Number(((usedStorageMb / capacityMb) * 100).toFixed(2));

  // Average record size across collections
  const avgRecordSizeBytes = totalDocuments > 0
    ? Math.round((totalStorageKb * 1024) / totalDocuments)
    : 400;

  // Growth projections based on daily ingestion estimate
  const dailyRate = Number(options.dailyIngestionRate) || 250;
  const estimatedDailyGrowthKb = Number(((dailyRate * avgRecordSizeBytes) / 1024).toFixed(1));
  const estimatedDailyGrowthMb = estimatedDailyGrowthKb / 1024;

  const remainingMb = Math.max(0, capacityMb - usedStorageMb);
  const daysUntilThreshold = estimatedDailyGrowthMb > 0
    ? Math.floor(remainingMb / estimatedDailyGrowthMb)
    : 9999;

  const projectedMonthStorageMb = Number((usedStorageMb + (estimatedDailyGrowthMb * 30)).toFixed(2));

  let status = 'NORMAL';
  let warning = null;

  if (usedStoragePct >= 90) {
    status = 'CRITICAL';
    warning = `Critical storage warning: Cluster storage utilization at ${usedStoragePct}% of ${capacityMb}MB limit.`;
  } else if (usedStoragePct >= WARNING_THRESHOLD_PERCENT) {
    status = 'WARNING';
    warning = `Storage warning: Cluster storage utilization at ${usedStoragePct}%. Projected to reach capacity in ${daysUntilThreshold} days.`;
  }

  return {
    capacityMb,
    usedStorageMb,
    usedStoragePct,
    status,
    metrics: {
      totalDocuments,
      avgRecordSizeBytes,
      estimatedDailyGrowthKb
    },
    projection: {
      daysUntilThreshold,
      projectedMonthStorageMb
    },
    warning
  };
}

