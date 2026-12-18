/**
 * ScamShield AI - Automated Operational Reports Service
 * 
 * Synthesizes periodic operational executive summaries across all seven phases:
 * - Supports DAILY, WEEKLY, and MONTHLY reporting scopes.
 * - Compiles health metrics, collection sizes, threat totals, source reliability,
 *   ingestion job throughput, and capacity projections.
 * - Utilizes real stored data exclusively.
 */

import { getDatabaseHealth } from './database-health.service.mjs';
import { getCollectionAnalytics } from './collection-analytics.service.mjs';
import { getThreatDashboardOverview } from './threat-dashboard.service.mjs';
import { evaluateDatabaseCapacity } from './capacity-management.service.mjs';
import { runThreatQualityAudit } from './quality-audit.service.mjs';

/**
 * Compiles a comprehensive operational report.
 * 
 * @param {'DAILY' | 'WEEKLY' | 'MONTHLY'} scope
 * @param {import('mongodb').Db} [customDb]
 * @returns {Promise<Record<string, any>>}
 */
export async function generateOperationalReport(scope = 'DAILY', customDb) {
  const [health, analytics, dashboard, capacity, audit] = await Promise.all([
    getDatabaseHealth(customDb),
    getCollectionAnalytics(customDb),
    getThreatDashboardOverview(customDb),
    evaluateDatabaseCapacity(customDb),
    runThreatQualityAudit(customDb, { dryRun: true, limit: 500 })
  ]);

  return {
    reportType: `${scope.toUpperCase()}_OPERATIONAL_REPORT`,
    generatedAt: new Date().toISOString(),
    executiveSummary: {
      systemStatus: health.status,
      databaseConnected: health.connected,
      totalThreatIndicators: dashboard.threatStats.total,
      verifiedCount: dashboard.threatStats.verified,
      unverifiedCount: dashboard.threatStats.unverified,
      activeFeedSources: dashboard.sourceStats.activeSources,
      ingestionSuccessRatePct: dashboard.ingestionAnalytics.successRatePct,
      storageUsedMb: capacity.usedStorageMb,
      storageCapacityPct: capacity.usedStoragePct
    },
    sections: {
      databaseHealth: health,
      collections: analytics.collections,
      threatCategories: dashboard.indicatorCategories,
      feeds: dashboard.feedMonitoring,
      ingestionMetrics: dashboard.ingestionAnalytics,
      dataQualityAudit: {
        totalAudited: audit.totalAudited,
        healthyCount: audit.healthyCount,
        issuesFound: audit.issuesFound,
        findings: audit.findings
      },
      capacityProjection: capacity.projection
    }
  };
}

