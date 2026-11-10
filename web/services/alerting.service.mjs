/**
 * ScamShield AI - Operational Alerting & Incident Monitoring Service
 * 
 * Manages incident detection, alert deduplication, notification cooldowns,
 * and auditable incident history across database and feed ingestion layers.
 * 
 * Monitored Incident Types:
 * - MONGO_DISCONNECTED: Database connection loss or unreachable cluster.
 * - FEED_OUTAGE: Feed consecutive failures exceeding critical threshold.
 * - INGESTION_FAILURE: Scheduled batch sync crash or fatal parser exception.
 * - REJECTED_SPIKE: High ratio of rejected candidates in an ingestion batch.
 * - SLOW_QUERY: Database query or ping exceeding latency threshold.
 * - STALE_SOURCE: Source overdue for collection by > 3x scheduled interval.
 */

export const ALERT_SEVERITIES = Object.freeze({
  CRITICAL: 'CRITICAL',
  HIGH: 'HIGH',
  MEDIUM: 'MEDIUM',
  LOW: 'LOW'
});

export const ALERT_TYPES = Object.freeze({
  MONGO_DISCONNECTED: 'MONGO_DISCONNECTED',
  FEED_OUTAGE: 'FEED_OUTAGE',
  INGESTION_FAILURE: 'INGESTION_FAILURE',
  REJECTED_SPIKE: 'REJECTED_SPIKE',
  SLOW_QUERY: 'SLOW_QUERY',
  STALE_SOURCE: 'STALE_SOURCE'
});

const DEFAULT_COOLDOWN_MS = 15 * 60 * 1000; // 15 minutes alert cooldown per type

class AlertingService {
  constructor(cooldownMs = DEFAULT_COOLDOWN_MS) {
    this.cooldownMs = cooldownMs;
    this.lastAlertTime = new Map(); // alertKey -> timestamp
    this.alertHistory = []; // array of { alertId, type, severity, message, details, timestamp }
  }

  _makeKey(type, sourceId = 'system') {
    return `${type}:${sourceId}`;
  }

  /**
   * Evaluates and triggers an operational alert if outside the deduplication cooldown.
   * 
   * @param {Object} alert
   * @param {string} alert.type
   * @param {string} alert.severity
   * @param {string} alert.message
   * @param {string} [alert.sourceId='system']
   * @param {Record<string, any>} [alert.details]
   * @returns {{ triggered: boolean, alertId?: string, cooldownActive?: boolean }}
   */
  triggerAlert(alert) {
    const type = alert.type || ALERT_TYPES.INGESTION_FAILURE;
    const sourceId = alert.sourceId || 'system';
    const key = this._makeKey(type, sourceId);
    const now = Date.now();

    const lastTime = this.lastAlertTime.get(key) || 0;
    if (now - lastTime < this.cooldownMs) {
      return { triggered: false, cooldownActive: true };
    }

    const alertId = `alt_${now}_${Math.random().toString(36).slice(2, 8)}`;
    const alertEntry = {
      alertId,
      type,
      severity: alert.severity || ALERT_SEVERITIES.MEDIUM,
      message: String(alert.message || 'Operational incident detected').trim(),
      sourceId,
      details: typeof alert.details === 'object' && alert.details !== null ? { ...alert.details } : {},
      timestamp: new Date().toISOString()
    };

    this.lastAlertTime.set(key, now);
    this.alertHistory.unshift(alertEntry);

    // Keep rolling history bounded to 200 events
    if (this.alertHistory.length > 200) {
      this.alertHistory.pop();
    }

    if (process.env.NODE_ENV !== 'test') {
      console.warn(`[ScamShield Alert - ${alertEntry.severity}] [${type}] ${alertEntry.message}`);
    }

    return { triggered: true, alertId, alert: alertEntry };
  }

  /**
   * Retrieves active and recent alerts.
   * @param {number} [limit=50]
   */
  getRecentAlerts(limit = 50) {
    return this.alertHistory.slice(0, Math.min(200, limit));
  }

  /**
   * Clears internal state (useful for tests).
   */
  reset() {
    this.lastAlertTime.clear();
    this.alertHistory = [];
  }
}

export const operationalAlerts = new AlertingService();

