# SCAMSHIELD AI — ALERTING & INCIDENT RESPONSE GUIDE

## 1. Overview & Architecture

The ScamShield AI Operational Alerting System (`web/services/alerting.service.mjs`) provides centralized, real-time operational observability and incident classification across all threat intelligence, database connectivity, and feed ingestion subsystems.

### Alert Flow Pipeline
```
[ Telemetry Sources ]
   ├── Database Health Monitor (mongo.mjs / database-health.service.mjs)
   ├── Ingestion Engine (ingestion.service.mjs)
   ├── Feed Adapters & HTTP Sync (scheduler.service.mjs)
   └── Intelligence Query Engine (intelligence.service.mjs)
          │
          ▼
   [ Alerting Service ] ───▶ Cooldown & Deduplication Window (15m)
          │
          ├──▶ In-Memory Rolling History Buffer (Max 200 events)
          ├──▶ Structured Console JSON Telemetry (Sanitized)
          └──▶ Admin Observability Endpoints (/api/admin/alerts)
```

---

## 2. Standard Operational Alert Catalog

The system defines 6 core alert types with strict severity levels and triage workflows:

| Alert Type | Default Severity | Trigger Condition | Impact | Target Component |
| :--- | :--- | :--- | :--- | :--- |
| `MONGO_DISCONNECTED` | `CRITICAL` | `pingMongo()` fails or connection pool drops. | Fail-closed ingestion, fail-open scanner lookup. | MongoDB Atlas connection pool |
| `FEED_OUTAGE` | `WARNING` | Remote threat feed endpoint returns 5xx or fails 3 consecutive retries. | Feed sync delayed; stale indicators risk. | Source Feed Adapters |
| `INGESTION_FAILURE` | `WARNING` | Batch ingestion throws unhandled execution exception. | Loss of batch updates; possible schema mismatch. | Ingestion Pipeline |
| `REJECTED_SPIKE` | `WARNING` | Rejected record count exceeds 50 in a single batch. | Potential upstream feed schema or format mutation. | Normalization / Validator |
| `SLOW_QUERY` | `WARNING` | Single database query execution time exceeds 250ms. | Elevated latency on scanner lookups. | MongoDB Index / Atlas Tier |
| `STALE_SOURCE` | `INFO` | Source feed has had no successful refresh in > 24 hours. | Degraded indicator freshness for specific source. | Background Feed Scheduler |

---

## 3. Deduplication & Cooldown Protocol

To prevent alert fatigue and notification storms during cascading network failures:
1. **Cooldown Window**: Each unique `alertType` is constrained by a 15-minute (`15 * 60 * 1000` ms) deduplication window.
2. **Suppression**: If an alert with the same `type` is raised within 15 minutes of the last emitted alert, it is suppressed from external notifications and tracked as deduplicated.
3. **Rolling Buffer**: The system retains the last 200 alert instances in memory for auditability without memory leak risks.
4. **Buffer Reset**: Alerts can be manually inspected or reset via administrative actions for emergency clearing.

---

## 4. Incident Response Runbooks

### 4.1. Incident: `MONGO_DISCONNECTED` (Critical)
* **Detection**: Alert triggered by health ping failure or pool error.
* **Immediate System Behavior**:
  - Ingestion service fails closed immediately; no partial writes or uncommitted batches occur.
  - Scanner engines fail open to avoid user payment/URL blocking during temporary outages.
* **Triage Steps**:
  1. Check Atlas Status page (cloud.mongodb.com).
  2. Verify network egress from Render hosting environment to Atlas cluster.
  3. Validate cluster IP Access List in Atlas Console (ensure `0.0.0.0/0` or Render static outbound IPs are present).
  4. Inspect Render environment variable `MONGODB_URI` (ensure credentials are sanitized and correct).
  5. Check database user roles and authentication database (`admin` vs target db).
  6. Call `GET /api/admin/health/database` to verify live ping status.

### 4.2. Incident: `FEED_OUTAGE` (Warning)
* **Detection**: Remote HTTP endpoint unreachable after exponential backoff.
* **Triage Steps**:
  1. Identify failing feed source via alert metadata (`source`).
  2. Check upstream feed provider status (e.g., Phishunt, URLhaus, OpenPhish).
  3. Test external connectivity from a local sandbox or diagnostic terminal.
  4. If source is permanently decommissioned or altered URL, update `DEFAULT_SOURCE_SCHEDULES` in `web/services/scheduler.service.mjs`.

### 4.3. Incident: `REJECTED_SPIKE` (Warning)
* **Detection**: >50 records rejected during a single ingestion cycle.
* **Triage Steps**:
  1. Inspect `rejectionReason` breakdown in `feed_sync_history`.
  2. Common causes:
     - Upstream feed added new non-standard columns or changed delimiter (e.g. CSV header changes).
     - Upstream feed published invalid IP format or truncated URLs.
  3. Update feed adapter normalization regex in `web/services/adapters/`.

### 4.4. Incident: `SLOW_QUERY` (Warning)
* **Detection**: Query latency > 250ms.
* **Triage Steps**:
  1. Inspect query key type (URL, payment, hash, CIDR).
  2. Check collection index coverage using `GET /api/admin/analytics/collections`.
  3. Verify whether index scan (`IXSCAN`) is being used rather than collection scan (`COLLSCAN`).
  4. Review Atlas CPU and IOPS metrics in Atlas Cloud Console.

---

## 5. Administrative Endpoints

- **Retrieve Recent Alerts**: `GET /api/admin/alerts`
  - Returns: `{ success: true, count: N, alerts: [...] }`
- **Trigger / Dispatch Alert**: `POST /api/admin/alerts/trigger`
  - Body: `{ type: "SLOW_QUERY", message: "Query exceeded 250ms", metadata: { latencyMs: 290 } }`

