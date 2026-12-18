# SCAMSHIELD AI — INGESTION OBSERVABILITY & METRICS GUIDE

**Service:** `web/services/ingestion-monitor.service.mjs`  
**Purpose:** Operational health monitoring, statistics aggregation, and audit inspection.  

---

## 1. Monitored Feed Metrics (`feed_sources`)

For every registered threat intelligence provider, ScamShield AI tracks:

1. **State & Scheduling**:
   - `active`: Whether the feed is enabled.
   - `scheduleIntervalMinutes`: Current cadence in minutes.
   - `nextRunAt`: Planned UTC timestamp for next execution.
2. **Execution Timestamps**:
   - `lastAttemptedAt`: Last synchronization attempt (success or failure).
   - `lastSuccessfulFetch`: Last HTTP fetch resulting in 200 OK or 304 Not Modified.
   - `lastSuccessfulSync`: Last complete database ingestion.
3. **HTTP & Network Telemetry**:
   - `lastHttpStatus`: Last returned HTTP code (e.g. 200, 304, 429, 503).
   - `fetchDurationMs`: Latency of the network request.
   - `downloadSizeBytes`: Size of the downloaded feed body.
4. **Ingestion Volume & Reliability**:
   - `totalRecordsIngested`: Cumulative indicators inserted/updated.
   - `consecutiveFailures`: Count of sequential failures (resets to 0 on success).
   - `freshnessStatus`: `FRESH`, `DEGRADED`, `STALE`, or `OFFLINE`.
   - `lastError`: Sanitized error summary (API keys redacted).

---

## 2. Ingestion Audit Logs (`ingestion_logs`)

Every synchronization run records an immutable audit document:

```javascript
{
  batchId: "batch_1731234567_a1b2c3d4",
  sourceId: "phishunt",
  startedAt: ISODate("2026-11-10T12:00:00Z"),
  completedAt: ISODate("2026-11-10T12:00:02Z"),
  durationMs: 2150,
  status: "SUCCESS", // "SUCCESS" | "PARTIAL" | "FAILED" | "NOT_MODIFIED"
  fetchedCount: 100,
  insertedCount: 85,
  updatedCount: 15,
  skippedCount: 0,
  errorCount: 0,
  errors: [],
  metadata: {
    httpStatus: 200,
    downloadSizeBytes: 45210,
    etag: '"w/12345"',
    instanceId: "render_worker_1024_abc123"
  },
  createdAt: ISODate("2026-11-10T12:00:02Z")
}
```

---

## 3. Observability API

Administrators can retrieve aggregated metrics over rolling time windows:

```http
GET /api/admin/feed-status
x-admin-key: <ADMIN_API_KEY>
```

### Example Response:
```json
{
  "feeds": [
    {
      "sourceId": "phishunt",
      "name": "Phishunt",
      "active": true,
      "scheduleIntervalMinutes": 60,
      "freshnessStatus": "FRESH",
      "lastHttpStatus": 200,
      "totalRecordsIngested": 12500,
      "consecutiveFailures": 0
    }
  ],
  "statistics": {
    "windowHours": 24,
    "totalJobs": 96,
    "successfulJobs": 94,
    "partialJobs": 2,
    "failedJobs": 0,
    "availabilityRate": 100.0,
    "totalFetched": 18450,
    "totalInserted": 14200,
    "totalUpdated": 4250,
    "averageDurationMs": 1450
  },
  "schedulerRunning": true
}
```

