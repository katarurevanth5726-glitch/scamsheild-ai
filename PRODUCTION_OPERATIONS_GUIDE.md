# SCAMSHIELD AI — PRODUCTION OPERATIONS & MAINTENANCE GUIDE

## 1. Daily Operations Checklist

Production operators responsible for ScamShield AI should follow this standard daily operational routine:

1. **Check Service & Database Status**:
   - Hit `GET /api/status`. Confirm both `backendOnline: true` and `databaseOnline: true`.
   - Hit `GET /api/admin/health/database`. Verify connection pool latency $< 100\text{ms}$ and availability $> 99.5\%$.
2. **Review Ingestion Pipeline Health**:
   - Check `GET /api/admin/analytics/dashboard`.
   - Ensure scheduled feeds have run within their configured cadences.
   - Verify rejected indicators remain low ($< 5\%$ of ingested volume).
3. **Inspect Active Alerts**:
   - Check `GET /api/admin/alerts`. Address any `WARNING` or `CRITICAL` entries following `ALERTING_AND_INCIDENT_RESPONSE.md`.
4. **Monitor False Positive Queue**:
   - Review pending submissions in `false_positive_disputes`. Resolve verified benign reports to update risk scores and invalidate caches immediately.

---

## 2. Environment Variables & Configuration

The application is configured via standard environment variables:

| Variable Name | Default Value | Description |
| :--- | :--- | :--- |
| `PORT` | `3000` | HTTP port for Node.js Express server. |
| `NODE_ENV` | `production` | Node execution environment. |
| `MONGODB_URI` | `None (Required)` | Encrypted MongoDB Atlas SRV connection string. |
| `MONGODB_DB_NAME` | `scamshield` | Production database name. |
| `ADMIN_API_KEY` | `None (Recommended)` | Bearer key for administrative API endpoints (`/api/admin/*`). |
| `ENABLE_BACKGROUND_SCHEDULER` | `false` | Enables autonomous background feed sync timer (default: disabled in dev/local). |
| `FEED_SYNC_INTERVAL_HOURS` | `12` | Default interval for sources lacking explicit cadence. |
| `CACHE_TTL_MS` | `300000` (5 mins) | Time-to-live for cached threat indicator lookups. |
| `CACHE_MAX_ENTRIES` | `5000` | Maximum entries retained in the LRU threat intelligence cache. |

---

## 3. Feed Ingestion Operations

### 3.1. Manual On-Demand Ingestion
To execute a targeted ingestion cycle for a specific feed source:
```bash
node web/scripts/run-ingestion.mjs --source phishunt --limit 100
```
Flags:
- `--source <name>`: Source feed key (`phishunt`, `phishing-database`, `tweetfeed`, `urlhaus`, `openphish`).
- `--limit <number>`: Maximum number of raw indicators to retrieve and process.
- `--dry-run`: Normalizes and validates records without writing to MongoDB.

### 3.2. Inspecting Ingestion Logs
Query the latest sync logs via the administrative analytics endpoint:
```bash
curl -H "x-admin-key: $ADMIN_API_KEY" https://scamshield.onrender.com/api/admin/analytics/dashboard
```

---

## 4. Cache & Memory Management

The in-memory threat cache (`web/services/intelligence-cache.service.mjs`) prevents repetitive database queries for hot indicators (e.g., active high-frequency phishing URLs or scam UPI IDs):
- **Cache Hit Telemetry**: Monitored via `GET /api/admin/analytics/cache`.
- **Manual Cache Purge**: If threat classifications are modified out-of-band:
  ```bash
  curl -X POST -H "x-admin-key: $ADMIN_API_KEY" https://scamshield.onrender.com/api/admin/analytics/cache/clear
  ```

---

## 5. False Positive Resolution Workflow

When a legitimate merchant, domain owner, or citizen files a dispute:
1. Review dispute payload via `GET /api/admin/disputes` or database lookup in `false_positive_disputes`.
2. Evaluate domain/UPI history, reputation, and supporting evidence.
3. Call dispute resolution:
   - Updates dispute status to `RESOLVED_FALSE_POSITIVE`.
   - Lowers threat confidence or marks record as `BENIGN`.
   - **Immediately purges threat cache** for that indicator key so subsequent scanner requests receive instant remediation.

