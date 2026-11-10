# SCAMSHIELD AI — ADMINISTRATIVE FEED CONTROLS & API SPECIFICATION

**Service:** `web/server.mjs`, `web/services/scheduler.service.mjs`  
**Authentication:** Header `x-admin-key: <ADMIN_API_KEY>`  
**Base Path:** `/api/admin`  

---

## 1. Authentication & Security

All administrative routes require the `x-admin-key` HTTP request header:
- Evaluated against `process.env.ADMIN_API_KEY` (or `process.env.SCAMSHIELD_ADMIN_KEY`).
- If missing or mismatched: Returns HTTP 401 `{ "error": "Unauthorized. Valid x-admin-key header required." }`.
- In production, administrative keys should be stored securely in Render environment secrets and rotated periodically.

---

## 2. Administrative API Reference

### 2.1 Get Feed Health & Status
```http
GET /api/admin/feed-status
x-admin-key: <ADMIN_API_KEY>
```
Returns all registered feeds, active schedule intervals, last execution status, freshness, and global 24-hour availability statistics.

---

### 2.2 Trigger Manual Feed Synchronization
```http
POST /api/admin/feed-sync
x-admin-key: <ADMIN_API_KEY>
Content-Type: application/json

{
  "sourceId": "phishunt",
  "dryRun": false
}
```
Executes an immediate synchronization cycle for the requested source, bypassing the schedule interval. If `dryRun: true`, validates and parses indicators without writing to the database.

---

### 2.3 Toggle Feed Active State
```http
POST /api/admin/feed-toggle
x-admin-key: <ADMIN_API_KEY>
Content-Type: application/json

{
  "sourceId": "tweetfeed",
  "active": false
}
```
Enables or disables scheduled automatic synchronization for a specific feed.

---

### 2.4 Update Refresh Interval
```http
POST /api/admin/feed-interval
x-admin-key: <ADMIN_API_KEY>
Content-Type: application/json

{
  "sourceId": "phishunt",
  "intervalMinutes": 120
}
```
Updates the scheduled interval in minutes (bounded between 5 minutes and 10,080 minutes / 7 days).

---

### 2.5 View Ingestion History & Logs
```http
GET /api/admin/ingestion-history?sourceId=phishunt&limit=25
x-admin-key: <ADMIN_API_KEY>
```
Returns chronological execution logs from `ingestion_logs` including batch IDs, durations, record counts, and sanitized error summaries.

---

### 2.6 Inspect & Release Distributed Locks
```http
GET /api/admin/locks
x-admin-key: <ADMIN_API_KEY>
```
Lists all active distributed locks held across worker instances.

```http
POST /api/admin/unlock
x-admin-key: <ADMIN_API_KEY>
Content-Type: application/json

{
  "lockKey": "feed:phishunt"
}
```
Force-releases an active or stuck distributed lock.

