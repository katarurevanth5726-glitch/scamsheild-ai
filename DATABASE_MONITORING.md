# SCAMSHIELD AI — DATABASE HEALTH MONITORING
## Real-Time Observability, Latency Telemetry & Health Check API

### 1. Architecture Overview
The Database Health Monitoring service ([`web/services/database-health.service.mjs`](file:///c:/Users/katar/Downloads/ScamShield-Collab/web/services/database-health.service.mjs)) provides centralized, real-time observability into the MongoDB Atlas cluster (`scamshield`) powering ScamShield AI.

The monitoring engine continuously tracks:
* **Live Database Connectivity:** Validates active ping response times (`pingMongo()`).
* **Connection Pool Status:** Tracks max and min pool boundaries (default: 10 max connections).
* **Query Latency:** Measures moving average response times for threat intelligence lookups.
* **Rolling Availability:** Calculates 24-hour uptime availability percentage.
* **Failure Counter:** Monitors operation timeouts, query errors, and topology reconnection events.

### 2. Status Classifications
The database state is classified into three operational health tiers:
* **`HEALTHY`:** Live ping responsive ($\le 250\text{ ms}$), zero active connection failures, query latency within expected thresholds.
* **`DEGRADED`:** Database ping exceeds $250\text{ ms}$ or isolated query errors detected ($\le 5$).
* **`OFFLINE`:** Cluster ping unreachable or network connection closed. The application automatically triggers fail-open behavior, falling back to local heuristic engines without interrupting user scans.

### 3. Monitoring API Reference
* **Endpoint:** `GET /api/admin/health/database`
* **Security:** Requires `x-admin-key` authentication.
* **Sample Response:**
```json
{
  "status": "HEALTHY",
  "connected": true,
  "pingMs": 1.2,
  "avgQueryMs": 2.4,
  "availabilityPct": 100.0,
  "totalQueries": 1420,
  "failedQueries": 0,
  "reconnections": 0,
  "pool": {
    "maxPoolSize": 10,
    "minPoolSize": 1
  },
  "lastError": null,
  "timestamp": "2026-11-10T18:00:00.000Z"
}
```

### 4. Credential Sanitization Invariant
All connection strings and diagnostic error logs are sanitized before output. The regex filters `mongodb+srv://***:***@` and strips password parameters to prevent credentials from ever appearing in API payloads, terminal outputs, or administrative responses.

