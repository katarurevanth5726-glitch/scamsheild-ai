# ScamShield AI — Database Operations & Maintenance Manual

**Project:** ScamShield AI  
**Database:** MongoDB Atlas (`scamshield`)  
**Host:** Render Web Service  
**Phase:** Phase 1 of 7 — Production Database Foundation  

---

## 1. Environment Configuration

The ScamShield AI database layer is configured via environment variables.

| Variable Name | Required | Default Value | Description |
| :--- | :--- | :--- | :--- |
| `MONGODB_URI` | **Yes (Prod)** | None | Standard or SRV connection string: `mongodb+srv://user:pass@cluster.mongodb.net/scamshield` |
| `MONGODB_DB_NAME` | No | `scamshield` | Target database name. |
| `MONGODB_TIMEOUT_MS` | No | `2500` | Fast connection & server selection timeout in milliseconds. |

> [!CAUTION]
> Never commit `MONGODB_URI` or any credentials into source code, git repositories, or `.env` tracking. Render securely injects `MONGODB_URI` via its Environment Variables settings.

---

## 2. Health Monitoring & Diagnostics

### 2.1 Live Health Check (`/api/status`)
The production health check endpoint continuously monitors database responsiveness:

```bash
curl -s https://scamsheild-ai-jhga.onrender.com/api/status
```

Response payload:
```json
{
  "aiConfigured": true,
  "backendOnline": true,
  "databaseOnline": true,
  "model": "gemini-3.8-flash",
  "fallbackModel": "gemini-3.5-flash-lite",
  "localScanningAvailable": true
}
```

- When `databaseOnline === true`, MongoDB Atlas responded to a live `{ ping: 1 }` command within 1500ms.
- When `databaseOnline === false`, MongoDB is unreachable or unconfigured. The backend continues to serve requests via local regex/heuristic algorithms and Gemini AI.

### 2.2 Diagnostic Functions
In application code (`web/db/mongo.mjs`):
- `getMongoHealth()`: Returns `{ connected: boolean, uriConfigured: boolean, dbName: string | null, lastError: string | null }`.
- `sanitizeMongoErrorMessage(err)`: Masks all URI credentials, passwords, and sensitive query tokens before logging.

---

## 3. Ingestion Operations & Batch Management

### 3.1 Chunk Sizing & Memory Limits
To prevent Node.js heap exhaustion and database write queue blocking during large threat intelligence imports:
- **Default Chunk Size:** 250 records (`DEFAULT_CHUNK_SIZE`).
- **Maximum Chunk Size:** 500 records (`MAX_CHUNK_SIZE`).
- Processing occurs sequentially chunk-by-chunk using `runChunkedIngestion()`.

### 3.2 Concurrency & E11000 Race Condition Handling
When multiple ingestion workers or cron threads process threat candidates simultaneously, two workers may attempt to insert the same new indicator at the exact same millisecond.

The ingestion engine in `web/services/ingestion.service.mjs` handles this race condition atomically:
1. Worker A and Worker B both see no existing document via `findOne`.
2. Worker A succeeds with `insertOne`.
3. Worker B receives an `E11000 duplicate key error` from MongoDB.
4. Worker B's catch block intercepts error code `11000`, refetches the newly created document by `{ type, key }`, and smoothly falls through to the provenance merging logic.
5. Zero unhandled rejections; zero lost feed metadata.

---

## 4. Safe Index & Schema Migrations

When rolling out new indexes in production:
1. All index definitions must be registered inside `ensureThreatIndexes()` in `web/db/mongo.mjs`.
2. `ensureThreatIndexes` is idempotent: calling `createIndex()` on an existing index is a fast no-op in MongoDB.
3. MongoDB 4.2+ builds indexes without taking exclusive collection locks, allowing continuous read and write traffic during index creation.
4. **Never drop existing indexes** without a multi-phase deprecation analysis.

---

## 5. Troubleshooting Common Operational Issues

### Issue 1: `databaseOnline: false` while backend is online
- **Root Cause A:** Network access list in MongoDB Atlas does not whitelist Render's outbound IP addresses.
  *Fix:* In MongoDB Atlas > Network Access, ensure `0.0.0.0/0` (Allow access from anywhere) is configured with strong SCRAM authentication.
- **Root Cause B:** `MONGODB_URI` environment variable missing or corrupted in Render Dashboard.
  *Fix:* Verify Render Environment Variables contain the valid `mongodb+srv://...` URI.

### Issue 2: Scanner queries timing out
- **Diagnosis:** Atlas cluster is experiencing high CPU or connection exhaustion.
- **Remedy:** The backend's `serverSelectionTimeoutMS: 2500` will automatically fail open. Check Atlas Metrics for spike in query latency or connection pool saturation. Adjust `maxPoolSize` if necessary.

