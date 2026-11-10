# ScamShield AI — Threat Feed Operations Manual

**Project:** ScamShield AI  
**Branch:** `revanth-work`  
**Phase:** Phase 2 of 7 — Multi-Source Open Threat Intelligence Engine  
**Execution Posture:** Production Hardened & Multi-Feed Standardized  

---

## 1. Operating Modes & CLI Invocations

ScamShield AI provides two distinct execution modes for threat intelligence synchronization.

### 1.1 Dry-Run Mode (Default, Zero Writes)
Executes end-to-end network fetching, format parsing, schema validation, indicator normalization, and duplicate evaluation against the database, with **zero database writes**:

```bash
# Run multi-source dry-run audit
node web/scripts/multi-source-pilot.mjs
```

**Guarantees:**
- No documents inserted, updated, or deleted.
- Full tabular audit report generated.
- Ingestion logs and metrics remain untouched.

---

### 1.2 Production Ingestion Mode (Explicit Write Flag)
Executes real database upserts and records audit logs in MongoDB Atlas:

```bash
# Requires explicit --execute-production-write flag and active MONGODB_URI
node web/scripts/multi-source-pilot.mjs --execute-production-write
```

**Fail-Closed Guarantees:**
- If `--execute-production-write` is specified but `MONGODB_URI` is unconfigured, execution immediately halts with exit code 1.
- If MongoDB Atlas is unreachable during connection startup, execution immediately halts. Local fail-open fallback is strictly prohibited for production writes.

---

## 2. Feed Source Management & Operational Controls

Feed sources are registered and tracked in the `feed_sources` collection in MongoDB Atlas.

### 2.1 Enabling / Disabling a Feed Source
An administrator can disable a compromised or noisy feed source without deleting any of its historical indicators:

```javascript
import { setFeedSourceEnabled } from './web/services/ingestion.service.mjs';

// Temporarily disable TweetFeed
await setFeedSourceEnabled('tweetfeed', false);

// Re-enable TweetFeed
await setFeedSourceEnabled('tweetfeed', true);
```

#### Historical Data Guarantee:
- Setting `active: false` updates the source configuration document in `feed_sources`.
- Pre-existing indicators from that source in `threat_records` remain completely intact.
- Scheduled ingestion workers check `source.active` and skip inactive sources without error.

---

### 2.2 Operational Metrics Tracking
Every batch synchronization automatically updates `feed_sources`:
- `lastFetchedAt`: Timestamp of the latest sync attempt.
- `lastSuccessAt`: Timestamp of the latest successful sync.
- `lastDurationMs`: Execution duration in milliseconds.
- `totalRecords`: Cumulative count of fetched records.
- `validRecords`: Cumulative count of schema-valid records.
- `rejectedRecords`: Cumulative count of malformed records rejected.
- `failureCount`: Incremented on network/parsing failure; reset to 0 on success.

---

## 3. Rate Limits & Cooldown Protocols

| Source | Recommended Fetch Interval | Enforcement Mechanism |
| :--- | :--- | :--- |
| `phishunt` | Hourly | Scheduled cron job |
| `phishing_database` | Daily (24h) | Repository commit tracking |
| `tweetfeed` | Every 30 minutes | Scheduled cron job |
| `spamhaus_drop` | Every 6 hours | Provider cache headers |
| `urlhaus` (API) | Every 15 minutes | Provider rate limits |
| `urlhaus` (Export) | Minimum 5 minutes | `MIN_EXPORT_INTERVAL_MS = 300,000ms` enforced in code |
| `threatfox` | Every 15 minutes | Provider rate limits |

### URLhaus 5-Minute Cooldown:
The official abuse.ch URLhaus export endpoint enforces a strict 5-minute cooldown between bulk export downloads. The `UrlhausAdapter` tracks `lastBulkExportAt` in memory; attempts to download within 5 minutes throw a clear cooldown error with remaining wait seconds.

