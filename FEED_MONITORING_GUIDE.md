# SCAMSHIELD AI — FEED MONITORING & MANAGEMENT GUIDE
## Operational Monitoring, Administrative Controls & Provenance Inspection

### 1. Overview
The Feed Monitoring system provides real-time supervisory control over all threat intelligence providers connected to ScamShield AI:
1. `phishunt` (Phishunt community feed)
2. `phishing_database` (Phishing.Database active domains)
3. `tweetfeed` (TweetFeed OSINT feeds)
4. `urlhaus` (abuse.ch URLhaus recent malicious links)
5. `threatfox` (abuse.ch ThreatFox IOCs)
6. `spamhaus_drop` (Spamhaus Don't Route Or Peer network blocks)

### 2. Monitored Telemetry Per Feed
The administrative interface reports:
* **License & Attribution:** Licensing tier (CC0, MIT, Commercial, Attribution Required).
* **Operational Status:** `ACTIVE`, `DEGRADED`, `SUSPENDED`, `OFFLINE`.
* **Sync Timestamps:** `lastFetchedAt`, `lastSuccessAt`, and calculated next execution.
* **HTTP Health:** Most recent HTTP response status (e.g. 200, 304, 429) and sanitized error message if failing.
* **Ingestion Metrics:** Total fetched, accepted, rejected, inserted, and updated records.
* **Failure Streak:** Consecutive failure counter (triggers circuit breaker degradation at 5).

### 3. Administrative Control Actions

#### 3.1 Trigger Manual Synchronization
Forces immediate out-of-band ingestion for an individual source (bypassing normal interval timers):
* **Request:** `POST /api/admin/feed-sync`
* **Headers:** `x-admin-key: <ADMIN_API_KEY>`
* **Payload:** `{ "sourceId": "urlhaus", "force": true, "dryRun": false }`

#### 3.2 Toggle Feed State
Administratively enables or disables automated polling:
* **Request:** `POST /api/admin/feed-toggle`
* **Payload:** `{ "sourceId": "tweetfeed", "active": false }`

#### 3.3 Update Refresh Interval
Modifies collection frequency dynamically without restarting the Node.js application:
* **Request:** `POST /api/admin/feed-interval`
* **Payload:** `{ "sourceId": "phishunt", "intervalMinutes": 120 }`

#### 3.4 Suspend / Reinstate Feed
Suspends an erratic provider while preserving all existing indicator provenance:
* **Request:** `POST /api/admin/sources/status`
* **Payload:** `{ "sourceId": "unreliable_feed", "action": "SUSPEND", "reason": "High false positive rate" }`

