# SCAMSHIELD AI — COMPLETE DATABASE & THREAT INTELLIGENCE ARCHITECTURE

## 1. System Vision & Architecture Overview

ScamShield AI is an autonomous, enterprise-grade fraud detection and threat intelligence platform designed to protect Indian citizens and digital payment users against real-time financial fraud, phishing campaigns, malicious infrastructure, and digital arrest scams.

The threat intelligence infrastructure is organized into a modular 7-tier architecture spanning data ingestion, normalization, storage, lifecycle management, caching, analytics, and real-time scanner integration.

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                       SCAMSHIELD AI APPLICATION LAYER                       │
│  UPI Scanner  │  URL Scanner  │  SMS Scanner  │ QR Scanner │ Screenshot AI  │
└──────────────────────────────────────┬──────────────────────────────────────┘
                                       │ Real-time Indicator Queries (<10ms)
                                       ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                    INTELLIGENCE QUERY & CACHE ENGINE                         │
│  LRU Memory Cache (5,000 max, 5m TTL)  │ Stampede In-Flight Deduplication   │
│  CIDR Subnet Matcher (IPv4 / IPv6)     │ Multi-Source Corroboration Engine  │
└──────────────────────────────────────┬──────────────────────────────────────┘
                                       │ Cache Miss / Secondary Resolution
                                       ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                     MONGODB ATLAS PRODUCTION DATABASE                        │
│  Primary Cluster: scamshield (Replica Set, TLS 1.3, SCRAM-SHA-256)          │
│  Collections:                                                               │
│    ├── threat_indicators          ├── feed_sync_history                     │
│    ├── ip_reputation_indicators   ├── false_positive_disputes               │
│    └── feed_sources                                                         │
└──────────────────────────────────────▲──────────────────────────────────────┘
                                       │ Batch Ingestion & Sync Writes
┌──────────────────────────────────────┴──────────────────────────────────────┐
│                  AUTOMATED INGESTION & SCHEDULER ENGINE                      │
│  Cron / Interval Scheduler   │ Distributed Job Locking (TTL Leases)         │
│  Retry with Backoff          │ Rollback & Non-Destructive Deduplication     │
└──────────────────────────────────────▲──────────────────────────────────────┘
                                       │ Standardized Feed Adapters
┌──────────────────────────────────────┴──────────────────────────────────────┐
│                    MULTI-SOURCE OPEN THREAT FEEDS                           │
│  Phishunt │ Phishing.Database │ Spamhaus DROP │ TweetFeed │ URLhaus │ OpenPhish │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

## 2. Seven-Phase Implementation Progression

The database and threat intelligence architecture represents the realization of seven interconnected engineering phases:

1. **Phase 1 — Database Foundation & Hardening**:
   - Connection pool resilience (`maxPoolSize: 10`, `minPoolSize: 2`, `serverSelectionTimeoutMS: 5000`).
   - Live database ping (`pingMongo()`) powering `/api/status`.
   - Strict log sanitization masking passwords and connection strings.
   - Fail-open scanning for client availability; fail-closed ingestion for data integrity.

2. **Phase 2 — Multi-Source Open Threat Intelligence Engine**:
   - Object-oriented adapter hierarchy (`BaseFeedAdapter`).
   - Feed adapters for Phishunt, Phishing.Database, Spamhaus DROP, TweetFeed, URLhaus, OpenPhish.
   - Comprehensive provenance preservation (`source`, `sourceUrl`, `externalId`, `tags`, `rawIndicators`).
   - Canonical normalization across URLs, domains, and payment identifiers.

3. **Phase 3 — Real-World Threat Database Population**:
   - Controlled multi-source ingestion workflow.
   - E11000 duplicate key conflict handling and non-destructive upserts.
   - Rollback safeguards protecting pre-existing verified intelligence.

4. **Phase 4 — Advanced Threat Intelligence & Network Indicators**:
   - High-performance IPv4 and IPv6 binary CIDR matching (`cidr-matcher.mjs`).
   - Reputation tracking for Autonomous Systems (ASNs) and network ranges (`ip_reputation_indicators`).
   - SHA256 malware hash detection and multi-source indicator cross-correlation (`threat-correlation.service.mjs`).

5. **Phase 5 — Automated Ingestion & Synchronization Engine**:
   - Autonomous background scheduler (`scheduler.service.mjs`) with per-source refresh intervals.
   - MongoDB-backed distributed job locking (`distributed-lock.service.mjs`) with 15-minute expiring leases.
   - Resilient retry protocol with exponential backoff and network jitter.

6. **Phase 6 — Threat Intelligence Quality & Lifecycle Management**:
   - 6-state verification engine (`verification.service.mjs`).
   - Source reliability dynamic scoring (`source-reliability.service.mjs`).
   - False-positive dispute management workflow (`false-positive.service.mjs`).
   - Composite threat risk scoring model ($0-100$) integrating corroboration and age decay.
   - Automated retention policies and indicator expiration.

7. **Phase 7 — Production Monitoring, Analytics & Operational Readiness**:
   - Real-time database health monitor (`database-health.service.mjs`).
   - Collection storage and growth analytics (`collection-analytics.service.mjs`).
   - Threat intelligence dashboard telemetry (`threat-dashboard.service.mjs`).
   - High-throughput LRU in-memory cache with stampede protection (`intelligence-cache.service.mjs`).
   - Operational alerting engine (`alerting.service.mjs`) with cooldown deduplication.
   - Capacity management & forecasting (`capacity-management.service.mjs`).
   - Executive operational reporting engine (`operational-reports.service.mjs`).

---

## 3. Database Schema Specifications

### 3.1. Collection: `threat_indicators`
Stores normalized malicious indicators across all modalities:
- `key` (String, Indexed Unique): Canonical representation (e.g. `upi:scammer@okhdfcbank`, `url:https://phish.com`).
- `type` (Enum): `['PAYMENT', 'URL', 'MESSAGE', 'QR_CODE', 'IMAGE']`.
- `category` (String): e.g. `PHISHING_URL`, `UPI_FRAUD`, `MALWARE_DROP`, `DIGITAL_ARREST`.
- `confidence` (Number, 0-100): Calculated threat confidence score.
- `verificationStatus` (Enum): `['UNVERIFIED', 'COMMUNITY_REPORTED', 'SUSPICIOUS', 'VERIFIED_MALICIOUS', 'CONFIRMED_FRAUD', 'BENIGN']`.
- `firstSeen` (Date), `lastSeen` (Date): Temporal footprint.
- `sources` (Array of Subdocuments): Provenance tracking per contributing feed (`sourceName`, `externalId`, `ingestedAt`, `reliabilityScore`).
- `corroborationCount` (Number): Count of independent sources confirming this threat.
- `status` (Enum): `['ACTIVE', 'UNDER_REVIEW', 'DISPUTED', 'BENIGN', 'EXPIRED']`.
- `metadata` (Object): Specific threat attributes (malware family, bank code, IP info).

### 3.2. Collection: `ip_reputation_indicators`
Stores network-level threats and CIDR subnet blocks:
- `indicator` (String, Indexed): IP address, CIDR range, or subnet.
- `type` (Enum): `['IPV4', 'IPV6', 'CIDR_V4', 'CIDR_V6', 'ASN']`.
- `reputationScore` (Number, 0-100): Malicious reputation score.
- `network` (Object): Network boundaries, start IP int, end IP int, prefix length.
- `associatedThreatCount` (Number): Number of malware/phishing indicators hosted.
- `firstSeen`, `lastSeen` (Date).

### 3.3. Collection: `feed_sync_history`
Maintains operational audit logs for every ingestion cycle:
- `syncId` (String, Indexed Unique): UUID for batch tracking.
- `source` (String, Indexed): Source identifier (e.g., `phishunt`).
- `startedAt` (Date), `completedAt` (Date).
- `durationMs` (Number): Total ingestion runtime.
- `fetchedCount`, `ingestedCount`, `updatedCount`, `duplicateCount`, `rejectedCount` (Numbers).
- `status` (Enum): `['RUNNING', 'COMPLETED', 'FAILED', 'PARTIAL']`.
- `error` (String, Optional): Sanitized error message if failed.

### 3.4. Collection: `false_positive_disputes`
Tracks citizen and organization reports disputing false detections:
- `disputeId` (String, Indexed Unique): UUID.
- `threatKey` (String, Indexed): Indicator under review.
- `status` (Enum): `['PENDING', 'UNDER_INVESTIGATION', 'RESOLVED_FALSE_POSITIVE', 'REJECTED']`.
- `submittedBy` (String), `submissionReason` (String), `evidence` (Object).
- `createdAt` (Date), `resolvedAt` (Date), `resolvedBy` (String).

### 3.5. Collection: `feed_sources`
Tracks threat intelligence feed configuration and performance telemetry:
- `sourceId` (String, Indexed Unique): Unique identifier.
- `name` (String): Display name.
- `enabled` (Boolean): Active state.
- `refreshIntervalMinutes` (Number): Configured synchronization cadence.
- `reliabilityRating` (Number, 0-100): Calculated source reliability.
- `lastSyncAt` (Date), `lastStatus` (String).

---

## 4. Index Architecture & Performance

All collections maintain optimized compound and single-field indexes to guarantee $< 20\text{ms}$ query latency:

| Collection | Index Definition | Purpose |
| :--- | :--- | :--- |
| `threat_indicators` | `{ key: 1 }` (Unique) | Exact key lookup during scanner queries |
| `threat_indicators` | `{ type: 1, category: 1, confidence: -1 }` | Categorical risk analysis & filtering |
| `threat_indicators` | `{ status: 1, lastSeen: -1 }` | Freshness and lifecycle evaluation |
| `ip_reputation_indicators` | `{ indicator: 1 }` (Unique) | Exact IP address reputation lookup |
| `ip_reputation_indicators` | `{ type: 1, reputationScore: -1 }` | Network risk evaluation |
| `feed_sync_history` | `{ source: 1, startedAt: -1 }` | Telemetry & ingestion auditing |
| `false_positive_disputes` | `{ threatKey: 1, status: 1 }` | Rapid dispute lookup during remediation |

---

## 5. Security & Operational Boundary

1. **Zero Exposure of Secrets**: Database credentials reside exclusively in environment variables and are masked in all logs, health reports, and API payloads.
2. **Fail-Safe Operation**: Scanner queries fail open during transient database disconnection; ingestion fails closed to prevent incomplete or unauthenticated writes.
3. **Multi-Tenant Memory Cache**: LRU bounded at 5,000 entries eliminates Atlas network roundtrips for 80%+ of repetitive scanner queries.
4. **Autonomous Ingestion**: Background synchronization runs without operator intervention, protected by distributed locks against concurrent multi-instance collision.

