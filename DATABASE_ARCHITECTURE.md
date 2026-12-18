# ScamShield AI — Database Architecture Specification

**Project:** ScamShield AI  
**Database Engine:** MongoDB Atlas (Standard / Enterprise Edition)  
**Database Name:** `scamshield`  
**Application Environment:** Node.js Backend deployed on Render  
**Pushed Baseline Commit:** `296f701`  
**Execution Phase:** Phase 1 of 7 — Production Database Foundation  

---

## 1. Executive Summary

ScamShield AI utilizes MongoDB Atlas as its high-performance threat intelligence repository. The database foundation is engineered to support millions of normalized indicators (payment VPAs, phishing URLs, malicious SMS hashes, QR targets, and fraud metadata) with millisecond-grade exact-match scanner query latency, atomic deduplication, and non-destructive TTL purging.

The architecture strictly adheres to a dual-operating posture:
1. **Scanner Lookups (Fail-Open):** End-user threat scans against the `/api/analyze` endpoint query the database asynchronously. If MongoDB Atlas experiences network latency, failover, or unreachable states, queries immediately time out after 2500ms and fail open to local heuristics and Gemini AI analysis. Users are never blocked by database downtime.
2. **Ingestion Pipelines (Fail-Closed):** Automated ingestion pipelines and feed synchronization workers require an authenticated, verified database connection. If MongoDB is offline or unconfigured, ingestion jobs immediately halt with explicit audit errors, preventing unrecorded or unverified data mutations.

---

## 2. High-Level Architecture Diagram

```mermaid
flowchart TD
    subgraph "External Intelligence Sources"
        UH["URLhaus (CC0)"]
        PT["PhishTank (Attribution)"]
        PH["Phishunt (CC0)"]
        PD["Phishing.Database (MIT)"]
        TF["TweetFeed (CC0)"]
        I4C["Citizen / I4C Complaints"]
    end

    subgraph "Ingestion & Sanitization Engine"
        VAL["Schema & Licensing Guardrails"]
        NORM["Identifier Normalization (VPA / URL / HASH)"]
        DEDUP["Atomic Deduplication & E11000 Handler"]
        PROV["Multi-Source Provenance Merger"]
    end

    subgraph "MongoDB Atlas (scamshield)"
        TR[("threat_records\nUnique: type + key")]
        TE[("training_examples\nSynthetic & Real ML Data")]
        CR[("community_reports\nUnverified Citizen Data")]
        FS[("feed_sources\nSource Licensing & Policies")]
        IL[("ingestion_logs\nAudit & Batch Tracking")]
    end

    subgraph "ScamShield Backend & Scanners"
        STATUS["/api/status (Live pingMongo)"]
        LOOKUP["lookupThreat() Exact Match"]
        API["/api/analyze (UPI, URL, SMS, QR, Image)"]
    end

    UH --> VAL
    PT --> VAL
    PH --> VAL
    PD --> VAL
    TF --> VAL
    I4C --> VAL

    VAL --> NORM --> DEDUP --> PROV
    PROV --> TR
    VAL -.-> TE
    VAL -.-> CR
    DEDUP -.-> IL

    API --> LOOKUP
    LOOKUP -->|Fast Index Read| TR
    STATUS -->|command({ ping: 1 })| MongoDBAtlas
```

---

## 3. The Five Core Collections

The database contains five decoupled, purpose-specific collections designed to guarantee strict separation of concerns, regulatory compliance, and licensing isolation:

| Collection Name | Primary Purpose | Deduplication Key | Safeguard Highlights |
| :--- | :--- | :--- | :--- |
| `threat_records` | Production verified and active scam indicators queried by scanner APIs. | `{ type: 1, key: 1 }` (Unique) | Safeguard 1 (No verified downgrade), Safeguard 2 (Provenance array), Safeguard 3 (Safe non-destructive TTL), Safeguard 7 (No synthetic data). |
| `training_examples` | Model evaluation, few-shot prompts, and ML training sets. | `{ exampleId: 1 }` (Unique) | Enforces `reproductionPermission`, isolates synthetic benchmarks (`isSynthetic: true`) from production detection. |
| `community_reports` | Raw citizen feedback and uncorroborated scam reports. | `{ reportId: 1 }` (Unique) | Safeguard 5: Ingested strictly with `verified: false`. Cannot enter `threat_records` without verification. |
| `feed_sources` | Threat feed registry, licensing terms, and rate-limiting quotas. | `{ sourceId: 1 }` (Unique) | Safeguard 6: Enforces commercial licensing flags (`commercialAllowed`). |
| `ingestion_logs` | Comprehensive execution audit logs, counts, and batch IDs. | `{ batchId: 1 }` (Unique) | Stores run durations, error samples, and enables surgical rollback. |

---

## 4. Connection Management & Pool Lifecycle

Database connectivity is managed through `web/db/mongo.mjs` using the official `mongodb` Node.js driver (v6.x):

- **Singleton Client Pattern:** A persistent, shared `MongoClient` instance avoids connection exhaustion during high-concurrency requests.
- **Connection Pooling:**
  - `maxPoolSize`: 10 connections (optimized for Render free/starter tiers and Atlas M0/M10 concurrency limits).
  - `minPoolSize`: 1 connection (maintains a warm socket to avoid TLS handshake penalties).
- **Fast Timeout Enforcement:**
  - `serverSelectionTimeoutMS`: Configurable via `MONGODB_TIMEOUT_MS`, default `2500ms`.
  - `connectTimeoutMS`: Default `2500ms`.
- **Live Active Ping (`pingMongo`):**
  - Executes `{ ping: 1 }` via `db.command({ ping: 1 }, { maxTimeMS: 1500 })`.
  - Updates in-memory `isConnected` state based on real socket responses.
  - Feeds `/api/status`, providing real-time visibility into database health.
- **Sanitized Logging (`sanitizeMongoErrorMessage`):**
  - All database error messages and connection logs pass through regex masking to remove user credentials, passwords, and sensitive query parameters before reaching console or log aggregators:
    `replace(/mongodb(\+srv)?:\/\/[^\s\/]+@/gi, 'mongodb$1://***:***@')`

---

## 5. Architectural Guarantees & Safeguards

1. **Zero Downtime Degradation:** If MongoDB Atlas becomes unavailable, the backend continues operating normally with local rule engines and Google Gemini AI.
2. **Immutable Verified Threat Protection:** A verified record (`verified: true`) cannot be downgraded to `verified: false` by any incoming feed or community candidate.
3. **Multi-Source Provenance Chain:** Incoming duplicate records update `lastSeen`, take the maximum `confidence` score, and append new sources into the `sources` array rather than overwriting historical evidence.
4. **Synthetic Data Quarantine:** Synthetic training benchmarks cannot be ingested into `threat_records`.
5. **CIDR vs String Normalization:** The current exact-match scanner matches exact canonical string keys. Subnet CIDR IP ranges (such as Spamhaus DROP) are maintained in feed staging until subnet-mask expansion or radix tree matching is activated.

