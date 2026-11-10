# SCAMSHIELD AI — AUTOMATED INGESTION & SYNCHRONIZATION ARCHITECTURE

**System:** ScamShield AI  
**Phase:** Phase 5 of 7 — Automated Threat Intelligence Collection & Synchronization Engine  
**Status:** Implemented & Empirically Validated (258/258 tests passing)  
**Database:** MongoDB Atlas (`scamshield`)  
**Deployment Target:** Render (`revanth-work`)  

---

## 1. Executive Summary

Phase 5 transitions ScamShield AI from manual CLI script execution to an autonomous, distributed, production-grade threat intelligence collection and synchronization engine. The system continuously synchronizes indicators from approved public feeds, validates records, prevents duplicates, preserves multi-source provenance, evaluates indicator freshness, and maintains operational health metrics.

---

## 2. Core Architectural Components

```mermaid
flowchart TD
    Scheduler[Centralized Scheduler\nscheduler.service.mjs] --> LockCheck{Distributed Lock\nacquireLock}
    LockCheck -->|Lock Acquired| Heartbeat[Background Heartbeat\nrenewLock 30s]
    LockCheck -->|Held by Peer| Skip[Skip Cycle\nStatus: SKIPPED]
    
    Heartbeat --> Fetcher[Feed Fetcher\nfeed-fetcher.service.mjs]
    Fetcher --> HttpCheck{HTTP Status}
    
    HttpCheck -->|304 Not Modified| NotMod[Bypass Download & Parse\nStatus: NOT_MODIFIED]
    HttpCheck -->|200 OK New Data| Parser[Feed Adapter Parse\nJSON / CSV / NDJSON]
    HttpCheck -->|429 / 5xx| Retry[Exponential Backoff\nwith Jitter]
    HttpCheck -->|401 / 403 / 404| Fail[Non-retryable Error\nStatus: FAILED]
    
    Parser --> IngestRouter{Feed Class?}
    IngestRouter -->|Spamhaus DROP| NetIngest[Network Range Ingestion\ningestNetworkRanges]
    IngestRouter -->|ThreatFox / Phishunt / etc| ChunkIngest[Chunked Threat Ingestion\nrunChunkedIngestion 250 records]
    
    NetIngest --> DB[(MongoDB Atlas)]
    ChunkIngest --> DB
    NotMod --> Health[Update Source Health & Logs\nfeed_sources & ingestion_logs]
    DB --> Health
    
    Health --> RelLock[Release Distributed Lock\nreleaseLock]
```

---

## 3. Engine Guarantees & Safeguards

1. **Decoupled Operation**: Background feed ingestion runs entirely asynchronously and never blocks, delays, or interferes with live user scan requests.
2. **Single-Worker Execution (Distributed Locking)**: When deployed on Render across multiple instances or during rolling deployments, atomic MongoDB locks prevent multiple instances from synchronizing the same feed simultaneously.
3. **Safe Incremental Caching**: Sends HTTP `If-None-Match` and `If-Modified-Since` headers. When upstream providers report HTTP 304, the system avoids redundant downloading, parsing, and database transactions.
4. **Verified Record Immunity**: Verified threat records (`verified: true`) are permanently protected from automated deletion or downgrade, even if an upstream feed omits them or encounters an outage.
5. **Safeguard 8 Adherence**: Feed collection strictly ingests raw feed data from official provider endpoints. The engine never visits, crawls, resolves, or executes target threat indicators.

