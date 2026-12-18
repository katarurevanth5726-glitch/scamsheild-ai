# SCAMSHIELD AI — INCREMENTAL FEED SYNCHRONIZATION

**Service:** `web/services/feed-fetcher.service.mjs`, `web/services/ingestion.service.mjs`  
**Purpose:** Bandwidth-efficient, incremental threat indicator updates with provenance preservation.  

---

## 1. Incremental Synchronization Lifecycle

```mermaid
sequenceDiagram
    participant Scheduler as Scheduler Engine
    participant SourceDoc as MongoDB (feed_sources)
    participant Upstream as External Provider (HTTP)
    participant Ingestion as Ingestion Service
    participant ThreatDB as MongoDB (threat_records)

    Scheduler->>SourceDoc: Read stored ETag & Last-Modified
    SourceDoc-->>Scheduler: Return etag, lastModified
    Scheduler->>Upstream: GET /feed (If-None-Match, If-Modified-Since)
    
    alt Feed Unchanged (HTTP 304)
        Upstream-->>Scheduler: HTTP 304 Not Modified
        Scheduler->>SourceDoc: Update lastSuccessfulSync (Zero DB writes)
    else New Feed Data (HTTP 200)
        Upstream-->>Scheduler: HTTP 200 OK + Payload + New ETag
        Scheduler->>Ingestion: Parse & Chunk Candidates
        Ingestion->>ThreatDB: Idempotent Upsert & Merge Provenance
        ThreatDB-->>Ingestion: Inserted / Updated Counts
        Scheduler->>SourceDoc: Save new ETag, Last-Modified, Health Metrics
    end
```

---

## 2. Provenance Merging on Existing Indicators

When an existing indicator is re-reported (either by the same feed or a second independent provider):
- **Never Downgrade**: If an indicator is already marked `verified: true`, an incoming `verified: false` indicator will NEVER downgrade its status (Safeguard 1).
- **Multi-Source Tracking**: The `sources` array in `threat_records` preserves each reporting entity, timestamp, and source reference.
- **Timestamp Refresh**: `lastSeen` is bumped to the current execution timestamp.
- **Confidence Boost**: Confidence score is updated to $\max(\text{existingConfidence}, \text{incomingConfidence})$.

---

## 3. Snapshot Semantics & Data Protection

- **Provider Outage Protection**: A temporary HTTP failure, network timeout, or incomplete feed snapshot is **NEVER** interpreted as evidence that existing database records are safe or should be deleted.
- **De-listing vs. Retention**: When an indicator drops off an upstream hourly feed, it remains in `threat_records`. After 7 days without corroboration, its status transitions to `STALE`, but verified threat history is permanently preserved for forensic queries.

