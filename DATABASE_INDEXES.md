# ScamShield AI — Database Index Foundation & Optimization

**Project:** ScamShield AI  
**Database:** MongoDB Atlas (`scamshield`)  
**Code Reference:** `web/db/mongo.mjs` (`ensureThreatIndexes`)  
**Phase:** Phase 1 of 7 — Production Database Foundation  

---

## 1. Complete Index Inventory

All indexes in ScamShield AI are managed programmatically via `ensureThreatIndexes(targetDb)` in `web/db/mongo.mjs`.

### 1.1 `threat_records` Collection

| Index Name | Key Pattern | Type / Constraint | Primary Query Pattern |
| :--- | :--- | :--- | :--- |
| `_id_` | `{ _id: 1 }` | Default Primary Key | Internal document retrieval by ObjectId. |
| `idx_threat_type_key` | `{ type: 1, key: 1 }` | **UNIQUE** | Scanner exact-match lookup (`lookupThreat`), deduplication during ingestion. |
| `idx_threat_status` | `{ status: 1 }` | Secondary Single Field | Admin queries filtering active vs resolved/suspended threats. |
| `idx_threat_category` | `{ category: 1 }` | Secondary Single Field | Threat taxonomy aggregation, reporting dashboard. |
| `idx_threat_created_at` | `{ createdAt: -1 }` | Secondary Single Field | Chronological ingestion timeline, new indicator reporting. |
| `idx_threat_last_seen` | `{ lastSeen: -1 }` | Secondary Single Field | Threat recency monitoring, identifying stale indicators. |
| `idx_threat_source_last_seen` | `{ sourceId: 1, lastSeen: -1 }` | **Compound Index** | Feed-specific audit queries and source activity monitoring. |
| `idx_threat_safe_ttl` | `{ expiresAt: 1 }` | **Partial Filter TTL** | Safe non-destructive expiration of ephemeral unverified candidates. |

#### Safe TTL Index Details:
```javascript
{
  key: { expiresAt: 1 },
  options: {
    expireAfterSeconds: 0,
    partialFilterExpression: {
      expiresAt: { $type: "date" },
      isEphemeral: true,
      verified: false
    },
    name: "idx_threat_safe_ttl"
  }
}
```

---

### 1.2 `training_examples` Collection

| Index Name | Key Pattern | Type / Constraint | Primary Query Pattern |
| :--- | :--- | :--- | :--- |
| `_id_` | `{ _id: 1 }` | Default Primary Key | Document retrieval. |
| `idx_training_example_id` | `{ exampleId: 1 }` | **UNIQUE** | Idempotent dataset loading, benchmark retrieval. |
| `idx_training_type_label` | `{ type: 1, label: 1 }` | Compound Index | Filtering training examples by modality (PAYMENT/URL/SMS) and label (SCAM/LEGITIMATE). |
| `idx_training_synthetic` | `{ isSynthetic: 1 }` | Secondary Single Field | Safeguard 7: Filtering genuine real-world examples vs synthetic prompts. |

---

### 1.3 `community_reports` Collection

| Index Name | Key Pattern | Type / Constraint | Primary Query Pattern |
| :--- | :--- | :--- | :--- |
| `_id_` | `{ _id: 1 }` | Default Primary Key | Document retrieval. |
| `idx_community_report_id` | `{ reportId: 1 }` | **UNIQUE** | Idempotent citizen report ingestion. |
| `idx_community_normalized_key` | `{ normalizedKey: 1 }` | Secondary Single Field | Aggregating multiple citizen submissions against the same indicator. |
| `idx_community_status` | `{ status: 1 }` | Secondary Single Field | Triage queues (`PENDING_REVIEW`, `FLAGGED`, `CONFIRMED`). |
| `idx_community_source` | `{ source: 1 }` | Secondary Single Field | Source breakdown (in-app user vs external portal). |

---

### 1.4 `feed_sources` Collection

| Index Name | Key Pattern | Type / Constraint | Primary Query Pattern |
| :--- | :--- | :--- | :--- |
| `_id_` | `{ _id: 1 }` | Default Primary Key | Document retrieval. |
| `idx_feed_source_id` | `{ sourceId: 1 }` | **UNIQUE** | Source lookup during feed synchronization. |
| `idx_feed_source_active` | `{ active: 1 }` | Secondary Single Field | Scheduler query finding active feeds to synchronize. |

---

### 1.5 `ingestion_logs` Collection

| Index Name | Key Pattern | Type / Constraint | Primary Query Pattern |
| :--- | :--- | :--- | :--- |
| `_id_` | `{ _id: 1 }` | Default Primary Key | Document retrieval. |
| `idx_ingestion_batch_id` | `{ batchId: 1 }` | **UNIQUE** | Audit lookup and surgical batch rollback targeting. |
| `idx_ingestion_source_time` | `{ sourceId: 1, startedAt: -1 }` | Compound Index | Retrieving synchronization history for a specific source. |
| `idx_ingestion_status_time` | `{ status: 1, startedAt: -1 }` | Compound Index | Monitoring batch failures (`FAILED`, `PARTIAL`) chronologically. |
| `idx_ingestion_time` | `{ startedAt: -1 }` | Secondary Single Field | Global chronological audit log timeline. |

---

## 2. Technical Evaluation of Proposed Indexes

During database architecture hardening, three proposed indexes were formally evaluated:

### Proposal A: `threat_records: { type: 1, key: 1, status: 1 }`
- **Evaluation:** **REJECTED (Redundant)**
- **Technical Justification:**
  1. The collection already maintains a **UNIQUE** index on `{ type: 1, key: 1 }` (`idx_threat_type_key`).
  2. Because `{ type: 1, key: 1 }` is strictly unique, any lookup for a given type and key matches at most **one single document** across the entire collection.
  3. When the scanner executes:
     ```javascript
     collection.findOne({
       type: candidate.routedType,
       key: { $in: queryKeys },
       status: 'ACTIVE'
     });
     ```
     MongoDB uses the unique index `idx_threat_type_key` to pinpoint the single candidate index entry (`totalDocsExamined: 1`), and inspects the in-memory `status` field in sub-microsecond time.
  4. Creating a 3-field index `{ type: 1, key: 1, status: 1 }` would duplicate index storage, increase B-tree write amplification on every feed insertion, and cannot enforce uniqueness on `{ type: 1, key: 1 }`.
  5. Retaining `{ type: 1, key: 1 }` (unique) is empirically optimal.

### Proposal B: `threat_records: { sourceId: 1, lastSeen: -1 }`
- **Evaluation:** **ACCEPTED & IMPLEMENTED (`idx_threat_source_last_seen`)**
- **Technical Justification:**
  - Ingestion audit queries, feed health checks, and stale source evaluations filter by `sourceId` and sort by `lastSeen` descending.
  - Adding this compound index eliminates in-memory sort operations and allows index-covered scans for source recency queries.

### Proposal C: `ingestion_logs: { status: 1, startedAt: -1 }`
- **Evaluation:** **ACCEPTED & IMPLEMENTED (`idx_ingestion_status_time`)**
- **Technical Justification:**
  - Automated monitoring alerts and operational dashboards filter for `status: "FAILED"` or `status: "PARTIAL"` sorted by recency.
  - This compound index eliminates full collection table scans during health monitoring.

---

## 3. Non-Destructive Safe TTL Safety Analysis

MongoDB's native TTL feature executes a background thread every 60 seconds that deletes documents whose indexed date field has passed. A naive TTL index on `expiresAt` would destroy historical verified threat records once their retention period passed.

ScamShield AI prevents data loss using a **Partial Filter Expression**:

```javascript
partialFilterExpression: {
  expiresAt: { $type: "date" },
  isEphemeral: true,
  verified: false
}
```

### Safety Guarantees:
1. **Verified Threat Immunity:** Documents with `verified: true` or missing `isEphemeral` are excluded from the index B-tree. MongoDB's background thread cannot physically see or delete them.
2. **Explicit Ephemeral Opt-In:** Records must be explicitly stamped with `isEphemeral: true` to be eligible for indexing.
3. **Type Safety:** Only documents with a valid BSON Date (`$type: "date"`) enter the index.

