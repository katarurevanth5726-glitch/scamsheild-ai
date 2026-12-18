# ScamShield AI — Ingestion Execution Guide

**Project:** ScamShield AI  
**Branch:** `revanth-work`  
**Phase:** Phase 3 of 7 — Real-World Threat Intelligence Database Population  

---

## 1. Overview

The ScamShield AI Ingestion Engine synchronizes real-world threat indicators from external intelligence feeds into MongoDB Atlas (`threat_records`). It is designed to be deterministic, idempotent, and strictly fail-closed.

---

## 2. Execution Modes & Commands

### 2.1 Mode 1: Dry-Run Audit (Default, Zero Writes)
Runs the complete ingestion pipeline — network fetch, lexical normalization, schema validation, duplicate inspection against MongoDB Atlas — **without performing any database writes**:

```bash
# Execute multi-source dry run
node web/scripts/multi-source-pilot.mjs
```

**Output:**
- Tabular breakdown of records fetched, valid candidates, verified vs unverified counts, and live Atlas duplicate checks.
- `Writes_Done` is guaranteed to be `0`.

---

### 2.2 Mode 2: Production Ingestion (Explicit Write Flag)
Executes atomic database insertions, updates, provenance merging, and audit log generation in MongoDB Atlas:

```bash
# Requires explicit flag and active MongoDB connectivity
node web/scripts/multi-source-pilot.mjs --execute-production-write
```

---

## 3. Fail-Closed Safety Mechanisms

To ensure production data integrity, the ingestion runner enforces three strict fail-closed gates:

1. **Gate 1: Missing `MONGODB_URI` Abort:**
   If `--execute-production-write` is passed but `process.env.MONGODB_URI` is undefined, the runner immediately prints a fatal error and terminates with exit code 1. Local in-memory fallback is strictly prohibited for production writes.
2. **Gate 2: Database Offline Abort:**
   If the live connection to MongoDB Atlas fails during initialization, production execution aborts immediately.
3. **Gate 3: Source Failure Abort:**
   In production write mode, if any source encounters an unexpected HTTP error or parsing failure, the runner stops immediately and closes the database connection, preventing cascading partial state corruption.

---

## 4. Chunked Batch Processing (`runChunkedIngestion`)

For large bulk feeds (such as URLhaus CSV exports containing 2,500+ records), the ingestion orchestrator divides candidates into discrete chunks:
- **Default Chunk Size:** `250` records (`DEFAULT_CHUNK_SIZE`)
- **Maximum Chunk Ceiling:** `500` records (`MAX_CHUNK_SIZE`)

### Benefits:
- Bounds Node.js event loop latency.
- Keeps MongoDB bulk write queue operations under 50ms.
- Bounds memory consumption on small container instances (e.g., Render 512MB RAM).
- Allows granular rollback tagging by `metadata.batchId`.

