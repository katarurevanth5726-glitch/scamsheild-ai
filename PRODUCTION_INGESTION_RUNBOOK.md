# ScamShield AI — Production Ingestion Runbook

**Project:** ScamShield AI  
**Branch:** `revanth-work`  
**Database:** MongoDB Atlas (`scamshield`)  
**Phase:** Phase 3 of 7 — Real-World Threat Intelligence Database Population  

---

## 1. Pre-Flight Checklist

Before executing any production threat intelligence import, verify the following five conditions:

- [ ] **1. Live API & DB Health:**
  ```bash
  curl -s https://scamsheild-ai-jhga.onrender.com/api/status
  ```
  Ensure `databaseOnline: true` and `backendOnline: true`.
- [ ] **2. Backup Availability:**
  Confirm that MongoDB Atlas automated snapshots or continuous cloud backup are active.
- [ ] **3. Environment Variables:**
  Ensure `MONGODB_URI` is securely configured on Render or in the authorized execution shell.
- [ ] **4. Dry-Run Audit Passed:**
  Execute `node web/scripts/multi-source-pilot.mjs` and confirm 100% schema validation pass and 0 batch duplicates.
- [ ] **5. User Authorization:**
  **MANDATORY.** Production database writes must be explicitly authorized by the project owner.

---

## 2. Ingestion Execution Protocol

Once authorized, execute the production ingestion command:

```bash
# In the authorized Render shell or secure deployment environment:
node web/scripts/multi-source-pilot.mjs --execute-production-write
```

### Expected Production Effects (Initial Population):
- **Phishunt:** 100 records (77 `VERIFIED`, 23 `UNVERIFIED`)
- **Phishing.Database:** 100 records (`UNVERIFIED`)
- **TweetFeed:** 20 records (`UNVERIFIED`)
- **Total Expected Inserts:** Up to **220 genuine indicators**
- **Ingestion Log:** Batch audit record stamped in `ingestion_logs` with unique `batchId` (e.g. `BATCH-YYYYMMDD-...`).
- **Batch Metadata:** Every newly inserted record stamped with `metadata.batchId`.

---

## 3. Post-Ingestion Verification

Immediately following production ingestion:

### 3.1 Verify Collection Counts
```bash
node -e "
  import('./web/db/mongo.mjs').then(async m => {
    const db = await m.connectMongo();
    const count = await db.collection('threat_records').countDocuments();
    const logs = await db.collection('ingestion_logs').countDocuments();
    console.log('threat_records count:', count);
    console.log('ingestion_logs count:', logs);
    await m.closeMongo();
  });
"
```

### 3.2 Verify Scanner Integration
Probe the live production scanner against a newly ingested verified indicator:
```bash
curl -X POST https://scamsheild-ai-jhga.onrender.com/api/analyze \
  -H "Content-Type: application/json" \
  -d '{"type": "URL", "content": "https://kucoinspro.com/login"}'
```
**Expected Response:**
- `matched: true`
- Signal: `KNOWN_SCAM_DATABASE_MATCH`
- Severity: `CRITICAL`
- Score: `5.0`

### 3.3 Verify Zero Synthetic Contamination
Confirm that no synthetic training examples were accidentally written to `threat_records`:
```bash
# Must return 0
db.threat_records.countDocuments({ isSynthetic: true })
```

---

## 4. Emergency Rollback Protocol

If an import batch contains corrupted or disputed feed data:

### Surgical Single-Batch Rollback:
```javascript
// Step 1: Find the target batch ID from ingestion_logs
const latestLog = await db.collection('ingestion_logs').findOne(
  { status: 'SUCCESS' },
  { sort: { startedAt: -1 } }
);
const targetBatchId = latestLog.batchId;

// Step 2: Surgically delete ONLY documents newly inserted in this batch
const result = await db.collection('threat_records').deleteMany({
  "metadata.batchId": targetBatchId
});

console.log(`Successfully rolled back ${result.deletedCount} documents from batch ${targetBatchId}`);
```

#### Why Surgical Rollback is Safe:
Pre-existing records that were updated during the batch merely had a new entry appended to their `sources` array. They do **NOT** carry `metadata.batchId: targetBatchId` at the root document level. Therefore, `deleteMany({ "metadata.batchId": targetBatchId })` **never deletes pre-existing indicators**.

