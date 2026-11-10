# ScamShield AI — Database Backup, Disaster Recovery & Rollback Runbook

**Project:** ScamShield AI  
**Database:** MongoDB Atlas (`scamshield`)  
**Phase:** Phase 1 of 7 — Production Database Foundation  

---

## 1. MongoDB Atlas Backup Architecture

### 1.1 Atlas Cloud Backups (Tier-Dependent Capabilities)
MongoDB Atlas manages automated cluster backups depending on the cluster tier:

1. **Shared Tiers (M0 Free / M2 / M5):**
   - Provide basic daily snapshot capabilities.
   - Do **NOT** support Continuous Cloud Backup or Point-In-Time Recovery (PITR).
   - In shared environments, logical off-cluster backups via `mongodump` are mandatory for granular recovery.
2. **Dedicated Tiers (M10 and above):**
   - **Continuous Cloud Backups:** Stream the cluster oplog continuously to redundant cloud object storage.
   - **Point-In-Time Recovery (PITR):** Enables restoration to any exact minute within the 7-day (or 35-day) retention window.
   - **Automated Snapshots:** Scheduled every 6 hours or daily, with customizable retention policies (7 days, 30 days, 1 year).

---

## 2. Disaster Recovery Protocol

In the event of database corruption, accidental mass modification, or catastrophic cluster failure, follow this 5-stage disaster recovery runbook.

### Stage 1: Incident Assessment & Containment
1. Determine the scope of the incident (e.g., contaminated feed import, compromised connection string, or infrastructure outage).
2. Note the incident start timestamp in UTC.
3. If an erroneous ingestion run is currently in progress, immediately terminate the worker process or disable the scheduled cron job.

### Stage 2: Surgical Batch Rollback (First Line of Defense)
If the incident was caused by a faulty or contaminated threat feed batch, do **NOT** restore the entire database. ScamShield AI implements surgical batch isolation using `metadata.batchId`:

```javascript
// Step A: Locate the batch ID from ingestion_logs
const batch = await db.collection('ingestion_logs').findOne({
  sourceId: 'faulty_feed_source',
  status: { $in: ['SUCCESS', 'PARTIAL', 'FAILED'] }
}, { sort: { startedAt: -1 } });

const targetBatchId = batch.batchId;

// Step B: Purge ONLY newly inserted records from this batch
const result = await db.collection('threat_records').deleteMany({
  "metadata.batchId": targetBatchId
});

console.log(`Surgically rolled back ${result.deletedCount} records from batch ${targetBatchId}`);
```

#### Why Surgical Rollback is Safe:
- **Pre-existing records updated during the batch do NOT carry `metadata.batchId: targetBatchId` at the root document level.**
- Pre-existing records merely had a new entry appended to their `sources` array. They are **never deleted** by `deleteMany({ "metadata.batchId": targetBatchId })`.
- Historical verified data remains 100% intact.

---

### Stage 3: Logical Backup & Restoration (`mongodump` / `mongorestore`)

For granular collection-level recovery or staging verification:

#### Creating a Logical Snapshot:
```bash
mongodump --uri="mongodb+srv://<USER>:<PASS>@<CLUSTER>.mongodb.net/scamshield" \
  --gzip --archive="scamshield_backup_$(date +%Y%m%d_%H%M%S).archive"
```

#### Restoring a Single Collection (`threat_records`):
```bash
mongorestore --uri="mongodb+srv://<USER>:<PASS>@<CLUSTER>.mongodb.net/scamshield" \
  --gzip --archive="scamshield_backup.archive" \
  --nsInclude="scamshield.threat_records" \
  --drop
```
*(Note: `--drop` drops the target collection before restoring; only execute after full authorization).*

---

### Stage 4: Atlas Cloud Snapshot / PITR Restoration

When using an Atlas Dedicated cluster (M10+):

1. Navigate to **MongoDB Atlas Console** > **Deployments** > **Database Deployments**.
2. Select your cluster and click **Backup**.
3. Under **Cloud Backups**:
   - To restore an exact snapshot: Click **Restore** next to the desired snapshot.
   - To restore via PITR: Click **Restore to a Point in Time**, enter the date and time right before the corruption occurred, and confirm.
4. **Target Cluster Selection:**
   - Always restore to a **new temporary cluster** (e.g., `scamshield-recovery`) to verify data integrity before repointing the production application.
   - Never restore in-place to the live cluster without testing.
5. Verify indexes, collection counts, and sample documents.
6. Once validated, update Render environment variable `MONGODB_URI` to point to the restored cluster and trigger a deploy.

---

### Stage 5: Post-Recovery Health Verification

After recovery or rollback:
1. Call `/api/status` to ensure `databaseOnline: true`.
2. Execute the verification test suite:
   ```bash
   npm --prefix web test
   ```
3. Run a test scanner lookup against known verified indicators:
   ```bash
   curl -X POST https://scamsheild-ai-jhga.onrender.com/api/analyze \
     -H "Content-Type: application/json" \
     -d '{"type": "URL", "content": "https://secure-hdfc-kyc-update.com"}'
   ```
4. Confirm `matched: true` and `KNOWN_SCAM_DATABASE_MATCH` signal response.

