# SCAMSHIELD AI — DISASTER RECOVERY & BUSINESS CONTINUITY RUNBOOK

## 1. Overview & Recovery Objectives

This Disaster Recovery (DR) Runbook outlines standard operating procedures for restoring the ScamShield AI database and threat intelligence infrastructure during catastrophic events, regional outages, or data corruption incidents.

### Recovery Objectives
- **Recovery Point Objective (RPO)**: $< 1\text{ hour}$ (Continuous Atlas Cloud Backup or Daily Snapshots)
- **Recovery Time Objective (RTO)**: $< 15\text{ minutes}$ (Fast point-in-time restore or replica failover)
- **Data Integrity Guarantee**: Zero duplicate insertion, zero pre-existing record loss during batch rollbacks.

---

## 2. Disaster Recovery Scenarios & Playbooks

### Scenario A: Accidental Data Corruption or Erroneous Batch Ingestion
**Trigger**: A corrupted feed causes mass incorrect classification or unwanted updates across thousands of records.
**Playbook**:
1. **Halt Background Scheduler**:
   - Set environment variable `ENABLE_BACKGROUND_SCHEDULER=false` in Render dashboard and trigger rolling redeploy.
2. **Identify Corrupted Batch**:
   - Query `feed_sync_history` for `syncId` associated with the offending run.
   - Run safe rollback script:
     ```bash
     node web/scripts/rollback-batch.mjs --sync-id <CORRUPTED_SYNC_ID>
     ```
     *(The rollback script removes newly created records associated with that `syncId` and restores prior state without deleting existing verified records).*
3. **Purge Cache**:
   - Invoke `POST /api/admin/analytics/cache/clear` to eliminate stale cached entries from application memory.
4. **Run Audit**:
   - Call `GET /api/admin/analytics/collections` to verify restored counts.

---

### Scenario B: MongoDB Atlas Cluster Outage or Regional Disruption
**Trigger**: Primary Atlas region unreachable, network partition, or cluster failure.
**Playbook**:
1. **Scanner Fail-Open Verification**:
   - Verify that the ScamShield AI scanner continues to function in heuristic/fail-open mode. Real-time UPI, URL, and SMS pattern analysis continues operating even with `databaseOnline: false`.
2. **Atlas Replica Set Failover**:
   - MongoDB Atlas automatically promotes a secondary node to primary within 10-30 seconds.
   - The driver’s retryable writes (`retryWrites=true`) automatically resume without application restarts.
3. **Regional Failover (if primary region permanently lost)**:
   - In Atlas Console: Select cluster -> Backup -> Point-in-Time Restore.
   - Choose alternate target region or cluster.
   - Update Render `MONGODB_URI` to point to the new cluster endpoint.
   - Redeploy Render service.

---

### Scenario C: Credential Leakage / Secret Compromise
**Trigger**: Suspected exposure of MongoDB credentials or admin keys.
**Playbook**:
1. **Provision Secondary User**:
   - Log into MongoDB Atlas Console -> Database Access.
   - Create a new application user (e.g., `scamshield-prod-v2`) with identical role permissions (`readWrite@scamshield`).
2. **Update Application Environment**:
   - In Render Dashboard: Update `MONGODB_URI` with the new username and password.
   - Save and trigger deploy.
3. **Verify Health**:
   - Monitor `GET /api/status` to confirm `databaseOnline: true`.
4. **Decommission Old User**:
   - Delete the compromised user from Atlas Database Access.
   - Rotate `ADMIN_API_KEY` in Render environment variables.

---

### Scenario D: Total Cluster Loss & Cold Restore
**Trigger**: Complete destruction of Atlas cluster requiring restore from binary archive.
**Playbook**:
1. **Download Latest Snapshot**:
   - Retrieve latest snapshot `.tar.gz` or use Atlas Cloud Manager Restore.
2. **Execute Mongorestore**:
   ```bash
   mongorestore --uri="mongodb+srv://user:pass@cluster.mongodb.net" --drop --gzip --archive=backup_latest.archive
   ```
3. **Post-Restore Schema & Index Audit**:
   - Run verification suite:
     ```bash
     npm --prefix web test
     ```
   - Verify indexes on all primary collections:
     - `threat_indicators`: `key_1`, `type_1`, `category_1`, `confidence_-1`
     - `feed_sync_history`: `source_1`, `startedAt_-1`
     - `false_positive_disputes`: `threatKey_1`, `status_1`
     - `ip_reputation_indicators`: `indicator_1`, `type_1`

---

## 3. Disaster Recovery Testing Schedule

| Test Type | Frequency | Target Metric |
| :--- | :--- | :--- |
| Database Fail-Open Verification | Monthly | Scanner responses within $< 50\text{ms}$ when db is offline |
| Snapshot Restore Dry-Run | Quarterly | Complete restore in $< 20\text{ minutes}$ |
| Credential Zero-Downtime Rotation | Semi-annually | Zero failed client requests during rotation |
| Index & Schema Integrity Audit | Bi-weekly | Automated CI/CD test execution (306+ tests) |

