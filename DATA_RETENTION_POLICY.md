# SCAMSHIELD AI — DATA RETENTION & SAFE EXPIRATION POLICY
## Non-Destructive Archival, Verified Record Immunity & Dry-Run Protocols

### 1. Retention Philosophy
ScamShield AI prioritizes data integrity and long-term historical provenance over aggressive purging. The system employs non-destructive lifecycle retention that separates verified authoritative intelligence from transient, unverified citizen reports.

### 2. Core Invariants
* **Permanent Retention for Verified Threat Records:** Records with `verified: true` are **NEVER** deleted, automatically expired, or purged by TTL indexes.
* **Separation of Verified vs Ephemeral Retention:** Only unverified, ephemeral citizen submissions (`isEphemeral: true, verified: false`) are subject to automated TTL expiration.
* **Reversible Archival Over Deletion:** Outdated unverified records are flagged as `isArchived: true` and `lifecycleStatus: 'ARCHIVED'` rather than executing physical `DELETE` or `drop()` commands.
* **Dry-Run Auditing:** All retention jobs support simulated execution (`dryRun: true`) returning candidate counts before any state modifications are applied.

### 3. Retention Matrix
| Data Category | Collection | Retention Policy | Purging Method |
| :--- | :--- | :--- | :--- |
| **Verified Threats** | `threat_records` | **Permanent** | Never automatically purged. |
| **Unverified Feed Items** | `threat_records` | **30 Days** | Reversible transition to `ARCHIVED`. |
| **Ephemeral Reports** | `threat_records` | **30 Days** | MongoDB partial TTL index `{ expiresAt: 1 }` targeting only `{ isEphemeral: true, verified: false }`. |
| **Community Submissions**| `community_reports` | **90 Days** | Preserved for analyst review and triage. |
| **Feed Sources** | `feed_sources` | **Permanent** | Operational configuration and licensing history. |
| **Ingestion Logs** | `ingestion_logs` | **180 Days** | Historical audit and availability metrics. |
| **Distributed Locks** | `ingestion_locks` | **5 Minutes** | High-precision TTL auto-expiry on lease expiration. |

### 4. Archival Execution Workflow
Safe non-destructive archival can be triggered administratively:
* **Endpoint:** `POST /api/admin/lifecycle/archive`
* **Headers:** `x-admin-key: <ADMIN_API_KEY>`
* **Dry-Run Request:** `{ "dryRun": true, "retentionDays": 30 }`
  * Returns: `{ "evaluatedCount": 45, "eligibleCount": 45, "archivedCount": 0, "verifiedProtectedCount": 210, "dryRun": true, "sampleEligibleKeys": [...] }`
* **Live Execution Request:** `{ "dryRun": false, "retentionDays": 30 }`
  * Sets `lifecycleStatus: 'ARCHIVED'` and `isArchived: true` on eligible records.

