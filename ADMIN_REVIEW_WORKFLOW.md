# SCAMSHIELD AI — ADMINISTRATIVE REVIEW WORKFLOW
## Role-Based Controls, Authentication & Operational Endpoints

### 1. Security Architecture
All administrative management and threat intelligence review operations are strictly segregated from public scanner endpoints. Administrative routes are located under the `/api/admin/*` hierarchy in [`web/server.mjs`](file:///c:/Users/katar/Downloads/ScamShield-Collab/web/server.mjs) and require authorization via the `x-admin-key` header:

```bash
curl -H "x-admin-key: $ADMIN_API_KEY" https://scamsheild-ai-jhga.onrender.com/api/admin/feed-status
```

### 2. Complete Administrative Endpoint Reference

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| **`GET`** | `/api/admin/feed-status` | Overview of all 6 feeds, health tiers, and background scheduler state. |
| **`POST`** | `/api/admin/feed-sync` | Triggers manual synchronization for a source (`{ sourceId, force: true, dryRun: false }`). |
| **`POST`** | `/api/admin/feed-toggle` | Enables or disables automated polling for a source (`{ sourceId, active: false }`). |
| **`POST`** | `/api/admin/feed-interval` | Updates collection schedule interval (`{ sourceId, intervalMinutes: 120 }`). |
| **`GET`** | `/api/admin/ingestion-history`| Retrieves structured audit logs and run telemetry. |
| **`GET`** | `/api/admin/locks` | Lists active distributed locks in the `ingestion_locks` collection. |
| **`POST`** | `/api/admin/unlock` | Administratively breaks an orphaned lock (`{ lockKey, force: true }`). |
| **`POST`** | `/api/admin/verification/review` | Reviews and transitions an indicator's verification status with audit reason. |
| **`POST`** | `/api/admin/false-positive/submit` | Submits a false-positive dispute report for an indicator. |
| **`POST`** | `/api/admin/false-positive/resolve` | Resolves a dispute (`CONFIRMED_MALICIOUS`, `FALSE_POSITIVE`, `INCONCLUSIVE`). |
| **`GET`** | `/api/admin/false-positive/list` | Queries pending and resolved false-positive dispute reports. |
| **`GET`** | `/api/admin/quality-audit` | Executes a dry-run consistency audit on threat records. |
| **`POST`** | `/api/admin/quality-audit/remediate` | Executes controlled remediation of repairable metadata issues. |
| **`GET`** | `/api/admin/sources/reliability` | Calculates real-time reliability scores and metrics for all sources. |
| **`POST`** | `/api/admin/sources/status` | Administratively suspends or reinstates a threat feed. |
| **`POST`** | `/api/admin/lifecycle/archive` | Executes non-destructive archival of expired unverified records (supports dry-run). |

### 3. Verification Decision Audit Logging
When an administrator reviews and updates an indicator via `/api/admin/verification/review`:
1. The engine checks if the proposed transition is allowed in the transition matrix.
2. If downgrading a verified record, `allowDowngrade: true` and a reason are enforced.
3. An audit object is atomically appended to `verificationHistory`:
```json
{
  "transitionId": "trans_1793839200000_1a2b3c4d",
  "timestamp": "2026-11-10T17:40:00.000Z",
  "previousStatus": "VERIFIED",
  "newStatus": "FALSE_POSITIVE",
  "originalSource": "phishing_database",
  "verificationMethod": "ADMIN_MANUAL_REVIEW",
  "reason": "Whitelisted after legal entity validation.",
  "reviewer": "admin_ops_01"
}
```

