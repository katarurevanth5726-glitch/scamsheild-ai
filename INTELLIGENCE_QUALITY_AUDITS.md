# SCAMSHIELD AI — THREAT INTELLIGENCE QUALITY AUDITS
## Automated Consistency Auditing, Anomaly Detection & Safe Remediation

### 1. Overview
The Threat Intelligence Quality Audit Engine continuously examines records stored in ScamShield AI's MongoDB Atlas cluster to detect data corruption, malformed indicators, missing provenance, and contradictory verification states.

### 2. Audit Checks & Findings

The quality audit engine ([`web/services/quality-audit.service.mjs`](file:///c:/Users/katar/Downloads/ScamShield-Collab/web/services/quality-audit.service.mjs)) verifies seven specific document integrity invariants:

1. **`malformedIndicators`:** Syntax validation against canonical normalizers (URL, Domain, IPv4, IPv6, CIDR, SHA256).
2. **`missingProvenance`:** Identification of documents with missing, empty, or unparseable `sources` provenance arrays.
3. **`invalidConfidence`:** Identification of confidence values outside the normalized range $[0.0, 1.0]$.
4. **`missingTimestamps`:** Records lacking mandatory temporal attributes (`createdAt`, `lastSeen`).
5. **`conflictingStatus`:** Documents with mutually exclusive state declarations (e.g. `verified: true` alongside `verificationStatus: 'FALSE_POSITIVE'`).
6. **`staleIndicators`:** Active indicators that have not been observed in $> 30$ days requiring lifecycle state update.
7. **`invalidCategory`:** Records referencing unrecognized threat taxonomy classifications.

### 3. Execution Modes

#### Dry-Run Mode (Default)
Operates in strict read-only mode, computing anomaly statistics and collecting sample offending document IDs without writing to MongoDB.
* **API:** `GET /api/admin/quality-audit`
* **Response Sample:**
```json
{
  "auditTimestamp": "2026-11-10T17:40:00.000Z",
  "totalAudited": 1000,
  "healthyCount": 995,
  "issuesFound": 5,
  "remediatedCount": 0,
  "dryRun": true,
  "findings": {
    "malformedIndicators": 1,
    "missingProvenance": 2,
    "invalidConfidence": 1,
    "missingTimestamps": 0,
    "conflictingStatus": 1,
    "staleIndicators": 0,
    "invalidCategory": 0
  },
  "samples": [
    {
      "id": "rec_09182391",
      "key": "ftp://bad-url.com",
      "type": "URL",
      "issues": ["malformed_syntax"]
    }
  ]
}
```

#### Approved Remediation Mode
Applies non-destructive repairs to repairable metadata discrepancies:
* Clamps out-of-bounds confidence values into $[0.0, 1.0]$.
* Backfills missing provenance arrays from top-level `source` and `confidence` fields.
* Populates missing timestamps with current UTC time.
* Resolves conflicting verification statuses (e.g. resets `verified: false` if status is `FALSE_POSITIVE`).
* **API:** `POST /api/admin/quality-audit/remediate`

