# ScamShield AI — Database Schema Specification

**Project:** ScamShield AI  
**Database:** MongoDB Atlas (`scamshield`)  
**Schema Implementation:** `web/db/threat.schema.mjs`, `web/db/intelligence-collections.schema.mjs`  
**Phase:** Phase 1 of 7 — Production Database Foundation  

---

## 1. Global Enumerations

### Threat Types (`THREAT_TYPES`)
- `PAYMENT`: UPI VPAs, bank identifiers, payment intent URIs.
- `URL`: Domains, hostnames, phishing landing paths.
- `MESSAGE`: Fraudulent SMS text bodies, SHA-256 hashes of extortion templates.
- `QR_CODE`: Decoded QR code payloads (payment strings or redirect URLs).
- `IMAGE`: Visual fraud evidence hashes or OCR extraction signatures.

### Threat Categories (`THREAT_CATEGORIES`)
- `UPI_FRAUD`
- `PHISHING_DOMAIN`
- `IMPERSONATION`
- `ADVANCE_FEE`
- `MALICIOUS_APK`
- `MALICIOUS_QR`
- `CREDENTIAL_THEFT`
- `INVESTMENT_SCAM`
- `JOB_SCAM`

### Threat Statuses (`THREAT_STATUSES`)
- `ACTIVE`: Current recognized threat indicator used in active scanner blocking.
- `RESOLVED`: Historical threat remediated or domain sinkholed.
- `SUSPENDED`: Temporarily deactivated pending manual triage.
- `UNDER_REVIEW`: Freshly imported indicator undergoing multi-source corroboration.

### Verification Statuses (`VERIFICATION_STATUSES`)
- `VERIFIED`: Confirmed malicious by authoritative feeds (URLhaus, PhishTank verified, CERT-In).
- `UNVERIFIED`: Single-source feed, uncorroborated report, or citizen complaint.
- `DISPUTED`: Legitimate entity false-positive challenge under review.

### Risk Levels (`RISK_LEVELS`)
- `HIGH_RISK`: Critical threat, immediate block recommended (Risk Score 4.0 - 5.0).
- `SUSPICIOUS`: Warning indicator, cautionary advisory recommended (Risk Score 2.0 - 3.9).
- `LOW`: Low-confidence indicator (Risk Score 1.0 - 1.9).
- `SAFE`: Verified benign baseline indicator (Risk Score 0.0 - 0.9).

---

## 2. Collection Schemas

### 2.1 Collection: `threat_records`

The primary active indicator collection queried by ScamShield scanners.

```json
{
  "_id": "ObjectId('...')",
  "type": "URL",
  "key": "secure-hdfc-kyc-update.com",
  "riskScore": 5,
  "riskLevel": "HIGH_RISK",
  "category": "PHISHING_DOMAIN",
  "title": "HDFC NetBanking Phishing Portal",
  "description": "Credential harvesting landing page targeting banking customers.",
  "source": "urlhaus",
  "sourceId": "urlhaus",
  "sourceRef": "UH-3129481",
  "sources": [
    {
      "source": "urlhaus",
      "sourceRef": "UH-3129481",
      "confidence": 0.95,
      "lastSeen": "ISODate('2026-11-10T10:00:00.000Z')"
    },
    {
      "source": "phishunt",
      "sourceRef": "PH-99214",
      "confidence": 0.85,
      "lastSeen": "ISODate('2026-11-10T11:30:00.000Z')"
    }
  ],
  "status": "ACTIVE",
  "verified": true,
  "verificationStatus": "VERIFIED",
  "confidence": 0.95,
  "isEphemeral": false,
  "collectedAt": "ISODate('2026-11-10T10:00:00.000Z')",
  "lastSeen": "ISODate('2026-11-10T11:30:00.000Z')",
  "expiresAt": null,
  "tags": ["phishing", "banking", "credential_theft"],
  "metadata": {
    "batchId": "BATCH-20261110-UH01",
    "asn": "AS13335",
    "ip": "104.21.48.2"
  },
  "createdAt": "ISODate('2026-11-10T10:00:00.000Z')",
  "updatedAt": "ISODate('2026-11-10T11:30:00.000Z')"
}
```

#### Field Specifications:
- `type` (String, Required): Must match `THREAT_TYPES`.
- `key` (String, Required): Normalized lookup key (length 1–500 characters).
- `riskScore` (Double/Int, Required): Bounded between `0` and `5`.
- `riskLevel` (String, Required): Must match `RISK_LEVELS`.
- `category` (String, Required): Threat classification string.
- `title` (String, Required): Human-readable threat summary.
- `description` (String, Required): Technical or operational narrative.
- `source` (String, Required): Primary or originating source identifier.
- `sourceId` (String, Required): Normalized lowercase source slug.
- `sources` (Array of Objects): Full provenance array containing source, sourceRef, confidence, and lastSeen for every feed that reported the indicator.
- `status` (String, Required): Defaults to `ACTIVE`.
- `verified` (Boolean, Required): Boolean verification flag.
- `verificationStatus` (String, Required): `VERIFIED`, `UNVERIFIED`, or `DISPUTED`.
- `confidence` (Double, Required): Bounded between `0.0` and `1.0`. Default 0.9 for verified, 0.4 for unverified.
- `isEphemeral` (Boolean, Required): Safe TTL flag. Defaults to `false`.
- `expiresAt` (Date | Null): Expiration date for non-destructive TTL.
- `metadata` (Object): Arbitrary feed metadata (e.g., `batchId`, IP, ASN, raw feed attributes).

---

### 2.2 Collection: `training_examples`

Contains curated machine learning examples for evaluation and few-shot inference.

```json
{
  "_id": "ObjectId('...')",
  "exampleId": "SYN-UPI-0042",
  "type": "PAYMENT",
  "label": "SCAM",
  "isSynthetic": true,
  "category": "ADVANCE_FEE",
  "content": "Pay Rs 500 registration fee to claim your lottery jackpot via UPI: prize-reward@upi",
  "indicators": ["prize-reward@upi", "registration fee", "lottery"],
  "explanation": "Simulated advance-fee fraud asking for deposit prior to fictitious payout.",
  "provenance": "synthetic_benchmark_suite",
  "reproductionPermission": true,
  "metadata": { "benchmarkVersion": "1.4" },
  "createdAt": "ISODate('2026-11-10T00:00:00.000Z')",
  "updatedAt": "ISODate('2026-11-10T00:00:00.000Z')"
}
```

#### Field Specifications:
- `exampleId` (String, Required, Unique): Synthetic or real dataset identifier.
- `type` (String, Required): Must match `THREAT_TYPES`.
- `label` (String, Required): `SCAM`, `LEGITIMATE`, or `SUSPICIOUS`.
- `isSynthetic` (Boolean, Required): Explicit boolean flag separating synthetic data from real world intelligence.
- `reproductionPermission` (Boolean, Required): Enforces licensing rights to redistribute or train on example.

---

### 2.3 Collection: `community_reports`

Stores unverified reports submitted by end users and public citizen complaint feeds.

```json
{
  "_id": "ObjectId('...')",
  "reportId": "CR-20261110-8472",
  "type": "URL",
  "rawContent": "Got an SMS with link http://fake-lottery.xyz claiming I won a car",
  "normalizedKey": "fake-lottery.xyz",
  "source": "in_app_user",
  "reporterNotes": "Received via WhatsApp message from unknown international number",
  "status": "PENDING_REVIEW",
  "reportCount": 1,
  "verified": false,
  "firstReportedAt": "ISODate('2026-11-10T12:00:00.000Z')",
  "lastReportedAt": "ISODate('2026-11-10T12:00:00.000Z')",
  "metadata": {},
  "createdAt": "ISODate('2026-11-10T12:00:00.000Z')",
  "updatedAt": "ISODate('2026-11-10T12:00:00.000Z')"
}
```

#### Safeguard Highlights:
- `verified` is **hardcoded to `false`**.
- Any attempt to ingest a community report with `verified: true` is strictly rejected by `validateCommunityReport`.

---

### 2.4 Collection: `feed_sources`

Maintains the authoritative registry of external threat feeds, legal licensing, and ingestion policies.

```json
{
  "_id": "ObjectId('...')",
  "sourceId": "urlhaus",
  "name": "abuse.ch URLhaus",
  "feedType": "API_JSON",
  "endpointUrl": "https://urlhaus-api.abuse.ch/v1/urls/recent/",
  "licenseType": "CC0-1.0",
  "commercialAllowed": true,
  "attributionRequired": false,
  "attributionText": "URLhaus database courtesy of abuse.ch",
  "requiresApiKey": false,
  "apiKeyEnvVar": "URLHAUS_API_KEY",
  "rateLimit": {
    "maxRequestsPerMinute": 30,
    "cooldownMinutes": 15
  },
  "active": true,
  "lastFetchedAt": "ISODate('2026-11-10T10:00:00.000Z')",
  "lastSuccessAt": "ISODate('2026-11-10T10:00:00.000Z')",
  "totalRecordsIngested": 12500,
  "createdAt": "ISODate('2026-11-01T00:00:00.000Z')",
  "updatedAt": "ISODate('2026-11-10T10:00:00.000Z')"
}
```

---

### 2.5 Collection: `ingestion_logs`

Audit trail documenting every automated synchronization run, chunk metrics, and failure diagnostics.

```json
{
  "_id": "ObjectId('...')",
  "batchId": "BATCH-20261110-UH01",
  "sourceId": "urlhaus",
  "startedAt": "ISODate('2026-11-10T10:00:00.000Z')",
  "completedAt": "ISODate('2026-11-10T10:00:15.000Z')",
  "durationMs": 15240,
  "status": "SUCCESS",
  "fetchedCount": 100,
  "insertedCount": 85,
  "updatedCount": 15,
  "skippedCount": 0,
  "errorCount": 0,
  "errors": [],
  "metadata": { "chunkSize": 250 },
  "createdAt": "ISODate('2026-11-10T10:00:15.000Z')"
}
```

---

## 3. Schema Validation & Sanitization Protocol

Every incoming indicator document passes through two deterministic gates before touching MongoDB:

1. **Gate 1: Schema Validation (`validateThreatRecord`)**
   - Returns `{ valid: boolean, errors: string[] }`.
   - Rejects missing keys, unlisted threat types, out-of-range confidence scores (`[0, 1]`), out-of-range risk scores (`[0, 5]`), and synthetic records tagged with `isSynthetic: true`.
2. **Gate 2: Document Sanitization (`sanitizeThreatRecord`)**
   - Trims and normalizes strings (`type` uppercase, `key` trimmed).
   - Generates timestamps (`now`, `createdAt`, `updatedAt`).
   - Normalizes provenance into the `sources` array.
   - Calculates baseline `riskLevel` based on `riskScore`.

