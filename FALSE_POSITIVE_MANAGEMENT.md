# SCAMSHIELD AI — FALSE-POSITIVE MANAGEMENT
## Structured Dispute Intake, Abuse Mitigation & Forensic Resolution Workflow

### 1. Overview
False positives in threat intelligence degrade user trust and can disrupt legitimate business communications and payments. ScamShield AI implements an end-to-end false-positive lifecycle that enables users and organizations to contest classifications while preventing malicious actors from manipulating threat scores.

### 2. Core Invariants
1. **No Automatic Removal:** An indicator is **never** automatically removed or downgraded solely because a user disputed it.
2. **Abuse & Sybil Resistance:** To prevent threat actors from launching coordinated dispute flooding attacks, a maximum of 5 pending reports are permitted per indicator key. Subsequent automated submissions are rejected.
3. **Immutable Audit Trail:** All resolution decisions record the reviewer identity, timestamp, resolution rationale, and evidentiary citations.

### 3. Workflow States
Dispute cases navigate four well-defined review statuses:
* **`PENDING_REVIEW`:** Initial submission state awaiting analyst investigation.
* **`CONFIRMED_MALICIOUS`:** Dispute evaluated and rejected; evidentiary analysis confirms malicious behavior.
* **`FALSE_POSITIVE`:** Dispute upheld; indicator confirmed benign. The threat record is immediately set to `riskScore: 0` and `verificationStatus: 'FALSE_POSITIVE'`.
* **`INCONCLUSIVE`:** Evidence is contradictory or inconclusive; indicator remains monitored under `SUSPICIOUS` status.
* **`NEEDS_ADDITIONAL_REVIEW`:** Case escalated to senior security operations.

### 4. Dispute Intake API
* **Endpoint:** `POST /api/admin/false-positive/submit`
* **Payload:**
```json
{
  "indicatorKey": "https://portal.safe-enterprise.com/login",
  "indicatorType": "URL",
  "reason": "Legitimate enterprise SSO portal, erroneously flagged by community feed.",
  "evidence": "Registered EV SSL cert and corporate DNS records.",
  "reporterContact": "soc@safe-enterprise.com"
}
```

### 5. Administrative Resolution API
* **Endpoint:** `POST /api/admin/false-positive/resolve`
* **Headers:** `x-admin-key: <ADMIN_API_KEY>`
* **Payload:**
```json
{
  "reportId": "fp_1793839200000_c8d9e0f1",
  "resolution": "FALSE_POSITIVE",
  "reviewerId": "lead_analyst_raj",
  "resolutionReason": "Domain ownership confirmed via DNS TXT record and EV certificate verification.",
  "evidenceRef": "INC-2026-9921"
}
```
* **Database Effect:** Atomically updates the report in `false_positive_reports` and updates the indicator in `threat_records` via `transitionVerificationStatus` (`allowDowngrade: true`).

