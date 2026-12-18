# SCAMSHIELD AI — THREAT VERIFICATION FRAMEWORK
## Centralized Verification Engine, Transition Rules & Provenance Protocol

### 1. Architectural Overview
The Threat Verification Framework standardizes the decision rules, evaluation logic, and audit trail for every threat indicator stored in ScamShield AI's MongoDB Atlas database. The framework enforces deterministic validation to guarantee that no indicator is marked `VERIFIED` solely due to appearance in a third-party feed, and that verified records can never be silently downgraded without documented administrative forensic review.

### 2. Supported Verification Statuses
The verification engine strictly classifies indicators into one of eight standardized statuses:

| Status | Definition | Transition Requirements |
| :--- | :--- | :--- |
| **`VERIFIED`** | Malicious behavior confirmed by an authoritative provider signature or corroborated by $\ge 2$ independent sources. | Direct provider confirmation or multi-source corroboration without syndication overlap. |
| **`UNVERIFIED`** | Initial discovery state for single-feed observations or crowdsourced submissions. | Default ingestion state for unconfirmed reports. |
| **`SUSPICIOUS`** | Ambiguous, weak, or unverified indicators that warrant elevated caution. | Single low-reputation source observation or divergent provider signals. |
| **`CONFIRMED`** | Indisputably confirmed threat validated by incident response telemetry or forensic analysts. | Multi-analyst verification or corroborated incident impact. |
| **`REJECTED`** | Evaluated indicator deemed non-threatening, syntactically invalid, or out of scope. | Administrative review or failed normalizer syntax. |
| **`EXPIRED`** | Ephemeral unverified indicators exceeding the retention threshold (30 days). | Automated lifecycle evaluation. (Verified records never expire). |
| **`FALSE_POSITIVE`**| Confirmed benign indicator following a structured dispute review. | Explicit administrative resolution with recorded justification. |
| **`REVOKED`** | Indicator officially retracted or marked clean by the upstream intelligence source. | Upstream removal metadata or admin revocation audit. |

### 3. Transition Rules & Matrix
Transitions between statuses follow a state-machine matrix defined in [`web/services/verification.service.mjs`](file:///c:/Users/katar/Downloads/ScamShield-Collab/web/services/verification.service.mjs):

```mermaid
stateDiagram-v2
    [*] --> UNVERIFIED: Ingested (Single Feed / User)
    UNVERIFIED --> SUSPICIOUS: Weak / Single Signal
    UNVERIFIED --> VERIFIED: Provider Verified or 2+ Independent Feeds
    UNVERIFIED --> REJECTED: Malformed / Benign
    UNVERIFIED --> EXPIRED: Ephemeral > 30 Days

    SUSPICIOUS --> VERIFIED: Corroborated by Independent Source
    SUSPICIOUS --> REJECTED: Found Benign
    SUSPICIOUS --> EXPIRED: Uncorroborated > 30 Days

    VERIFIED --> CONFIRMED: Forensic / Incident Validated
    VERIFIED --> FALSE_POSITIVE: Admin Approved Dispute (allowDowngrade=true)
    VERIFIED --> REVOKED: Upstream Retraction (allowDowngrade=true)

    FALSE_POSITIVE --> [*]: Excluded from Threat Detections
    CONFIRMED --> FALSE_POSITIVE: Formal Admin Review Only
```

### 4. Mandatory Provenance and Audit Trail
Every status transition appends an immutable entry to the document's `verificationHistory` array:
```json
{
  "transitionId": "trans_1793839200000_a1b2c3d4",
  "timestamp": "2026-11-10T17:40:00.000Z",
  "previousStatus": "UNVERIFIED",
  "newStatus": "VERIFIED",
  "originalSource": "phishunt",
  "verificationMethod": "INDEPENDENT_CORROBORATION",
  "evidence": "Observed in both Phishunt and URLhaus independent streams",
  "corroboratingSources": ["phishunt", "urlhaus"],
  "reason": "Corroborated by 2 independent threat intelligence sources",
  "reviewer": "system"
}
```

### 5. Verified Record Downgrade Protection Safeguard
Under no circumstances can automated feeds or worker processes downgrade an existing `VERIFIED` or `CONFIRMED` indicator. Any transition from `VERIFIED` to `UNVERIFIED`, `FALSE_POSITIVE`, `REJECTED`, or `REVOKED` requires:
1. `allowDowngrade: true` explicitly passed in the execution context.
2. An authorized administrative `reviewer` identity (not `'system'`).
3. A documented `reason` of at least 5 characters stored in the audit log.

