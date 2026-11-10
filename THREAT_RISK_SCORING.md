# SCAMSHIELD AI — THREAT RISK & CONFIDENCE SCORING
## Transparent Evidence-Based Mathematical Scoring Model

### 1. Conceptual Distinction
ScamShield AI strictly separates **Confidence Score** from **Risk Score**:
* **Confidence Score ($C \in [0.0, 1.0]$):** The probability that the assessment is accurate based on source reputation, independent corroboration, recency, and absence of conflicting evidence.
* **Risk Score ($S \in [0, 5]$):** The potential severity and financial/operational harm of the threat indicator if exploited.

### 2. Confidence Scoring Model
Confidence is derived mathematically in [`web/services/scoring.service.mjs`](file:///c:/Users/katar/Downloads/ScamShield-Collab/web/services/scoring.service.mjs):

1. **Base Value:**
   * $0.85$ if authenticated by an authoritative provider signature.
   * $0.40$ for single-feed unverified reports.
2. **Corroboration Bonus:**
   * $+0.15$ per distinct independent source (excluding syndicated downstream copies), capped at $+0.30$.
3. **Source Reliability Scaling:**
   * $\text{Score} \leftarrow \text{Score} \times (0.50 + 0.50 \cdot R_{source})$
4. **Recency Decay:**
   * $\le 7$ days: $0.00$ penalty.
   * $8 - 30$ days: $-0.05$ penalty.
   * $> 30$ days: $-0.15$ penalty.
5. **Conflict & Dispute Penalties:**
   * Divergent provider reports: $-0.20$.
6. **Crowdsource Safeguard:**
   * Citizen/crowdsourced submissions lacking independent corroboration are strictly capped at $\le 0.50$.
7. **Resolution Invariant:**
   * Confirmed False Positives immediately set $C = 0.0$.

### 3. Risk Score Severity Scale
The Risk Score ($S \in [0, 5]$) corresponds directly to the established ScamShield rubric:

| Score | Risk Level | Description & Category |
| :---: | :--- | :--- |
| **`5`** | `HIGH_RISK` | Direct credential theft, active malicious APK download, verified banking Trojan. |
| **`4`** | `HIGH_RISK` | Phishing domain, malicious QR code, confirmed UPI payment fraud. |
| **`3`** | `SUSPICIOUS` | Advance fee fraud, impersonation, unverified citizen complaint. |
| **`2`** | `SUSPICIOUS` | Low-confidence warning, job scam solicitation without malware. |
| **`1`** | `LOW` | Expired ephemeral indicator, historical threat with low recency. |
| **`0`** | `SAFE` | Confirmed false positive, whitelisted benign infrastructure. |

### 4. Scanner Compatibility
The scoring engine preserves full backwards compatibility with `web/risk.mjs` and `web/services/intelligence.service.mjs`. Threat indicators retrieved from the database merge cleanly into both AI and rule-based assessments without breaking client contracts.

