# SCAMSHIELD AI — INTELLIGENCE FRESHNESS & RETENTION POLICY

**Service:** `web/services/freshness.service.mjs`  
**Purpose:** Lifecycle tracking, staleness transitions, and safe non-destructive record retention.  

---

## 1. Indicator Lifecycle States

Every threat indicator stored in `threat_records` progresses through an explainable lifecycle:

```mermaid
stateDiagram-v2
    [*] --> ACTIVE: Newly Ingested
    ACTIVE --> ACTIVE: Re-observed by feed within 7 days
    ACTIVE --> STALE: Not observed for > 7 days
    STALE --> ACTIVE: Re-observed by any feed
    STALE --> EXPIRED: Unverified & Ephemeral (> 30 days)
    ACTIVE --> REVOKED: False positive reported or taken down
    STALE --> REVOKED: Explicit take-down confirmation
    EXPIRED --> [*]: Safe cleanup
```

---

## 2. Staleness vs. Expiration Rules

| Record Category | Last Seen Window | Lifecycle Status | Database Action | Scanner Interpretation |
| :--- | :--- | :---: | :--- | :--- |
| **Verified Threat** | $< 7$ days | `ACTIVE` | Retained | High Risk (Level 4/5) |
| **Verified Threat** | $> 7$ days | `STALE` | Retained indefinitely (IMMUNE from deletion) | High Risk with historical notice |
| **Unverified / Citizen Report** | $< 7$ days | `ACTIVE` | Retained | Suspicious (Level 2) |
| **Unverified / Citizen Report** | $7 - 30$ days | `STALE` | Retained | Low / Suspicious |
| **Unverified Ephemeral Report** | $> 30$ days | `EXPIRED` | Eligible for safe TTL expiration | Not matched |
| **Revoked / False Positive** | N/A | `REVOKED` | Inactive | Safe (with audit log) |

---

## 3. Verified Record Protection (Safeguard 1)

Verified threat indicators represent confirmed malicious infrastructure (phishing kits, botnet C2s, bulletproof hostnames). They must never be silently dropped:
1. **No Automatic Purging**: Verified records (`verified: true`) are strictly excluded from automated TTL deletion rules.
2. **Partial TTL Index**:
   ```javascript
   partialFilterExpression: {
     expiresAt: { $type: "date" },
     isEphemeral: true,
     verified: false
   }
   ```
   MongoDB's internal TTL index only purges documents where `verified === false` AND `isEphemeral === true`. Verified intelligence documents are immune.

