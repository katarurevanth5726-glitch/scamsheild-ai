# SCAMSHIELD AI — THREAT LIFECYCLE POLICY
## Indicator States, Transition Triggers & Absence Semantics

### 1. The 11 Lifecycle States
ScamShield AI tracks every threat indicator through 11 formalized lifecycle states implemented in [`web/services/lifecycle.service.mjs`](file:///c:/Users/katar/Downloads/ScamShield-Collab/web/services/lifecycle.service.mjs):

```mermaid
flowchart TD
    S1[1. NEWLY_DISCOVERED] --> S2[2. UNVERIFIED]
    S2 --> S3[3. SUSPICIOUS]
    S2 --> S4[4. CORROBORATED]
    S2 --> S5[5. VERIFIED]
    S4 --> S5
    S5 --> S6[6. ACTIVE]
    S6 --> S7[7. STALE]
    S7 --> S6
    S7 --> S8[8. EXPIRED]
    S8 --> S11[11. ARCHIVED]
    S5 --> S9[9. REVOKED]
    S5 --> S10[10. FALSE_POSITIVE]
    S6 --> S10
```

1. **`NEWLY_DISCOVERED`:** Parsed from an incoming batch; initial validation in progress.
2. **`UNVERIFIED`:** Stored in the database awaiting external corroboration or provider confirmation.
3. **`SUSPICIOUS`:** Single weak indicator or observation from a low-reliability source.
4. **`CORROBORATED`:** Confirmed by 2 or more distinct, independent intelligence providers.
5. **`VERIFIED`:** Established malicious indicator authenticated by authoritative provider signature or formal corroboration.
6. **`ACTIVE`:** Repeatedly observed or confirmed within the 7-day freshness window.
7. **`STALE`:** Not observed recently ($> 7$ days) but remains monitored.
8. **`EXPIRED`:** Unverified ephemeral indicator exceeding the 30-day retention threshold.
9. **`REVOKED`:** Upstream provider retracted or marked the indicator resolved.
10. **`FALSE_POSITIVE`:** Formally confirmed benign via administrative dispute resolution.
11. **`ARCHIVED`:** Non-destructively retired unverified or expired indicator.

### 2. Disappearance Semantics
Threat intelligence feeds rotate dynamically (e.g. daily active dumps or rolling hourly lists).
**Key Principle:** The disappearance of an indicator from a subsequent feed fetch is **NEVER** treated as evidence that the infrastructure is safe or benign.

* Threat infrastructure frequently goes dormant during law enforcement scrutiny or active campaigns.
* Absence merely halts the advancement of the `lastSeen` timestamp.
* The indicator transitions from `ACTIVE` to `STALE` after 7 days, maintaining detection coverage.

### 3. Tracked Timestamps
Every threat record tracks comprehensive lifecycle temporal telemetry:
* `createdAt`: System record creation time.
* `firstSeen`: First recorded observation by any threat feed.
* `lastSeen`: Most recent active observation in a feed poll.
* `lastConfirmed`: Most recent corroboration or manual analyst confirmation.
* `lastSourceUpdate`: Timestamp of the upstream feed update.
* `expiresAt`: Configured TTL threshold for ephemeral items.

