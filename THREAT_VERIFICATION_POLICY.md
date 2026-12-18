# ScamShield AI — Threat Verification Policy

**Project:** ScamShield AI  
**Branch:** `revanth-work`  
**Phase:** Phase 3 of 7 — Real-World Threat Intelligence Database Population  

---

## 1. Purpose & Principles

The ScamShield AI Verification Policy defines the standards for classifying threat indicators as `VERIFIED`, `UNVERIFIED`, or `DISPUTED`. 

**Core Principle:** *Source reputation alone never implies verified malicious behavior.*  
Indicators must be backed by explicit empirical evidence, multi-engine sandbox confirmation, or independent corroboration before receiving verified status.

---

## 2. Classification Tiers

### 2.1 Tier 1: VERIFIED (`verificationStatus: "VERIFIED"`)
Reserved for confirmed active malicious infrastructure.

#### Qualification Criteria:
1. **Multi-Engine Upstream Detonation:**
   - Phishunt indicators with `verdict: "high"` and confirmed positive matches across upstream scanners (Google Safe Browsing, PhishTank).
2. **Authoritative Malware Drops:**
   - URLhaus confirmed payload delivery URLs with active malware signatures.
   - ThreatFox indicators with `confidence_level >= 75%`.
3. **Government / National CSIRT Advisories:**
   - CERT-In confirmed security advisories.

#### System Attributes:
- `verified`: `true`
- `verificationStatus`: `'VERIFIED'`
- `confidence`: `0.90` – `1.00`
- `riskScore`: `5` (Critical)
- `riskLevel`: `'HIGH_RISK'`
- `isEphemeral`: `false`
- `expiresAt`: `null` (Permanent retention; immune to TTL background purging)
- Scanner Signal: Emits `KNOWN_SCAM_DATABASE_MATCH` (Critical Severity).

---

### 2.2 Tier 2: UNVERIFIED (`verificationStatus: "UNVERIFIED"`)
Applied to indicators reported without independent sandbox detonation or multi-engine corroboration.

#### Qualification Criteria:
1. **Open Community Lists:**
   - Phishing.Database active domain and IP lists.
2. **Crowdsourced OSINT Shares:**
   - TweetFeed researcher submissions from Twitter/X.
3. **Single-Source Heuristics:**
   - Low-verdict Phishunt entries (`verdict: "low"`).
   - ThreatFox indicators with `confidence_level < 75%`.
4. **Citizen Reports:**
   - I4C citizen complaints and user submissions in `community_reports`.

#### System Attributes:
- `verified`: `false`
- `verificationStatus`: `'UNVERIFIED'`
- `confidence`: `0.40` – `0.60`
- `riskScore`: `3` – `4` (Suspicious / Warning)
- `riskLevel`: `'SUSPICIOUS'` or `'HIGH_RISK'`
- `isEphemeral`: `true`
- `expiresAt`: Current date + `14 days`
- Scanner Signal: Emits `SUSPICIOUS_DATABASE_REPORT` (Warning Severity).

---

### 2.3 Tier 3: DISPUTED (`verificationStatus: "DISPUTED"`)
Applied to indicators challenged by domain owners or identified as potential false positives during community review.

#### System Attributes:
- Temporarily excluded from blocking scanners.
- Status set to `UNDER_REVIEW`.

---

## 3. The Non-Downgrade Invariant (Safeguard 1)

In multi-source synchronization, the same indicator often appears in both authoritative feeds and unverified community lists.

### The Rule:
**An existing verified indicator can NEVER be downgraded to unverified.**

```javascript
// web/services/ingestion.service.mjs
const shouldPreserveVerified = existing.verified === true && sanitized.verified === false;

const verified = shouldPreserveVerified ? existing.verified : (sanitized.verified || existing.verified);
const verificationStatus = shouldPreserveVerified ? existing.verificationStatus : sanitized.verificationStatus;
const riskScore = shouldPreserveVerified ? existing.riskScore : Math.max(existing.riskScore || 0, sanitized.riskScore || 0);
```

If an indicator is already confirmed as `VERIFIED` in `threat_records` and later arrives from Phishing.Database or TweetFeed marked `UNVERIFIED`:
- `verified` remains `true`.
- `verificationStatus` remains `'VERIFIED'`.
- `riskScore` remains `5`.
- The new source reference is appended to the `sources` array to enrich evidence without diminishing trust.

