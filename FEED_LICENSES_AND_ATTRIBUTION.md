# ScamShield AI — Threat Feed Licenses, Attribution & Usage Terms

**Project:** ScamShield AI  
**Branch:** `revanth-work`  
**Phase:** Phase 2 of 7 — Multi-Source Open Threat Intelligence Engine  

---

## 1. Legal Compliance Matrix

ScamShield AI operates with strict licensing compliance. Every threat feed integrated into the platform is audited for intellectual property rights, commercial-use permissions, and mandatory attribution text.

| Source ID | Source Name | License / Terms | Commercial Allowed | Attribution Required | Mandatory Attribution Text | Auth Required |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `phishunt` | Phishunt | CC0 1.0 Universal (Public Domain) | **YES** | No | Data provided by Phishunt (https://phishunt.io) under CC0 1.0 Universal | No |
| `phishing_database` | Phishing.Database | MIT License | **YES** | **YES** | Copyright (c) Mitchell Krog, Nissar Chababy, Phishing.Database Contributors under MIT License | No |
| `tweetfeed` | TweetFeed | CC0 1.0 Universal (Public Domain) | **YES** | No | Data provided by TweetFeed (https://tweetfeed.live / Daniel Lopez) under CC0 1.0 Universal | No |
| `spamhaus_drop` | Spamhaus DROP | Spamhaus DROP Terms | **YES (Defense)** | **YES** | Spamhaus "Don't Route Or Peer" (DROP) List. Copyright (c) The Spamhaus Project | No |
| `urlhaus` | URLhaus (abuse.ch) | CC0 1.0 Universal (Public Domain) | **YES** | No | Data provided by URLhaus (abuse.ch) under CC0 1.0 Universal | **YES (`URLHAUS_AUTH_KEY`)** |
| `threatfox` | ThreatFox (abuse.ch) | CC0 1.0 Universal (Public Domain) | **YES** | No | Data provided by ThreatFox (abuse.ch) under CC0 1.0 Universal | **YES (`THREATFOX_AUTH_KEY`)** |
| `phishtank` | PhishTank | PhishTank Terms | **YES (Internal)** | **YES** | Data provided by PhishTank (https://phishtank.org) | Optional |
| `openphish` | OpenPhish Free | OpenPhish Non-Commercial | **NO** | **YES** | OpenPhish (Commercial use requires OpenPhish Premium subscription) | No (Blocked in Prod) |
| `i4c` | I4C Citizen Reports | Public Citizen Reporting | **YES** | No | Citizen complaint feed (Strictly unverified) | No |
| `certin` | CERT-In Advisories | Government Advisory | **YES (Advisory)**| **YES** | CERT-In Vulnerability and Security Advisories | No |

---

## 2. Commercial Ingestion Guardrails (Safeguard 6)

The engine implements automated runtime license verification inside `checkLicensing(isCommercial)`:

```javascript
// web/services/adapters/base.adapter.mjs
checkLicensing(isCommercialProduction = true) {
  if (isCommercialProduction && !this.commercialAllowed) {
    throw new LicensingError(
      `Commercial ingestion forbidden: Feed source "${this.name}" (${this.sourceId}) is licensed under "${this.licenseType}" which prohibits commercial use without explicit commercial licensing.`,
      this.sourceId
    );
  }
}
```

### Prohibited Commercial Feed Example (OpenPhish Free):
- The free OpenPhish community feed is licensed strictly for non-commercial evaluation.
- Any attempt to execute production synchronization against OpenPhish throws a `LicensingError` immediately, halting ingestion before network retrieval occurs.
- Commercial synchronization of OpenPhish is only permitted when configured with an enterprise commercial subscription token.

---

## 3. Mandatory Environment Variables

For authenticated providers, keys must be provided via environment variables:

| Variable | Provider | Purpose |
| :--- | :--- | :--- |
| `URLHAUS_AUTH_KEY` | abuse.ch URLhaus | Authenticates requests to official URLhaus API and bulk export endpoints. |
| `THREATFOX_AUTH_KEY` | abuse.ch ThreatFox | Authenticates JSON POST requests to ThreatFox IOC endpoints. |
| `PHISHTANK_API_KEY` | Cisco PhishTank | Increases PhishTank hourly request quotas (optional). |

