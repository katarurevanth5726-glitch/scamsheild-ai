# ScamShield AI — Multi-Source Threat Intelligence Specification

**Project:** ScamShield AI  
**Branch:** `revanth-work`  
**Phase:** Phase 2 of 7 — Multi-Source Open Threat Intelligence Engine  
**Execution Posture:** Production Hardened & Multi-Feed Standardized  

---

## 1. Executive Summary

ScamShield AI aggregates real-time threat indicators from six authoritative public and community intelligence providers. The multi-source engine enforces strict evidence-based verification, licensing guardrails, offline indicator normalization, and atomic deduplication.

Indicators are collected without crawling, detonating, or resolving malicious destinations.

---

## 2. Integrated Intelligence Sources

```mermaid
flowchart LR
    subgraph "Open Public Feeds (Unauthenticated)"
        PH["Phishunt.io\n(CC0 1.0 - Hourly JSON)"]
        PD["Phishing.Database\n(MIT - Active Text Lists)"]
        TF["TweetFeed\n(CC0 1.0 - Crowdsourced CSV)"]
        SH["Spamhaus DROP\n(Attribution - Network CIDRs)"]
    end

    subgraph "Authenticated Feeds (abuse.ch)"
        UH["URLhaus\n(CC0 1.0 - Auth-Key CSV/JSON)"]
        FX["ThreatFox\n(CC0 1.0 - Auth-Key JSON POST)"]
    end

    subgraph "ScamShield Ingestion Core"
        ENG["Normalization & Deduplication Engine"]
        DB[("MongoDB Atlas\n(threat_records / feed_sources)")]
    end

    PH --> ENG
    PD --> ENG
    TF --> ENG
    SH -.->|Staging Only\nCIDR Match Pending| ENG
    UH --> ENG
    FX --> ENG
    ENG --> DB
```

---

## 3. Source Specifications

### 3.1 Phishunt (`phishunt`)
- **Official Website:** [https://phishunt.io](https://phishunt.io)
- **Primary Endpoint:** `https://phishunt.io/feed.json`
- **Domains API:** `https://phishunt.io/api/v1/domains`
- **Data Format:** JSON array of threat objects
- **License:** CC0 1.0 Universal (Public Domain) — Commercial use allowed
- **Attribution:** Courtesy of Phishunt under CC0 1.0
- **Authentication:** None required (Public open feed)
- **Update Cadence:** Hourly
- **Indicator Types:** Phishing domains, malicious landing URLs, IP mappings, detection verdicts
- **Classification Rules:**
  - Upstream confirmed verdicts (`verdict: "high"` with `malicious_google: true` or `malicious_phishtank: true`): Classified as `VERIFIED` (`riskScore: 5`, `HIGH_RISK`).
  - Low or heuristic verdicts (`verdict: "low"`): Classified as `UNVERIFIED` (`riskScore: 3`, `SUSPICIOUS`, `isEphemeral: true`).

---

### 3.2 Phishing.Database (`phishing_database`)
- **Official Repository:** [https://github.com/Phishing-Database/Phishing.Database](https://github.com/Phishing-Database/Phishing.Database)
- **Endpoints:**
  - `phishing-domains-ACTIVE.txt`: `https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-domains-ACTIVE.txt`
  - `phishing-IPs-ACTIVE.txt`: `https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-IPs-ACTIVE.txt`
  - `phishing-links-ACTIVE.txt`: `https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-links-ACTIVE.txt`
- **Data Format:** Newline-delimited text files
- **License:** MIT License — Commercial use allowed with copyright notice
- **Attribution:** Copyright (c) Mitchell Krog, Nissar Chababy, Phishing.Database Contributors
- **Authentication:** None required
- **Update Cadence:** Daily automated repository commits
- **Indicator Types:** Active phishing domains, malicious IP indicators, suspicious links
- **Classification Rules:**
  - Aggregated without sandbox detonation metadata: Strictly ingested as `UNVERIFIED` (`verificationStatus: "UNVERIFIED"`, `riskScore: 4`, `isEphemeral: true`). Cannot be marked `VERIFIED` without multi-source corroboration.

---

### 3.3 TweetFeed (`tweetfeed`)
- **Official Repository:** [https://github.com/0xDanielLopez/TweetFeed](https://github.com/0xDanielLopez/TweetFeed)
- **Website:** [https://tweetfeed.live](https://tweetfeed.live)
- **Endpoints:**
  - `today.csv`: `https://raw.githubusercontent.com/0xDanielLopez/TweetFeed/master/today.csv`
  - `week.csv`: `https://raw.githubusercontent.com/0xDanielLopez/TweetFeed/master/week.csv`
- **Data Format:** Comma-separated values (CSV)
- **License:** CC0 1.0 Universal — Commercial use allowed
- **Attribution:** Data provided by TweetFeed (Daniel Lopez) under CC0 1.0
- **Authentication:** None required
- **Update Cadence:** Continuous (updated every 30 minutes from infosec OSINT shares)
- **Indicator Types:** OSINT URLs, domains, IPs, file hashes shared by infosec researchers
- **Classification Rules:**
  - Crowdsourced OSINT data is strictly ingested as `UNVERIFIED` (`riskScore: 3`, `isEphemeral: true`, 7-day safe expiry).
  - Preserves researcher attribution in `metadata.reporter` and original tweet link in `sourceRef`.

---

### 3.4 Spamhaus DROP (`spamhaus_drop`)
- **Official Website:** [https://www.spamhaus.org/drop/](https://www.spamhaus.org/drop/)
- **Endpoints:**
  - IPv4 DROP: `https://www.spamhaus.org/drop/drop_v4.json`
  - IPv6 DROP: `https://www.spamhaus.org/drop/drop_v6.json`
- **Data Format:** Newline-delimited JSON (NDJSON)
- **License:** Spamhaus DROP Terms of Use — Free for internal threat defense; attribution required
- **Attribution:** Spamhaus "Don't Route Or Peer" (DROP) List. Copyright (c) The Spamhaus Project
- **Authentication:** None required
- **Update Cadence:** Published continuously
- **Indicator Types:** Malicious network allocations, hijacked IP space, bulletproof hosting CIDRs
- **Operational Constraint:**
  - **EXCLUDED from active scanner intelligence (`threat_records`)** until CIDR subnet expansion or radix-tree IP matching is implemented.
  - Parser parses and normalizes CIDRs safely for staging and offline validation.

---

### 3.5 URLhaus (`urlhaus`)
- **Official Website:** [https://urlhaus.abuse.ch/](https://urlhaus.abuse.ch/)
- **API Endpoint:** `https://urlhaus-api.abuse.ch/v1/urls/recent/`
- **Bulk Export Endpoint:** `https://urlhaus-api.abuse.ch/v2/files/exports/{AUTH_KEY}/recent.csv`
- **Data Format:** JSON (API) and Gzip-compressed CSV (Bulk Export)
- **License:** CC0 1.0 Universal (abuse.ch) — Commercial use allowed
- **Attribution:** Data provided by URLhaus (abuse.ch) under CC0 1.0
- **Authentication:** **MANDATORY.** Requires `Auth-Key` header via environment variable `URLHAUS_AUTH_KEY`.
- **Update Cadence:** Real-time API, bulk exports updated every 5 minutes
- **Indicator Types:** Active malware distribution URLs, payload delivery hosts, malware drops
- **Classification Rules:**
  - Verified malware drops confirmed by abuse.ch: Ingested as `VERIFIED` (`riskScore: 5` for active payloads, `riskScore: 4` for phishing).
  - Offline indicators: Ingested as `UNVERIFIED` (`riskScore: 3`).

---

### 3.6 ThreatFox (`threatfox`)
- **Official Website:** [https://threatfox.abuse.ch/](https://threatfox.abuse.ch/)
- **API Endpoint:** `https://threatfox-api.abuse.ch/1/`
- **Method:** `POST` with JSON body: `{"query": "get_iocs", "days": 1}`
- **Data Format:** JSON
- **License:** CC0 1.0 Universal (abuse.ch) — Commercial use allowed
- **Attribution:** Data provided by ThreatFox (abuse.ch) under CC0 1.0
- **Authentication:** **MANDATORY.** Requires `Auth-Key` header via environment variable `THREATFOX_AUTH_KEY`.
- **Update Cadence:** Continuous
- **Indicator Types:** Malware Indicators of Compromise (IOCs): botnet C2 IPs/domains, payload URLs, SHA256 hashes
- **Classification Rules:**
  - Upstream `confidence_level >= 75`: Classified as `VERIFIED` (`riskScore: 5`, `HIGH_RISK`, `isEphemeral: false`).
  - Upstream `confidence_level < 75`: Classified as `UNVERIFIED` (`riskScore: 4`, `HIGH_RISK`, `isEphemeral: true` with 14-day expiry).

