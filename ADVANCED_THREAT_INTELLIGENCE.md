# SCAMSHIELD AI — ADVANCED THREAT INTELLIGENCE ARCHITECTURE

**System:** ScamShield AI  
**Phase:** Phase 4 of 7 — Advanced Threat Intelligence & Network Indicator Engine  
**Status:** Verified & Fully Operational  
**Database:** MongoDB Atlas (`scamshield`)  
**Deployment Target:** Render (`revanth-work`)  

---

## 1. Executive Summary

Phase 4 elevates ScamShield AI from basic indicator exact-matching to a multi-dimensional network and threat correlation engine. In addition to individual URLs, domains, and payment handles, ScamShield AI now natively recognizes, stores, analyzes, and correlates:

1. **IPv4 and IPv6 Network Addresses**: Native numeric representation via JavaScript `BigInt` (unsigned 32-bit and 128-bit).
2. **CIDR Subnet Ranges**: Microsecond containment verification without database table explosion.
3. **Dedicated Network Intelligence**: Segregated `network_ranges` MongoDB Atlas collection storing network provenance, SBL advisory identifiers, RIR metadata, and boundary hex indexes.
4. **IP Reputation Engine**: Unified service executing direct-indicator and subnet lookups with Longest-Prefix Matching (LPM).
5. **Threat Correlation Engine**: Safe, offline multi-dimensional intelligence synthesis (Domain $\rightarrow$ IP $\rightarrow$ CIDR $\rightarrow$ Threat Actor $\rightarrow$ Malware Family) without live network probes or DNS resolution (strictly adhering to Safeguard 8).
6. **Malware Intelligence**: Safe cryptographic hash tracking (`SHA-256`) and malware family association without downloading or executing binaries (Safeguard 4).
7. **Spamhaus DROP Integration**: Automated parsing of hijacked and hostile cybercriminal CIDRs, attribution preservation, and deduplicated ingestion.
8. **Unified Scanner Integration**: Immediate scanner recognition of hostile CIDR blocks (`MALICIOUS_NETWORK_RANGE_MATCH`) and malware payloads (`MALWARE_PAYLOAD_MATCH`).

---

## 2. Supported Indicator Taxonomy

ScamShield AI now standardizes 10 primary threat indicator classes:

| Indicator Type | Format / Normalization | Primary Source | Database Collection | Verification Level |
| :--- | :--- | :--- | :--- | :--- |
| **IPv4 Address** | Dotted-decimal (`198.51.100.14`) | ThreatFox / Phishunt | `threat_records` | VERIFIED / UNVERIFIED |
| **IPv6 Address** | Canonical compressed RFC 5952 (`2001:db8::1`) | ThreatFox / DROP | `threat_records` | VERIFIED / UNVERIFIED |
| **IPv4 CIDR** | `<ipv4>/<prefix>` (`198.51.100.0/24`) | Spamhaus DROP | `network_ranges` | VERIFIED (Advisory) |
| **IPv6 CIDR** | `<ipv6>/<prefix>` (`2001:678:254::/48`) | Spamhaus DROP | `network_ranges` | VERIFIED (Advisory) |
| **Domain** | Lowercase ASCII / Punycode (`bank-kyc.top`) | Phishing.Database | `threat_records` | UNVERIFIED |
| **URL** | Canonicalized protocol+host+path | Phishunt / URLhaus | `threat_records` | VERIFIED / UNVERIFIED |
| **SHA-256 Hash** | `sha256:<64_hex_chars>` | ThreatFox | `threat_records` | VERIFIED |
| **Malware Payload** | Dropper / Payload URLs & Hashes | ThreatFox / URLhaus | `threat_records` | VERIFIED |
| **Network Advisory** | SBL Reference IDs (`SBL123456`) | Spamhaus Project | `network_ranges` | VERIFIED (Network) |
| **Threat Actor / Campaign** | Tagged adversary references | Multi-Source Metadata | `threat_records` (Metadata)| ATTRIBUTED |

---

## 3. High-Level Engine Architecture

```mermaid
flowchart TD
    ScanReq[Incoming Scanner Request\nURL / IP / SMS / QR / Image] --> Norm[Threat Key Normalizer\nnormalizeThreatKey]
    
    Norm --> RouteCheck{Indicator Class?}
    RouteCheck -->|Domain / URL / VPA| ThreatDB[(threat_records Collection)]
    RouteCheck -->|IPv4 / IPv6| IpEngine[IP Reputation Service\nlookupIpReputation]
    
    IpEngine --> DirectLookup[(threat_records Direct Lookup)]
    IpEngine --> MemIndex[In-Memory CidrIndex\nMicrosecond LPM Search]
    
    MemIndex -->|Hit| MatchFound[CIDR Subnet Match\nSpamhaus DROP / Hijacked Network]
    MemIndex -->|Miss| FallbackHex[(network_ranges DB Fallback\nstartHex <= targetHex <= endHex)]
    
    DirectLookup --> Correlator[Threat Correlation Engine\ncorrelateThreat]
    MatchFound --> Correlator
    FallbackHex --> Correlator
    
    Correlator --> RiskRules[ScamShield Scoring Engine\nMALICIOUS_NETWORK_RANGE_MATCH\nMALWARE_PAYLOAD_MATCH]
    RiskRules --> Out[Unified Assessment Response\nScore, Evidence, Spamhaus Advisory]
```

---

## 4. Key Architectural Safeguards

1. **Zero Table Explosion**: Storing subnets as numerical boundaries (`startHex`, `endHex`) and caching them in-memory (`CidrIndex`) completely eliminates the need to expand CIDRs into individual host documents. A `/20` (4,096 IPs) or `/8` (16.7M IPs) is represented as a single 120-byte record.
2. **Safe Threat Correlation (Safeguard 8)**: The threat correlation service operates strictly offline on metadata already provided in feed records. It never issues live DNS resolution requests, reverse lookups, or HTTP probes to suspect targets.
3. **Malware Payload Safety (Safeguard 4)**: Malware indicators are tracked via cryptographic hashes and repository tags. ScamShield AI never fetches, downloads, or executes malware binaries.
4. **Longest-Prefix Matching (LPM)**: When an IP matches multiple overlapping subnets, the engine enforces RFC longest-prefix matching, selecting the most specific subnet (e.g., `/24` over `/16`) as the primary attribution.
5. **Fail-Open Resilience**: If MongoDB Atlas or network collections become unreachable, the scanner gracefully degrades to local deterministic heuristic scoring without crashing or stalling user scans.

