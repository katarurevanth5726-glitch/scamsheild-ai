# SCAMSHIELD AI — THREAT CORRELATION ENGINE

**Service:** `web/services/threat-correlation.service.mjs`  
**Purpose:** Safe, offline threat relationship synthesis across indicators, networks, adversaries, and malware campaigns.  

---

## 1. Design Principles & Safeguard 8

Threat actors rarely deploy attacks using isolated indicators. A phishing campaign typically involves a registered domain, resolving to bulletproof hosting IP, belonging to a hijacked CIDR subnet, delivering a signed malware payload, controlled by an adversary group.

However, resolving untrusted domains or probing suspect hosts introduces severe operational risks:
1. **Adversary Telemetry Alerting**: Live DNS lookups or HTTP probes alert the attacker that their infrastructure is under investigation.
2. **SSRF / DNS Rebinding**: Untrusted indicators could resolve to internal loopback (`127.0.0.1`) or cloud metadata endpoints (`169.254.169.254`).
3. **Exploitation & Poisoning**: Visiting live endpoints risks drive-by malware execution or cache poisoning.

### Safeguard 8 Enforcement:
The ScamShield Threat Correlation Engine **strictly operates offline on structured feed metadata**. It NEVER issues live DNS queries (`dns.resolve`), reverse lookups, or network connections to suspect targets. All correlations are established using verified relational metadata provided by upstream intelligence sources (such as Phishunt, ThreatFox, and URLhaus).

---

## 2. Multi-Dimensional Correlation Graph

```mermaid
graph TD
    Domain[Target Domain\nexample-kyc.top] -->|Feed Metadata| IP[Associated Host IP\n198.51.100.22]
    IP -->|CIDR Matching| CIDR[Malicious Network Range\n198.51.100.0/24 - Spamhaus DROP]
    IP -->|ThreatFox IOC| Family[Malware Family\nRedLine Stealer]
    Domain -->|Feed Campaign| Camp[Campaign\nfake_invoice_delivery]
    Camp -->|Attribution Tag| Actor[Threat Actor\nStorm-0875]
    
    CIDR --> Score[Unified Correlation Score\nCritical 5.0 / 5.0]
    Family --> Score
    Actor --> Score
```

---

## 3. Correlation Dimensions

The engine traverses five discrete relational dimensions:

1. **Domain $\rightarrow$ IP Correlation**:
   - Extracts IP addresses explicitly reported in threat feed metadata (e.g., Phishunt payload `ip` attribute).
2. **IP $\rightarrow$ CIDR Correlation**:
   - Queries `lookupIpReputation` to discover whether associated IPs reside within verified Spamhaus DROP or bulletproof hosting subnets.
3. **IOC $\rightarrow$ Malware Family Correlation**:
   - Extracts malware printable tags and payload classifications from abuse.ch ThreatFox records (e.g., `AgentTesla`, `Cobalt Strike`, `Mirai`).
4. **Threat Actor & Campaign Attribution**:
   - Preserves adversary references (`Storm-0875`, `Lazarus`, `Bitter`) and campaign tags (`tax_refund_fraud`, `fake_police_notice`).
5. **Multi-Feed Consensus Correlation**:
   - Cross-corroborates independent intelligence feeds. When 2 or more distinct feeds flag the same target, confidence and consensus metrics increase automatically.

---

## 4. API Output Contract

```json
{
  "correlated": true,
  "primaryIndicator": "malicious-portal.org",
  "indicator": "malicious-portal.org",
  "type": "URL",
  "hasCorrelations": true,
  "correlationCount": 3,
  "correlations": [
    {
      "type": "ASSOCIATED_IP",
      "description": "Associated IP address 198.51.100.22 is flagged as malicious in threat_records",
      "source": "abuse.ch ThreatFox",
      "confidence": 0.9,
      "evidence": { "ip": "198.51.100.22", "riskScore": 5 }
    },
    {
      "type": "MALICIOUS_CIDR",
      "description": "IP 198.51.100.22 falls within known malicious network block 198.51.100.0/24 (Spamhaus DROP)",
      "source": "spamhaus_drop",
      "confidence": 0.85,
      "evidence": { "cidr": "198.51.100.0/24", "sblId": "SBL55555" }
    },
    {
      "type": "MALWARE_FAMILY",
      "description": "Indicator associated with known malware family \"RedLine Stealer\"",
      "source": "threatfox",
      "confidence": 0.9,
      "evidence": { "malware": "RedLine Stealer" }
    }
  ],
  "relatedIps": ["198.51.100.22"],
  "relatedCidrs": ["198.51.100.0/24"],
  "malwareFamilies": ["RedLine Stealer"],
  "threatActors": ["Storm-0875"],
  "campaigns": ["fake_invoice"],
  "correlationScore": 5.0,
  "feedConsensusCount": 2,
  "correlatedMalware": "RedLine Stealer",
  "associatedIp": "198.51.100.22",
  "associatedCidr": "198.51.100.0/24"
}
```

