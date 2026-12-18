# SCAMSHIELD AI — IP REPUTATION & NETWORK INTELLIGENCE ENGINE

**Service:** `web/services/ip-reputation.service.mjs`  
**Purpose:** Multi-source reputation scoring and provenance aggregation for IP network indicators.  

---

## 1. Engine Capabilities

The IP Reputation Engine bridges exact host indicators in `threat_records` with network subnet intelligence in `network_ranges`. It provides:

1. **Direct IP Match Detection**: Queries `threat_records` for exact IPv4/IPv6 entries (e.g. from abuse.ch ThreatFox or Phishunt).
2. **Subnet Match Detection**: Evaluates `network_ranges` for verified malicious CIDR blocks (e.g. Spamhaus DROP).
3. **Multi-Source Aggregation**: Merges threat indicators across independent feeds, preserving attribution, SBL IDs, and timestamps.
4. **Composite Risk Scoring**: Assigns structured rubric scores (Levels 0–5) based on evidence severity and corroboration.
5. **Fail-Open Fault Tolerance**: Automatically falls open to safe defaults if database connectivity is disrupted.

---

## 2. API Contract

### Function Signature:
```javascript
export async function lookupIpReputation(ipStr, options = {})
```

### Response Object Schema:
```json
{
  "valid": true,
  "ip": "198.51.100.14",
  "version": 4,
  "matched": true,
  "matchType": "BOTH", // "DIRECT" | "CIDR" | "BOTH" | "NONE"
  "directMatch": {
    "type": "IP",
    "key": "198.51.100.14",
    "category": "BOTNET_C2",
    "source": "abuse.ch ThreatFox",
    "confidence": 90
  },
  "cidrMatches": [
    {
      "cidr": "198.51.100.0/24",
      "prefix": 24,
      "sbl": "SBL404040",
      "source": "Spamhaus DROP",
      "reason": "Spamhaus DROP verified cybercrime range",
      "verified": true,
      "confidence": 98
    }
  ],
  "primaryMatch": { ... },
  "riskScore": 4,
  "riskLevel": "HIGH_RISK",
  "threatSignal": "KNOWN_SCAM_DATABASE_MATCH",
  "sources": [
    { "source": "abuse.ch ThreatFox", "confidence": 0.9 },
    { "source": "spamhaus_drop", "sourceRef": "SBL404040", "confidence": 0.8 }
  ]
}
```

---

## 3. Decision Matrix & Risk Rules

| Direct Match | CIDR Subnet Match | Verification State | Assigned Signal | Risk Score | Risk Level |
| :---: | :---: | :---: | :--- | :---: | :---: |
| **Yes** | **Yes** | Verified | `KNOWN_SCAM_DATABASE_MATCH` | 4–5 | `HIGH_RISK` |
| **Yes** | **No** | Verified | `KNOWN_SCAM_DATABASE_MATCH` | 4–5 | `HIGH_RISK` |
| **Yes** | **No** | Unverified | `SUSPICIOUS_DATABASE_REPORT` | 2 | `SUSPICIOUS` |
| **No** | **Yes** | Verified (DROP) | `MALICIOUS_NETWORK_RANGE_MATCH` | 4 | `HIGH_RISK` |
| **No** | **No** | N/A | `null` | 0 | `SAFE` |

---

## 4. Database Schema: `network_ranges`

```javascript
{
  cidr: String,          // e.g., "198.51.100.0/24" (Indexed, Unique)
  version: Number,       // 4 or 6 (Indexed)
  prefix: Number,        // e.g., 24
  startHex: String,      // 8-char or 32-char zero-padded hex (Indexed)
  endHex: String,        // 8-char or 32-char zero-padded hex (Indexed)
  startIp: String,       // "198.51.100.0"
  endIp: String,         // "198.51.100.255"
  sourceId: String,      // "spamhaus_drop" (Indexed)
  sourceName: String,    // "Spamhaus DROP"
  sblId: String,         // "SBL123456"
  rir: String,           // "ARIN", "RIPE", etc.
  confidence: Number,    // 0.85 - 0.98
  riskScore: Number,     // 4
  riskLevel: String,     // "HIGH_RISK"
  category: String,      // "MALICIOUS_CIDR"
  active: Boolean,       // true (Indexed)
  attribution: String,   // "Copyright (c) The Spamhaus Project"
  sources: Array,        // [{ source, sourceRef, confidence, lastSeen }]
  createdAt: Date,
  updatedAt: Date
}
```

