# SCAMSHIELD AI — SCANNER INTELLIGENCE INTEGRATION & RISK SCORING

**Services:** `web/services/intelligence.service.mjs`, `web/risk.mjs`, `web/server.mjs`  
**Purpose:** End-to-end integration of advanced network intelligence with ScamShield's 5 user scanners and scoring engine.  

---

## 1. Scanner Modules Integration

ScamShield AI's 5 front-line scanner modules now tap into the advanced intelligence engine:

### 1. URL Scanner
- **Host Extraction**: Parses hostnames from URLs.
- **Direct IP Detection**: Detects raw IPv4/IPv6 addresses used in URLs (`http://198.51.100.14/login`).
- **Subnet Matching**: Queries `lookupIpReputation` to determine whether the target host resides in a Spamhaus DROP hostile CIDR block.
- **Signal Generated**: `MALICIOUS_NETWORK_RANGE_MATCH` or `KNOWN_SCAM_DATABASE_MATCH`.

### 2. Direct IP Scanner
- **Dual Query**: Executes both exact indicator lookup in `threat_records` and subnet lookup in `network_ranges`.
- **LPM Priority**: Applies Longest-Prefix Matching to overlapping network ranges.
- **Combined Intelligence**: Returns comprehensive attribution including Spamhaus SBL advisory numbers, RIR metadata, and autonomous system reputation.

### 3. SMS / Message Scanner
- **Regex Extraction**: Safely extracts embedded HTTP(S) links, domains, and IPv4 addresses from message text.
- **Network Checking**: Checks extracted network indicators against CIDR and threat intelligence databases.
- **Aggravation Detection**: Merges network signals with urgency or coercion cues to produce accurate composite risk ratings.

### 4. QR Code Scanner
- **Payload Classification**: Identifies URLs and network endpoints embedded in QR codes.
- **Transparent Routing**: Routes classified endpoints to URL and IP intelligence pipelines while preserving the `QR_CODE` scan context.

### 5. Image / OCR Scanner
- **OCR Link Analysis**: Queries network indicators extracted from optical character recognition against hostile network ranges.

---

## 2. Updated Scoring Catalogue

ScamShield AI's scoring catalog has been extended with two critical indicators:

```javascript
MALICIOUS_NETWORK_RANGE_MATCH: {
  code: 'MALICIOUS_NETWORK_RANGE_MATCH',
  category: 'CRITICAL',
  defaultSeverity: 'CRITICAL',
  name: 'Malicious network range match',
  description: 'Target IP belongs to a cybercrime, hijacked, or bulletproof hosting network CIDR range.'
},
MALWARE_PAYLOAD_MATCH: {
  code: 'MALWARE_PAYLOAD_MATCH',
  category: 'CRITICAL',
  defaultSeverity: 'CRITICAL',
  name: 'Malware payload indicator match',
  description: 'Target identifier or file hash matches a known malware distribution payload or C2 endpoint.'
}
```

### Rubric Evaluation:
- A verified match against Spamhaus DROP or a confirmed hostile CIDR triggers `MALICIOUS_NETWORK_RANGE_MATCH` (Critical category).
- Under the rubric, a single critical indicator produces a **Level 4 (`HIGH_RISK`)** rating.
- When combined with pressure, threats, authority impersonation, or a second critical indicator, the rating cleanly elevates to **Level 5 (`HIGH_RISK`)**.
- Unverified, single-source reports (such as raw citizen complaints) generate `SUSPICIOUS_DATABASE_REPORT` (Warning category), strictly preventing artificial inflation to Level 4 or 5 without independent verification.

---

## 3. Targeted User Recommendations

When network indicators match, the response engine injects actionable, context-aware guidance:

### Hostile Network (Spamhaus DROP):
- *"IP address belongs to an unallocated or hijacked network range."*
- *"Spamhaus advisory: Network identified as under cybercriminal control."*
- *"Block all traffic to this network destination and avoid interaction with hosted services."*

### Malware Payload:
- *"Do not download, execute, or interact with this payload or destination."*
- *"Isolate affected endpoints immediately."*
- *"Perform security remediation and verify system integrity."*

---

## 4. Non-Blocking & Fail-Open Guarantee

All network intelligence operations adhere to ScamShield's fail-open design:
- If MongoDB Atlas or network collections encounter connection issues or timeouts, queries return `{ matched: false, source: 'database_offline' }`.
- Scanners seamlessly continue operation using deterministic local heuristic rules and Gemini AI analysis without blocking user requests or generating 500 errors.

