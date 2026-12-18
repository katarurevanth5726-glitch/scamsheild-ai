# ScamShield AI — Threat Intelligence Indicator Normalization

**Project:** ScamShield AI  
**Branch:** `revanth-work`  
**Phase:** Phase 2 of 7 — Multi-Source Open Threat Intelligence Engine  
**Implementation:** `web/services/indicator-normalizer.mjs`, `web/services/intelligence.service.mjs`  

---

## 1. Normalization Principles

Threat indicators collected from diverse intelligence feeds often arrive in fragmented, inconsistent formats (uppercase letters, trailing slashes, redundant default ports, embedded tracking fragments, unicode domains).

The ScamShield AI indicator normalizer guarantees:
1. **Deterministic Canonical Keys:** The same indicator always yields the exact same canonical string key across all feeds and user scanners.
2. **Zero-Network Resolution (Safeguard 8):** Normalization is executed purely in-memory using lexical string parsers. No DNS lookups, TCP handshakes, or HTTP requests are issued against suspect targets.
3. **Malicious Content Isolation:** Target payloads or files are never downloaded or executed during normalization.

---

## 2. Supported Indicator Types & Normalization Rules

### 2.1 URL (`INDICATOR_TYPES.URL`)
- **Protocol:** Enforces `http:` or `https:`. Rejects dangerous schemes (`javascript:`, `file:`, `data:`, `vbscript:`).
- **Hostname:** Converted to lowercase; leading `www.` stripped.
- **Port:** Default ports (`:80` for HTTP, `:443` for HTTPS) are stripped. Non-standard ports (e.g. `:8080`) are preserved.
- **Pathname:** Trailing slashes stripped; double slashes cleaned.
- **Query & Fragment:** Query string parameters preserved; URI fragments (`#hash`) stripped.
- **Primary Database Key:** The normalized hostname (e.g. `phish-portal.com`).
- **Canonical Alternate Key:** The full normalized URL string (e.g. `https://phish-portal.com/login.php?step=1`).

---

### 2.2 DOMAIN (`INDICATOR_TYPES.DOMAIN`)
- **Case:** Converted to lowercase.
- **Leading / Trailing Punctuation:** Trailing dots (FQDN root dots) stripped; leading `www.` stripped.
- **Port:** If accidentally appended (e.g., `evil.com:8080`), port is stripped.
- **Internationalized Domain Names (IDN):** Converted automatically to Punycode (`xn--...`) using standard Node.js URL algorithms.
- **Validation:** Bounded to 253 characters; validated against RFC 1035 syntax regex. IP addresses rejected.

---

### 2.3 IPv4 Address (`INDICATOR_TYPES.IPV4`)
- **Validation:** Validated using `net.isIPv4(ip)`.
- **Format:** Canonical dotted-decimal format (`192.0.2.1`).
- **Routing:** Mapped to `threat_records` `type: 'URL'`.

---

### 2.4 IPv6 Address (`INDICATOR_TYPES.IPV6`)
- **Validation:** Validated using `net.isIPv6(ip)`.
- **Normalization:** Enclosing brackets (`[::1]`) stripped; converted to lowercase compressed representation.
- **Routing:** Mapped to `threat_records` `type: 'URL'`.

---

### 2.5 CIDR Subnet Block (`INDICATOR_TYPES.CIDR`)
- **Parsing:** Splits string by `/` into base IP and prefix integer.
- **IPv4 Subnets:** Prefix validated within `0 <= prefix <= 32`.
- **IPv6 Subnets:** Prefix validated within `0 <= prefix <= 128`.
- **Staging Rule:** Kept staged or unverified until scanner CIDR range matching is deployed.

---

### 2.6 Cryptographic Hash (`INDICATOR_TYPES.SHA256`)
- **Validation:** Validates 64 hexadecimal characters (`/^[a-f0-9]{64}$/i`).
- **Standard Format:** Prefixed as `sha256:<lowercase_hex>` (e.g. `sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`).
- **Routing:** Mapped to `threat_records` `type: 'MESSAGE'`.

---

### 2.7 Payment Identifiers (`PAYMENT`)
- **VPA (Virtual Payment Address):** Converted to lowercase (e.g. `fraudster@okhdfcbank`).
- **UPI Intent URI:** Parsed to extract payee address (`pa`), normalized to canonical `upi://pay?pa=<vpa>`.

---

## 3. Threat Category Mapping

Feed-specific malware and threat labels are mapped into standardized ScamShield categories:

```javascript
// Example Category Mapping
if (tags.includes('apk') || tags.includes('android')) {
  return THREAT_CATEGORIES.MALICIOUS_APK;
}
if (tags.includes('stealer') || tags.includes('credential')) {
  return THREAT_CATEGORIES.CREDENTIAL_THEFT;
}
if (tags.includes('bank') || tags.includes('upi') || tags.includes('finance')) {
  return THREAT_CATEGORIES.ADVANCE_FEE;
}
return THREAT_CATEGORIES.PHISHING_DOMAIN;
```

