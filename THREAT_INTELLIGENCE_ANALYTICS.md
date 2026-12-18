# SCAMSHIELD AI — THREAT INTELLIGENCE ANALYTICS
## Unified Intelligence Dashboard, Category Distributions & Temporal Trends

### 1. Overview
The Threat Intelligence Analytics Engine ([`web/services/threat-dashboard.service.mjs`](file:///c:/Users/katar/Downloads/ScamShield-Collab/web/services/threat-dashboard.service.mjs)) provides high-fidelity visibility into the composition, source provenance, and operational health of all indicators stored in ScamShield AI.

All statistics are computed dynamically from actual database collections (`threat_records`, `network_ranges`, `feed_sources`, `ingestion_logs`, `false_positive_reports`). Hardcoded demonstration figures are strictly prohibited.

### 2. Analytics Hierarchy

#### 2.1 Threat Verification & Lifecycle Status
* **Total Indicators:** Lifetime count of stored threats.
* **Verified Indicators:** Authoritative threats validated by provider signatures or multi-source corroboration.
* **Unverified Indicators:** Newly ingested or single-source threats under observation.
* **Suspicious Indicators:** Weak or low-confidence signals flagged for analyst review.
* **Confirmed Threats:** Forensically proven attacks linked to incident response reports.
* **Expired Records:** Ephemeral unverified indicators exceeding the 30-day retention threshold.
* **False Positives:** Indicators cleared via administrative dispute resolution.

#### 2.2 Indicator Categories
* `PHISHING_DOMAIN`: Hostnames associated with credential harvesting.
* `URL`: Fully qualified phishing and scam links.
* `IPV4` & `IPV6`: Malicious host IP addresses and command-and-control nodes.
* `CIDR`: Subnet network ranges tracked via Spamhaus DROP.
* `SHA256`: Cryptographic file hashes linked to malicious payloads (APKs, Trojans).
* `PAYMENT`: Malicious UPI Virtual Payment Addresses (VPAs) and QR payment URIs.

#### 2.3 Feed Source Health & Ingestion Throughput
* Active vs disabled feeds.
* Success rates (%) and run durations across collection cycles.
* Breakdown of new insertions vs duplicate updates.

### 3. Analytics API Reference
* **Endpoint:** `GET /api/admin/analytics/dashboard`
* **Authorization:** Secured via `x-admin-key`.
* **Sample Payload:**
```json
{
  "threatStats": {
    "total": 320,
    "verified": 210,
    "unverified": 110,
    "suspicious": 14,
    "confirmed": 18,
    "expired": 0,
    "falsePositives": 2
  },
  "indicatorCategories": {
    "phishingDomains": 120,
    "phishingUrls": 110,
    "maliciousIps": 40,
    "ipv6Indicators": 5,
    "cidrRanges": 25,
    "malwareHashes": 12,
    "paymentThreats": 8
  },
  "sourceStats": {
    "totalSources": 6,
    "activeSources": 6,
    "disabledSources": 0,
    "healthySources": 6,
    "failedSources": 0
  },
  "ingestionAnalytics": {
    "totalJobs": 24,
    "successfulJobs": 24,
    "failedJobs": 0,
    "successRatePct": 100.0,
    "totalInserted": 320,
    "totalUpdated": 45,
    "totalDuplicates": 80,
    "avgDurationMs": 240.5
  }
}
```

