# ScamShield AI — Threat Feed Adapter Architecture

**Project:** ScamShield AI  
**Branch:** `revanth-work`  
**Phase:** Phase 2 of 7 — Multi-Source Open Threat Intelligence Engine  
**Implementation:** `web/services/adapters/`  

---

## 1. Architectural Overview

Every threat feed in ScamShield AI extends the abstract [`BaseFeedAdapter`](file:///c:/Users/katar/Downloads/ScamShield-Collab/web/services/adapters/base.adapter.mjs). This enforces a uniform lifecycle across all external providers:

```mermaid
flowchart TD
    A["Trigger Synchronization"] --> B["1. Licensing & Auth Guard\n(checkLicensing)"]
    B --> C["2. Safe Download & SSRF Protection\n(fetchLive / fetchBulk)"]
    C --> D["3. Format Parsing\n(JSON / CSV / NDJSON / Gzip)"]
    D --> E["4. Indicator Normalization\n(indicator-normalizer.mjs)"]
    E --> F["5. Evidence-Based Classification\n(VERIFIED vs UNVERIFIED)"]
    F --> G["6. Ingestion Engine Deduplication\n(ingestThreatRecord / E11000 Handler)"]
    G --> H["7. Metrics & Audit Logging\n(feed_sources & ingestion_logs)"]
```

---

## 2. Standardized Adapter Contract

Each adapter implements the following interface:

```typescript
interface FeedAdapter {
  sourceId: string;
  name: string;
  feedType: 'API_JSON' | 'CSV_FEED' | 'TEXT_FEED' | 'CSV_EXPORT';
  licenseType: string;
  commercialAllowed: boolean;
  attributionRequired: boolean;
  attributionText: string | null;
  requiresApiKey: boolean;
  apiKeyEnvVar: string | null;

  checkLicensing(isCommercial: boolean): boolean;
  getSourceMetadata(): Record<string, any>;
  fetchLive(limit?: number, options?: Record<string, any>): Promise<Array<ThreatCandidate>>;
  parse(rawData: any, options?: Record<string, any>): Array<ThreatCandidate>;
}
```

---

## 3. Adapter Implementations

| Adapter Class | Source ID | Supported Formats | Network Endpoint | Auth Variable |
| :--- | :--- | :--- | :--- | :--- |
| `PhishuntAdapter` | `phishunt` | JSON | `https://phishunt.io/feed.json` | None (Public) |
| `PhishingDatabaseAdapter` | `phishing_database` | Newline Text | `https://raw.githubusercontent.com/...` | None (Public) |
| `TweetFeedAdapter` | `tweetfeed` | Quoted CSV | `https://raw.githubusercontent.com/...` | None (Public) |
| `SpamhausDropAdapter` | `spamhaus_drop` | NDJSON | `https://www.spamhaus.org/drop/...` | None (Public) |
| `UrlhausAdapter` | `urlhaus` | JSON & Gzip CSV | `https://urlhaus-api.abuse.ch/...` | `URLHAUS_AUTH_KEY` |
| `ThreatFoxAdapter` | `threatfox` | JSON POST | `https://threatfox-api.abuse.ch/1/` | `THREATFOX_AUTH_KEY` |

---

## 4. Security & Defensive Engineering

### 4.1 SSRF & Host Allowlists
Feed adapters strictly prohibit arbitrary URL fetching. Upstream feed endpoints must match pre-approved domain allowlists:
- `PhishuntAdapter`: `TRUSTED_PHISHUNT_HOSTS` (`phishunt.io`, `api.phishunt.io`)
- `PhishingDatabaseAdapter`: `TRUSTED_GITHUB_HOSTS` (`raw.githubusercontent.com`, `github.com`)
- `TweetFeedAdapter`: `TRUSTED_TWEETFEED_HOSTS` (`raw.githubusercontent.com`, `github.com`)
- `SpamhausDropAdapter`: `TRUSTED_SPAMHAUS_HOSTS` (`www.spamhaus.org`, `spamhaus.org`)
- `UrlhausAdapter`: `TRUSTED_URLHAUS_HOSTS` (`urlhaus-api.abuse.ch`, `urlhaus.abuse.ch`)
- `ThreatFoxAdapter`: `TRUSTED_THREATFOX_HOSTS` (`threatfox-api.abuse.ch`, `threatfox.abuse.ch`)

Attempts to configure untrusted hostnames or unencrypted `http:` endpoints immediately throw a security violation.

### 4.2 Offline URL Parsing Safeguard (Safeguard 8)
**Threat indicators are never resolved, visited, crawled, or detonated.**
The `safeParseTargetUrl` static method and `indicator-normalizer.mjs` execute pure lexical parsing on candidate target URLs. Dangerous URI schemes (`javascript:`, `file:`, `data:`, `vbscript:`) are rejected immediately.

### 4.3 Streaming & Heap Bounds
To protect Node.js microservices on memory-constrained containers (e.g. Render starter instances with 512MB RAM):
- **Stream Early-Breaking:** `PhishingDatabaseAdapter` reads text streams using `response.body.getReader()` and aborts the stream as soon as the target candidate quota is met.
- **Decompression Ceiling:** Gzip payloads decompressed via `zlib.gunzipSync` enforce `maxOutputLength: 50 * 1024 * 1024` (50MB) to mitigate zip-bomb vulnerabilities.
- **Timeout Controllers:** Every outbound fetch uses `AbortController` bounded by strict timeouts (15s default, 30s bulk).
- **Batch Chunking:** Ingestion executes in discrete chunks of 250 records (`DEFAULT_CHUNK_SIZE`).

