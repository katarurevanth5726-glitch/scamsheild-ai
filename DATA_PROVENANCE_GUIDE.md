# ScamShield AI — Multi-Source Data Provenance Guide

**Project:** ScamShield AI  
**Branch:** `revanth-work`  
**Phase:** Phase 3 of 7 — Real-World Threat Intelligence Database Population  
**Implementation:** `web/services/ingestion.service.mjs`, `web/db/threat.schema.mjs`  

---

## 1. Provenance Philosophy

When protecting citizens against cyber scams, knowing **who** reported a threat, **when** it was first and last observed, and **what corroborating evidence** exists across multiple independent feeds is critical for attribution, false-positive remediation, and forensic analysis.

ScamShield AI avoids simplistic "last-write-wins" or single-source silos. Instead, every document in `threat_records` maintains an auditable **Provenance Chain** in its `sources` array.

---

## 2. Provenance Data Model

```json
{
  "_id": "ObjectId('6730...b12')",
  "type": "URL",
  "key": "secure-hdfc-kyc-update.com",
  "riskScore": 5,
  "category": "PHISHING_DOMAIN",
  "source": "phishunt",
  "sourceId": "phishunt",
  "sourceRef": "uuid-4fb18c30",
  "sources": [
    {
      "source": "phishunt",
      "sourceRef": "uuid-4fb18c30",
      "confidence": 0.95,
      "lastSeen": "ISODate('2026-11-10T09:00:00.000Z')"
    },
    {
      "source": "phishing_database",
      "sourceRef": "phishing-domains-ACTIVE.txt",
      "confidence": 0.60,
      "lastSeen": "ISODate('2026-11-10T11:30:00.000Z')"
    },
    {
      "source": "tweetfeed",
      "sourceRef": "https://x.com/researcher/status/19823",
      "confidence": 0.50,
      "lastSeen": "ISODate('2026-11-10T12:15:00.000Z')"
    }
  ],
  "verified": true,
  "verificationStatus": "VERIFIED",
  "confidence": 0.95,
  "firstSeen": "ISODate('2026-11-10T07:57:47.000Z')",
  "lastSeen": "ISODate('2026-11-10T12:15:00.000Z')",
  "createdAt": "ISODate('2026-11-10T09:00:00.000Z')",
  "updatedAt": "ISODate('2026-11-10T12:15:00.000Z')"
}
```

---

## 3. Provenance Merging Algorithm

When an incoming indicator candidate matches an existing document by unique `{ type, key }`:

1. **Timestamp Update:**
   - Document `lastSeen` and `updatedAt` are updated to `new Date()`.
2. **Confidence Maximization:**
   - Overall document `confidence` becomes `Math.max(existing.confidence, candidate.confidence)`.
3. **Array Mutation:**
   - If the incoming source slug already exists in `existing.sources`:
     - Its `lastSeen` is bumped to `now`.
     - Its `confidence` is updated to `Math.max(existingSource.confidence, candidate.confidence)`.
     - Its `sourceRef` is updated if new reference details are supplied.
   - If the incoming source slug is new:
     - A new provenance entry is appended to `sources`.
4. **Tag Union:**
   - Tags are merged via `Array.from(new Set([...existing.tags, ...candidate.tags]))`.

---

## 4. Operational Value

- **Multi-Source Corroboration:** Analysts can see at a glance if a phishing domain was independently flagged by both commercial security vendors and open-source OSINT researchers.
- **Traceability:** If a provider reports a false positive, the exact upstream reference ID (`sourceRef`) allows instant verification and triage without affecting evidence from other sources.

