# SCAMSHIELD AI — DATABASE CAPACITY & STORAGE MANAGEMENT GUIDE

## 1. Storage Architecture & Tier Specifications

ScamShield AI utilizes MongoDB Atlas for primary intelligence storage. The baseline deployment is sized for the Atlas M0 Sandbox Tier with seamless scale-out capability to dedicated M10+ instances.

### Tier Specifications
- **Atlas Tier**: M0 Free Cluster
- **Maximum Storage Limit**: 512.00 MB
- **Storage Quota Enforcement**: Atlas halts writes if storage exceeds 512 MB; read operations remain functional.
- **Alert Thresholds**:
  - `WARNING`: Storage utilization reaches **80%** (409.60 MB)
  - `CRITICAL`: Storage utilization reaches **90%** (460.80 MB)

---

## 2. Collection Storage & Document Sizing Profiles

Empirical measurements from ScamShield AI database audits establish the following per-document storage profiles:

| Collection Name | Avg Doc Size | Primary Growth Driver | Est. Capacity (Docs @ 512MB) |
| :--- | :--- | :--- | :--- |
| `threat_indicators` | ~400 bytes | Daily feed ingestion & deduplication updates | ~1,280,000 documents |
| `feed_sources` | ~500 bytes | Static configuration (5-10 sources) | Constant (< 10 KB) |
| `feed_sync_history` | ~300 bytes | Automated ingestion sync logs (1 doc per feed run) | ~1,700,000 documents |
| `false_positive_disputes` | ~450 bytes | User-submitted dispute filings & admin resolutions | ~1,100,000 documents |
| `ip_reputation_indicators` | ~250 bytes | Network indicators & CIDR subnet blocks | ~2,000,000 documents |

---

## 3. Growth Modeling & Days-to-Capacity Projections

### 3.1. Standard Ingestion Model
- **Target Ingestion Velocity**: 250 normalized indicators per day across all active threat feeds.
- **Gross Data Accumulation**:
  $$\text{Daily Growth} \approx 250 \times 400\text{ bytes} + 24 \times 300\text{ bytes (sync logs)} \approx 107.2\text{ KB / day}$$
  $$\text{Monthly Growth} \approx 107.2\text{ KB} \times 30 \approx 3.22\text{ MB / month}$$
  $$\text{Annual Growth} \approx 38.6\text{ MB / year}$$

### 3.2. Runway Calculations
At 107.2 KB/day net growth:
- **Time to reach 80% (409.6 MB)**: $\approx 10.4$ years of continuous ingestion.
- **Time to reach 100% (512 MB)**: $\approx 13.0$ years.

Even in high-volume burst ingestion scenarios (1,000 records/day $\approx 400\text{ KB/day}$):
- **Annual Growth**: $\approx 146\text{ MB / year}$
- **Runway**: $\approx 3.5$ years before storage scaling is required.

---

## 4. Automated Capacity Monitoring

The capacity service (`web/services/capacity-management.service.mjs`) exposes programmatic capacity analytics via:

### API Endpoint: `GET /api/admin/analytics/capacity`
Response Payload:
```json
{
  "success": true,
  "storageLimitMb": 512,
  "usedStorageMb": 0.42,
  "freeStorageMb": 511.58,
  "percentUsed": 0.08,
  "estimatedDailyGrowthMb": 0.10,
  "daysToCapacity": 5115,
  "status": "HEALTHY",
  "warning": false,
  "timestamp": "2026-11-10T18:12:00.000Z"
}
```

---

## 5. Retention, Pruning & Lifecycle Management

To ensure unbounded growth does not degrade performance over time, ScamShield AI enforces the following automated retention policies (`web/services/lifecycle.service.mjs`):

1. **Feed Sync History TTL**:
   - Retain full operational logs for 90 days.
   - Older records can be pruned via batch deletion or configured via MongoDB TTL indexes on `startedAt`.
2. **Expired & Inactive Indicators**:
   - Indicators with confidence $< 25$ and inactive status for $> 180$ days are marked for archiving or purging.
3. **Dispute Records**:
   - Resolved false-positive disputes are maintained indefinitely for machine learning training and verification audits, but attachments/raw logs are truncated after 1 year.

---

## 6. Atlas Tier Scaling Path

When storage exceeds 400 MB or concurrent read operations exceed M0 connection limits:
1. **Tier Migration**: In MongoDB Atlas console, upgrade cluster from M0 to M10 (dedicated 10GB storage, 2GB RAM, automated daily backups, no connection throttling).
2. **Zero Downtime**: Atlas performs rolling replica set upgrades with zero application downtime or connection string changes.
3. **Connection Pooling**: Increase pool size from 10 to 50 in `web/db/mongo.mjs` using `maxPoolSize: 50`.

