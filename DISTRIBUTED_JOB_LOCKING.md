# SCAMSHIELD AI — DISTRIBUTED JOB LOCKING & CONCURRENCY CONTROL

**Service:** `web/services/distributed-lock.service.mjs`  
**Storage Target:** `ingestion_locks` collection in MongoDB Atlas  

---

## 1. Multi-Instance Concurrency Problem

When deployed on cloud platforms such as Render, multiple worker dynos or rolling deployments run simultaneously. Without distributed coordination:
1. Multiple instances attempt to download the same feed at the same time, violating upstream rate limits.
2. Concurrent write operations trigger duplicate key conflicts (`E11000`) and redundant database compute load.
3. In-memory locks (such as JavaScript `Map` or boolean flags) fail because memory is isolated between OS processes and containers.

---

## 2. MongoDB Atomic Distributed Locking

ScamShield AI implements a distributed locking algorithm built on MongoDB's atomic `findOneAndUpdate`:

```javascript
const filter = {
  lockKey: "feed:phishunt",
  $or: [
    { locked: false },                   // Lock is unheld
    { expiresAt: { $lt: now } },         // Lock expired (stale worker crashed)
    { lockedBy: instanceId }             // Re-entrant lock held by same worker
  ]
};

const update = {
  $set: {
    lockKey: "feed:phishunt",
    locked: true,
    lockedBy: instanceId,
    lockedAt: now,
    expiresAt: new Date(now.getTime() + ttlMs),
    heartbeatAt: now
  }
};

const result = await collection.findOneAndUpdate(filter, update, {
  upsert: true,
  returnDocument: "after"
});
```

---

## 3. Lock Lifecycle & Fail-Safe Mechanisms

1. **Automatic TTL Expiration**:
   - Default TTL: 5 minutes (300,000ms).
   - If a Render container is abruptly terminated, the lock automatically expires after 5 minutes.
   - An index on `{ expiresAt: 1 }` with `expireAfterSeconds: 0` purges expired lock records automatically.
2. **Heartbeat Lock Renewal**:
   - Long ingestion batches execute a background timer every 30 seconds that calls `renewLock()`, extending `expiresAt` by another 5 minutes.
3. **Guaranteed Release**:
   - Synchronizations are wrapped in `try ... finally` blocks. Upon completion or failure, `releaseLock()` sets `locked: false`.
4. **Stale Lock Recovery & Admin Controls**:
   - Admins can inspect locks via `GET /api/admin/locks` and force-release stuck locks via `POST /api/admin/unlock`.
5. **Offline Fallback**:
   - If MongoDB is unreachable, the service falls back to safe in-memory mutex semantics for isolated unit test runs.

