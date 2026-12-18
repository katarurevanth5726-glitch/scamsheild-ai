/**
 * ScamShield AI - Distributed Lock Service
 * 
 * Guarantees single-worker execution across multiple Render instances and restarts:
 * 1. Atomic acquisition via MongoDB findOneAndUpdate with upsert and conditional state.
 * 2. Automatic lock expiration (TTL) preventing indefinite deadlocks on container crash.
 * 3. Safe lock renewal (heartbeat) during active long-running ingestion batches.
 * 4. Stale lock recovery when previous workers terminate unexpectedly.
 * 5. Safe in-memory fallback when MongoDB is unconfigured or offline.
 * 
 * Prevents duplicate concurrent ingestion jobs for the same threat intelligence feed.
 */

import crypto from 'node:crypto';
import { getIngestionLocksCollection } from '../db/mongo.mjs';

export const DEFAULT_LOCK_TTL_MS = 5 * 60 * 1000; // 5 minutes
export const DEFAULT_HEARTBEAT_INTERVAL_MS = 30 * 1000; // 30 seconds

// In-memory fallback lock table for local/offline operation
const inMemoryLocks = new Map();

/**
 * Generates a unique worker instance identifier.
 * @returns {string}
 */
export function generateInstanceId() {
  const host = process.env.RENDER_INSTANCE_ID || process.env.HOSTNAME || 'worker';
  return `${host}_${process.pid}_${crypto.randomBytes(4).toString('hex')}`;
}

/**
 * Standard instance ID for the current Node.js process.
 */
export const CURRENT_INSTANCE_ID = generateInstanceId();

/**
 * Attempts to acquire a distributed lock for a specific key (e.g. sourceId).
 * 
 * @param {string} lockKey - Identifier (e.g., 'feed:phishunt')
 * @param {Object} [options]
 * @param {string} [options.instanceId] - Identifier of the acquiring worker
 * @param {number} [options.ttlMs=300000] - Lock duration in milliseconds
 * @param {import('mongodb').Db} [options.customDb] - Optional custom DB
 * @returns {Promise<{
 *   acquired: boolean,
 *   lockKey: string,
 *   instanceId: string,
 *   expiresAt?: Date,
 *   lockedAt?: Date,
 *   reason?: string
 * }>}
 */
export async function acquireLock(lockKey, options = {}) {
  const key = String(lockKey || '').trim().toLowerCase();
  if (!key) {
    return { acquired: false, lockKey: '', instanceId: '', reason: 'Lock key is required.' };
  }

  const instanceId = options.instanceId || CURRENT_INSTANCE_ID;
  const ttlMs = Math.max(1, Number(options.ttlMs) || DEFAULT_LOCK_TTL_MS);
  const now = new Date();
  const expiresAt = new Date(now.getTime() + ttlMs);

  const collection = getIngestionLocksCollection(options.customDb);

  // Fallback to in-memory lock if MongoDB collection is not available
  if (!collection) {
    const existing = inMemoryLocks.get(key);
    if (!existing || !existing.locked || existing.expiresAt < now || existing.lockedBy === instanceId) {
      inMemoryLocks.set(key, {
        lockKey: key,
        locked: true,
        lockedBy: instanceId,
        lockedAt: now,
        expiresAt,
        heartbeatAt: now
      });
      return { acquired: true, lockKey: key, instanceId, lockedAt: now, expiresAt };
    }
    return {
      acquired: false,
      lockKey: key,
      instanceId,
      reason: `Lock held by worker ${existing.lockedBy} until ${existing.expiresAt.toISOString()}`
    };
  }

  try {
    // Atomic acquisition:
    // Lock is available if:
    // 1. locked is false, OR
    // 2. lock has expired (expiresAt < now), OR
    // 3. lock is already held by this exact instanceId
    const filter = {
      lockKey: key,
      $or: [
        { locked: false },
        { expiresAt: { $lt: now } },
        { lockedBy: instanceId }
      ]
    };

    const update = {
      $set: {
        lockKey: key,
        locked: true,
        lockedBy: instanceId,
        lockedAt: now,
        expiresAt,
        heartbeatAt: now
      }
    };

    const result = await collection.findOneAndUpdate(
      filter,
      update,
      {
        upsert: true,
        returnDocument: 'after'
      }
    );

    const doc = result && (result.value || result);
    if (doc && doc.locked && doc.lockedBy === instanceId) {
      return {
        acquired: true,
        lockKey: key,
        instanceId,
        lockedAt: doc.lockedAt || now,
        expiresAt: doc.expiresAt || expiresAt
      };
    }

    return {
      acquired: false,
      lockKey: key,
      instanceId,
      reason: 'Lock is currently held by another worker.'
    };
  } catch (err) {
    // Duplicate key on upsert race condition indicates another worker won the lock
    if (err.code === 11000) {
      return {
        acquired: false,
        lockKey: key,
        instanceId,
        reason: 'Concurrent worker acquired lock during race condition.'
      };
    }
    // Fail safe
    return {
      acquired: false,
      lockKey: key,
      instanceId,
      reason: `Database lock acquisition error: ${err.message}`
    };
  }
}

/**
 * Renews (heartbeats) an active distributed lock held by an instance.
 * 
 * @param {string} lockKey
 * @param {Object} [options]
 * @param {string} [options.instanceId]
 * @param {number} [options.ttlMs=300000]
 * @param {import('mongodb').Db} [options.customDb]
 * @returns {Promise<{ renewed: boolean, expiresAt?: Date, reason?: string }>}
 */
export async function renewLock(lockKey, options = {}) {
  const key = String(lockKey || '').trim().toLowerCase();
  const instanceId = options.instanceId || CURRENT_INSTANCE_ID;
  const ttlMs = Math.max(1, Number(options.ttlMs) || DEFAULT_LOCK_TTL_MS);
  const now = new Date();
  const expiresAt = new Date(now.getTime() + ttlMs);

  const collection = getIngestionLocksCollection(options.customDb);
  if (!collection) {
    const existing = inMemoryLocks.get(key);
    if (existing && existing.locked && existing.lockedBy === instanceId) {
      existing.expiresAt = expiresAt;
      existing.heartbeatAt = now;
      return { renewed: true, expiresAt };
    }
    return { renewed: false, reason: 'In-memory lock not found or not held by instance.' };
  }

  try {
    const res = await collection.updateOne(
      { lockKey: key, lockedBy: instanceId, locked: true },
      { $set: { expiresAt, heartbeatAt: now } }
    );

    if (res.modifiedCount > 0 || res.matchedCount > 0) {
      return { renewed: true, expiresAt };
    }
    return { renewed: false, reason: 'Lock not owned by this instance or already released.' };
  } catch (err) {
    return { renewed: false, reason: err.message };
  }
}

/**
 * Releases a distributed lock held by an instance.
 * 
 * @param {string} lockKey
 * @param {Object} [options]
 * @param {string} [options.instanceId]
 * @param {boolean} [options.force=false] - If true, releases regardless of lockedBy
 * @param {import('mongodb').Db} [options.customDb]
 * @returns {Promise<{ released: boolean, reason?: string }>}
 */
export async function releaseLock(lockKey, options = {}) {
  const key = String(lockKey || '').trim().toLowerCase();
  const instanceId = options.instanceId || CURRENT_INSTANCE_ID;
  const force = Boolean(options.force);
  const now = new Date();

  const collection = getIngestionLocksCollection(options.customDb);
  if (!collection) {
    const existing = inMemoryLocks.get(key);
    if (existing && (existing.lockedBy === instanceId || force)) {
      inMemoryLocks.delete(key);
      return { released: true };
    }
    return { released: false, reason: 'Lock not owned by instance.' };
  }

  try {
    const filter = force ? { lockKey: key } : { lockKey: key, lockedBy: instanceId };
    const res = await collection.updateOne(
      filter,
      {
        $set: {
          locked: false,
          releasedAt: now,
          expiresAt: now
        }
      }
    );

    return { released: res.matchedCount > 0 };
  } catch (err) {
    return { released: false, reason: err.message };
  }
}

/**
 * Retrieves the current status of a lock.
 * 
 * @param {string} lockKey
 * @param {import('mongodb').Db} [customDb]
 * @returns {Promise<Record<string, any> | null>}
 */
export async function getLockStatus(lockKey, customDb) {
  const key = String(lockKey || '').trim().toLowerCase();
  const collection = getIngestionLocksCollection(customDb);
  if (!collection) {
    return inMemoryLocks.get(key) || null;
  }
  try {
    return await collection.findOne({ lockKey: key });
  } catch {
    return null;
  }
}

/**
 * Lists all active or expired lock records in the database.
 * @param {import('mongodb').Db} [customDb]
 * @returns {Promise<Array<Record<string, any>>>}
 */
export async function listAllLocks(customDb) {
  const collection = getIngestionLocksCollection(customDb);
  if (!collection) {
    return Array.from(inMemoryLocks.values());
  }
  try {
    return await collection.find({}).toArray();
  } catch {
    return [];
  }
}

/**
 * Higher-order utility to execute a critical task with an active distributed lock and automatic heartbeats.
 * 
 * @param {string} lockKey
 * @param {Function} taskFn - Async function to run under the lock
 * @param {Object} [options]
 * @param {number} [options.ttlMs=300000]
 * @param {number} [options.heartbeatIntervalMs=30000]
 * @param {import('mongodb').Db} [options.customDb]
 * @returns {Promise<{ executed: boolean, result?: any, error?: Error, lockInfo?: any }>}
 */
export async function withDistributedLock(lockKey, taskFn, options = {}) {
  const instanceId = options.instanceId || CURRENT_INSTANCE_ID;
  const ttlMs = options.ttlMs || DEFAULT_LOCK_TTL_MS;
  const heartbeatMs = options.heartbeatIntervalMs || DEFAULT_HEARTBEAT_INTERVAL_MS;

  const lock = await acquireLock(lockKey, {
    instanceId,
    ttlMs,
    customDb: options.customDb
  });

  if (!lock.acquired) {
    return {
      executed: false,
      lockInfo: lock,
      error: new Error(`Could not acquire distributed lock for "${lockKey}": ${lock.reason}`)
    };
  }

  // Periodic heartbeat during task execution
  let heartbeatTimer = null;
  heartbeatTimer = setInterval(async () => {
    try {
      await renewLock(lockKey, { instanceId, ttlMs, customDb: options.customDb });
    } catch {
      // Ignored
    }
  }, heartbeatMs);

  try {
    const result = await taskFn();
    return {
      executed: true,
      result,
      lockInfo: lock
    };
  } catch (err) {
    return {
      executed: true,
      error: err,
      lockInfo: lock
    };
  } finally {
    if (heartbeatTimer) clearInterval(heartbeatTimer);
    try {
      await releaseLock(lockKey, { instanceId, customDb: options.customDb });
    } catch {
      // Ignored
    }
  }
}
