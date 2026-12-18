/**
 * ScamShield AI - MongoDB Connection Management
 * Fail-open connection pool with fast timeouts and graceful offline degradation.
 */

import { MongoClient } from 'mongodb';

let client = null;
let db = null;
let isConnected = false;
let connectionPromise = null;
let lastConnectionError = null;
let lastConnectionFailureAt = 0;

const DEFAULT_TIMEOUT_MS = 2500;
const DEFAULT_RECONNECT_COOLDOWN_MS = 15_000;

/**
 * Sanitizes MongoDB error messages and strings to prevent leaking credentials or connection strings.
 * @param {any} err
 * @returns {string}
 */
export function sanitizeMongoErrorMessage(err) {
  if (!err) return 'Unknown database error';
  const raw = typeof err === 'string' ? err : (err.message || String(err));
  return raw
    .replace(/mongodb(\+srv)?:\/\/[^\s\/]+@/gi, (match, srv) => `mongodb${srv || ''}://***:***@`)
    .replace(/(password|pwd|auth)=[^&\s]+/gi, '$1=***');
}

/**
 * Returns the sanitized message of the latest connection or ping failure.
 * @returns {string | null}
 */
export function getLastMongoError() {
  return lastConnectionError;
}

/**
 * Returns current MongoDB connectivity status.
 * @returns {boolean}
 */
export function isMongoConnected() {
  return isConnected && !!db;
}

/**
 * Performs an active ping to verify live database responsiveness.
 * Accurately updates internal connectivity state based on live command result.
 * Designed to FAIL OPEN: never throws, returns false if offline.
 * 
 * @param {import('mongodb').Db} [targetDb]
 * @param {{ waitForConnect?: boolean }} [options]
 * @returns {Promise<boolean>}
 */
export async function pingMongo(targetDb, options = {}) {
  const { waitForConnect = true } = options;
  let activeDb = targetDb || db;

  if (!activeDb) {
    if (process.env.MONGODB_URI) {
      if (!waitForConnect) {
        if (!connectionPromise) {
          connectMongo().catch(() => {});
        }
        isConnected = false;
        return false;
      }
      try {
        activeDb = await connectMongo();
      } catch (connErr) {
        lastConnectionError = sanitizeMongoErrorMessage(connErr);
        isConnected = false;
        return false;
      }
    }
    if (!activeDb) {
      isConnected = false;
      return false;
    }
  }

  try {
    await activeDb.command({ ping: 1 }, { maxTimeMS: 1500 });
    if (targetDb && !db) {
      db = targetDb;
    }
    isConnected = true;
    lastConnectionError = null;
    return true;
  } catch (err) {
    isConnected = false;
    lastConnectionError = sanitizeMongoErrorMessage(err);
    return false;
  }
}

/**
 * Returns the active MongoDB Db instance or null if unavailable.
 * @returns {import('mongodb').Db | null}
 */
export function getDb() {
  return isConnected ? db : null;
}

/**
 * Returns the threat_records collection or null if offline.
 * @param {import('mongodb').Db} [targetDb]
 * @returns {import('mongodb').Collection | null}
 */
export function getThreatCollection(targetDb) {
  const activeDb = targetDb || getDb();
  return activeDb ? activeDb.collection('threat_records') : null;
}

/**
 * Returns the training_examples collection or null if offline.
 * @param {import('mongodb').Db} [targetDb]
 * @returns {import('mongodb').Collection | null}
 */
export function getTrainingExamplesCollection(targetDb) {
  const activeDb = targetDb || getDb();
  return activeDb ? activeDb.collection('training_examples') : null;
}

/**
 * Returns the community_reports collection or null if offline.
 * @param {import('mongodb').Db} [targetDb]
 * @returns {import('mongodb').Collection | null}
 */
export function getCommunityReportsCollection(targetDb) {
  const activeDb = targetDb || getDb();
  return activeDb ? activeDb.collection('community_reports') : null;
}

/**
 * Returns the feed_sources collection or null if offline.
 * @param {import('mongodb').Db} [targetDb]
 * @returns {import('mongodb').Collection | null}
 */
export function getFeedSourcesCollection(targetDb) {
  const activeDb = targetDb || getDb();
  return activeDb ? activeDb.collection('feed_sources') : null;
}

/**
 * Returns the ingestion_logs collection or null if offline.
 * @param {import('mongodb').Db} [targetDb]
 * @returns {import('mongodb').Collection | null}
 */
export function getIngestionLogsCollection(targetDb) {
  const activeDb = targetDb || getDb();
  return activeDb ? activeDb.collection('ingestion_logs') : null;
}

/**
 * Returns the network_ranges collection or null if offline.
 * @param {import('mongodb').Db} [targetDb]
 * @returns {import('mongodb').Collection | null}
 */
export function getNetworkRangesCollection(targetDb) {
  const activeDb = targetDb || getDb();
  return activeDb ? activeDb.collection('network_ranges') : null;
}

/**
 * Returns the ingestion_locks collection for distributed job synchronization, or null if offline.
 * @param {import('mongodb').Db} [targetDb]
 * @returns {import('mongodb').Collection | null}
 */
export function getIngestionLocksCollection(targetDb) {
  const activeDb = targetDb || getDb();
  return activeDb ? activeDb.collection('ingestion_locks') : null;
}

/**
 * Returns the false_positive_reports collection for tracking dispute workflows, or null if offline.
 * @param {import('mongodb').Db} [targetDb]
 * @returns {import('mongodb').Collection | null}
 */
export function getFalsePositiveReportsCollection(targetDb) {
  const activeDb = targetDb || getDb();
  return activeDb ? activeDb.collection('false_positive_reports') : null;
}

/**
 * Connects to MongoDB using process.env.MONGODB_URI or an explicit URI.
 * Designed to FAIL OPEN: never throws, returns null if connection fails.
 * 
 * @param {string} [customUri]
 * @param {Record<string, any>} [customOptions]
 * @returns {Promise<import('mongodb').Db | null>}
 */
export async function connectMongo(customUri, customOptions = {}) {
  const uri = customUri || process.env.MONGODB_URI;
  if (!uri) {
    isConnected = false;
    db = null;
    return null;
  }

  if (isConnected && db) {
    return db;
  }

  if (connectionPromise) {
    return connectionPromise;
  }

  const reconnectCooldownMs = Number(process.env.MONGODB_RECONNECT_COOLDOWN_MS) || DEFAULT_RECONNECT_COOLDOWN_MS;
  if (!customUri && !customOptions.forceReconnect && lastConnectionFailureAt > 0 && (Date.now() - lastConnectionFailureAt) < reconnectCooldownMs) {
    return null;
  }

  connectionPromise = (async () => {
    try {
      const dbName = process.env.MONGODB_DB_NAME || 'scamshield';
      const options = {
        serverSelectionTimeoutMS: customOptions.serverSelectionTimeoutMS || Number(process.env.MONGODB_TIMEOUT_MS) || DEFAULT_TIMEOUT_MS,
        connectTimeoutMS: customOptions.connectTimeoutMS || Number(process.env.MONGODB_TIMEOUT_MS) || DEFAULT_TIMEOUT_MS,
        maxPoolSize: 10,
        minPoolSize: 1,
        ...customOptions
      };

      client = new MongoClient(uri, options);
      await client.connect();

      db = client.db(dbName);
      isConnected = true;

      // Handle topology events
      client.on('close', () => {
        isConnected = false;
      });
      client.on('error', () => {
        isConnected = false;
      });

      // Ensure required indexes once connected
      await ensureThreatIndexes(db);

      if (process.env.NODE_ENV !== 'test') {
        console.log(`ScamShield MongoDB: connected to database "${dbName}"`);
      }

      lastConnectionError = null;
      lastConnectionFailureAt = 0;
      return db;
    } catch (err) {
      isConnected = false;
      db = null;
      lastConnectionFailureAt = Date.now();
      lastConnectionError = sanitizeMongoErrorMessage(err);
      if (client) {
        try { await client.close(); } catch {}
        client = null;
      }
      if (process.env.NODE_ENV !== 'test') {
        console.warn('ScamShield MongoDB offline (failing open to local/Gemini scanners):', lastConnectionError);
      }
      return null;
    } finally {
      connectionPromise = null;
    }
  })();

  return connectionPromise;
}

/**
 * Ensures indexes on threat_records and associated threat intelligence collections.
 * Applies Day 3 non-destructive safe expiry policy: TTL index applies ONLY to ephemeral unverified records.
 * 
 * @param {import('mongodb').Db} [targetDb]
 * @returns {Promise<boolean>}
 */
export async function ensureThreatIndexes(targetDb) {
  const target = targetDb || db;
  if (!target) return false;

  try {
    // 1. threat_records
    const threatCol = target.collection('threat_records');
    await threatCol.createIndex(
      { type: 1, key: 1 },
      { unique: true, name: 'idx_threat_type_key' }
    );
    await threatCol.createIndex(
      { status: 1 },
      { name: 'idx_threat_status' }
    );
    await threatCol.createIndex(
      { category: 1 },
      { name: 'idx_threat_category' }
    );
    await threatCol.createIndex(
      { createdAt: -1 },
      { name: 'idx_threat_created_at' }
    );
    await threatCol.createIndex(
      { lastSeen: -1 },
      { name: 'idx_threat_last_seen' }
    );
    await threatCol.createIndex(
      { sourceId: 1, lastSeen: -1 },
      { name: 'idx_threat_source_last_seen' }
    );
    // Non-destructive safe TTL: only purges explicitly flagged ephemeral unverified records
    await threatCol.createIndex(
      { expiresAt: 1 },
      {
        expireAfterSeconds: 0,
        partialFilterExpression: {
          expiresAt: { $type: 'date' },
          isEphemeral: true,
          verified: false
        },
        name: 'idx_threat_safe_ttl'
      }
    );

    // 2. training_examples
    const trainingCol = target.collection('training_examples');
    await trainingCol.createIndex(
      { exampleId: 1 },
      { unique: true, name: 'idx_training_example_id' }
    );
    await trainingCol.createIndex(
      { type: 1, label: 1 },
      { name: 'idx_training_type_label' }
    );
    await trainingCol.createIndex(
      { isSynthetic: 1 },
      { name: 'idx_training_synthetic' }
    );

    // 3. community_reports
    const reportsCol = target.collection('community_reports');
    await reportsCol.createIndex(
      { reportId: 1 },
      { unique: true, name: 'idx_community_report_id' }
    );
    await reportsCol.createIndex(
      { normalizedKey: 1 },
      { name: 'idx_community_normalized_key' }
    );
    await reportsCol.createIndex(
      { status: 1 },
      { name: 'idx_community_status' }
    );
    await reportsCol.createIndex(
      { source: 1 },
      { name: 'idx_community_source' }
    );

    // 4. feed_sources
    const sourcesCol = target.collection('feed_sources');
    await sourcesCol.createIndex(
      { sourceId: 1 },
      { unique: true, name: 'idx_feed_source_id' }
    );
    await sourcesCol.createIndex(
      { active: 1 },
      { name: 'idx_feed_source_active' }
    );

    // 5. ingestion_logs
    const logsCol = target.collection('ingestion_logs');
    await logsCol.createIndex(
      { batchId: 1 },
      { unique: true, name: 'idx_ingestion_batch_id' }
    );
    await logsCol.createIndex(
      { sourceId: 1, startedAt: -1 },
      { name: 'idx_ingestion_source_time' }
    );
    await logsCol.createIndex(
      { status: 1, startedAt: -1 },
      { name: 'idx_ingestion_status_time' }
    );
    await logsCol.createIndex(
      { startedAt: -1 },
      { name: 'idx_ingestion_time' }
    );

    // 6. network_ranges (Phase 4 Advanced CIDR & Malicious Network Intelligence)
    const networkCol = target.collection('network_ranges');
    await networkCol.createIndex(
      { cidr: 1 },
      { unique: true, name: 'idx_network_cidr' }
    );
    await networkCol.createIndex(
      { version: 1, startHex: 1, endHex: 1 },
      { name: 'idx_network_range_hex' }
    );
    await networkCol.createIndex(
      { sourceId: 1 },
      { name: 'idx_network_source' }
    );
    await networkCol.createIndex(
      { active: 1 },
      { name: 'idx_network_active' }
    );

    // 7. ingestion_locks (Phase 5 Distributed Job Coordination & Single Worker Safety)
    const locksCol = target.collection('ingestion_locks');
    await locksCol.createIndex(
      { lockKey: 1 },
      { unique: true, name: 'idx_lock_key' }
    );
    await locksCol.createIndex(
      { expiresAt: 1 },
      { expireAfterSeconds: 0, name: 'idx_lock_ttl' }
    );

    // 8. false_positive_reports (Phase 6 Quality & Dispute Management)
    const fpCol = target.collection('false_positive_reports');
    await fpCol.createIndex(
      { reportId: 1 },
      { unique: true, name: 'idx_fp_report_id' }
    );
    await fpCol.createIndex(
      { indicatorKey: 1 },
      { name: 'idx_fp_indicator_key' }
    );
    await fpCol.createIndex(
      { status: 1 },
      { name: 'idx_fp_status' }
    );
    await fpCol.createIndex(
      { createdAt: -1 },
      { name: 'idx_fp_created_at' }
    );

    return true;
  } catch (err) {
    if (process.env.NODE_ENV !== 'test') {
      console.warn('Warning: Could not create threat intelligence indexes:', err.message);
    }
    return false;
  }
}

/**
 * Disconnects and resets client state.
 * @returns {Promise<void>}
 */
export async function closeMongo() {
  isConnected = false;
  db = null;
  connectionPromise = null;
  lastConnectionFailureAt = 0;
  if (client) {
    try {
      await client.close();
    } catch {}
    client = null;
  }
}

/**
 * Diagnostic health metadata.
 * @returns {{ connected: boolean, uriConfigured: boolean, dbName: string | null }}
 */
export function getMongoHealth() {
  return {
    connected: isMongoConnected(),
    uriConfigured: !!(process.env.MONGODB_URI),
    dbName: isConnected && db ? db.databaseName : null,
    lastError: lastConnectionError
  };
}

