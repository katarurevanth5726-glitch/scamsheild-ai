/**
 * ScamShield AI - MongoDB Connection Management
 * Fail-open connection pool with fast timeouts and graceful offline degradation.
 */

import { MongoClient } from 'mongodb';

let client = null;
let db = null;
let isConnected = false;
let connectionPromise = null;

const DEFAULT_TIMEOUT_MS = 2500;

/**
 * Returns current MongoDB connectivity status.
 * @returns {boolean}
 */
export function isMongoConnected() {
  return isConnected && !!db;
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
 * @returns {import('mongodb').Collection | null}
 */
export function getThreatCollection() {
  const activeDb = getDb();
  return activeDb ? activeDb.collection('threat_records') : null;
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

      return db;
    } catch (err) {
      isConnected = false;
      db = null;
      if (client) {
        try { await client.close(); } catch {}
        client = null;
      }
      if (process.env.NODE_ENV !== 'test') {
        console.warn('ScamShield MongoDB offline (failing open to local/Gemini scanners):', err.message);
      }
      return null;
    } finally {
      connectionPromise = null;
    }
  })();

  return connectionPromise;
}

/**
 * Ensures indexes on the threat_records collection.
 * @param {import('mongodb').Db} [targetDb]
 * @returns {Promise<boolean>}
 */
export async function ensureThreatIndexes(targetDb) {
  const target = targetDb || db;
  if (!target) return false;

  try {
    const col = target.collection('threat_records');
    await col.createIndex(
      { type: 1, key: 1 },
      { unique: true, name: 'idx_threat_type_key' }
    );
    await col.createIndex(
      { status: 1 },
      { name: 'idx_threat_status' }
    );
    await col.createIndex(
      { category: 1 },
      { name: 'idx_threat_category' }
    );
    await col.createIndex(
      { createdAt: -1 },
      { name: 'idx_threat_created_at' }
    );
    return true;
  } catch (err) {
    if (process.env.NODE_ENV !== 'test') {
      console.warn('Warning: Could not create threat_records indexes:', err.message);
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
    dbName: isConnected && db ? db.databaseName : null
  };
}

