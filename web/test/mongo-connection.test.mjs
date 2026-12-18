/**
 * ScamShield AI - MongoDB Connection & Health Check Test Suite
 * 
 * Verifies Phase 3.3 database connectivity handling:
 * 1. Fail-open connection handling when unconfigured.
 * 2. Active ping validation ({ ping: 1 }).
 * 3. Sanitized error reporting (redacts passwords and credentials).
 * 4. Diagnostics and health check metadata.
 * 5. Server /api/status live reflection of database ping.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import {
  connectMongo,
  closeMongo,
  isMongoConnected,
  pingMongo,
  getMongoHealth,
  getLastMongoError,
  sanitizeMongoErrorMessage
} from '../db/mongo.mjs';

test('Sanitize error message: redacts credentials from mongodb and mongodb+srv connection URIs', () => {
  const standardUriErr = 'MongoServerSelectionError: connection to mongodb://admin:SuperSecret123@cluster0.mongodb.net:27017/scamshield closed';
  const sanitized1 = sanitizeMongoErrorMessage(standardUriErr);
  assert.equal(sanitized1.includes('SuperSecret123'), false);
  assert.equal(sanitized1.includes('mongodb://***:***@cluster0.mongodb.net'), true);

  const srvUriErr = 'MongoServerError: bad auth : Authentication failed on mongodb+srv://app_user:p%40ssw%3Ard@scamshield.xyz.mongodb.net/scamshield';
  const sanitized2 = sanitizeMongoErrorMessage(srvUriErr);
  assert.equal(sanitized2.includes('p%40ssw%3Ard'), false);
  assert.equal(sanitized2.includes('mongodb+srv://***:***@scamshield.xyz.mongodb.net'), true);

  const queryParamErr = 'Invalid connection string: auth=MySecretKey&retry=true';
  const sanitized3 = sanitizeMongoErrorMessage(queryParamErr);
  assert.equal(sanitized3.includes('MySecretKey'), false);
  assert.equal(sanitized3.includes('auth=***'), true);
});

test('connectMongo: fails open when MONGODB_URI is unconfigured', async () => {
  await closeMongo();
  const originalUri = process.env.MONGODB_URI;
  delete process.env.MONGODB_URI;

  try {
    const db = await connectMongo();
    assert.equal(db, null);
    assert.equal(isMongoConnected(), false);

    const health = getMongoHealth();
    assert.equal(health.connected, false);
    assert.equal(health.uriConfigured, false);
    assert.equal(health.dbName, null);
  } finally {
    if (originalUri) process.env.MONGODB_URI = originalUri;
  }
});

test('pingMongo: returns false gracefully when database is offline', async () => {
  await closeMongo();
  const originalUri = process.env.MONGODB_URI;
  delete process.env.MONGODB_URI;

  try {
    const isOnline = await pingMongo();
    assert.equal(isOnline, false);
    assert.equal(isMongoConnected(), false);
  } finally {
    if (originalUri) process.env.MONGODB_URI = originalUri;
  }
});

test('pingMongo: accurately reflects successful live ping when targetDb responds', async () => {
  await closeMongo();

  const mockDb = {
    databaseName: 'scamshield',
    async command(cmd) {
      if (cmd.ping === 1) {
        return { ok: 1 };
      }
      throw new Error(`Unexpected command: ${JSON.stringify(cmd)}`);
    }
  };

  const isOnline = await pingMongo(mockDb);
  assert.equal(isOnline, true);
  assert.equal(isMongoConnected(), true);
  assert.equal(getLastMongoError(), null);

  const health = getMongoHealth();
  assert.equal(health.connected, true);
  assert.equal(health.dbName, 'scamshield');
});

test('pingMongo: updates isConnected to false and logs sanitized error when ping fails', async () => {
  const failingDb = {
    databaseName: 'scamshield',
    async command() {
      throw new Error('MongoNetworkTimeoutError: connection to mongodb://secretuser:secretpass@cluster.net timed out');
    }
  };

  const isOnline = await pingMongo(failingDb);
  assert.equal(isOnline, false);
  assert.equal(isMongoConnected(), false);

  const lastErr = getLastMongoError();
  assert.ok(lastErr, 'lastError should be populated');
  assert.equal(lastErr.includes('secretpass'), false);
  assert.equal(lastErr.includes('mongodb://***:***@cluster.net'), true);

  const health = getMongoHealth();
  assert.equal(health.connected, false);
  assert.ok(health.lastError);
});

test('pingMongo: non-blocking mode returns false immediately when disconnected even with MONGODB_URI set', async () => {
  await closeMongo();
  const originalUri = process.env.MONGODB_URI;
  const originalCooldown = process.env.MONGODB_RECONNECT_COOLDOWN_MS;
  process.env.MONGODB_URI = 'mongodb://127.0.0.1:27998/scamshield';
  process.env.MONGODB_RECONNECT_COOLDOWN_MS = '60000';

  try {
    const start = Date.now();
    const isOnline = await pingMongo(undefined, { waitForConnect: false });
    const elapsedMs = Date.now() - start;
    assert.equal(isOnline, false);
    assert.equal(isMongoConnected(), false);
    assert.ok(elapsedMs < 500, `Expected non-blocking health check (<500ms), got ${elapsedMs}ms`);
  } finally {
    await closeMongo();
    if (originalUri) process.env.MONGODB_URI = originalUri;
    else delete process.env.MONGODB_URI;
    if (originalCooldown) process.env.MONGODB_RECONNECT_COOLDOWN_MS = originalCooldown;
    else delete process.env.MONGODB_RECONNECT_COOLDOWN_MS;
  }
});

test('connectMongo: applies reconnect cooldown after failed attempt unless forceReconnect is set', async () => {
  await closeMongo();
  const originalUri = process.env.MONGODB_URI;
  const originalTimeout = process.env.MONGODB_TIMEOUT_MS;
  const originalCooldown = process.env.MONGODB_RECONNECT_COOLDOWN_MS;
  process.env.MONGODB_URI = 'mongodb://127.0.0.1:27998/scamshield';
  process.env.MONGODB_TIMEOUT_MS = '250';
  process.env.MONGODB_RECONNECT_COOLDOWN_MS = '60000';

  try {
    const first = await connectMongo();
    assert.equal(first, null);

    const start = Date.now();
    const second = await connectMongo();
    const elapsedMs = Date.now() - start;
    assert.equal(second, null);
    assert.ok(elapsedMs < 100, `Expected cooldown short-circuit (<100ms), got ${elapsedMs}ms`);
  } finally {
    await closeMongo();
    if (originalUri) process.env.MONGODB_URI = originalUri;
    else delete process.env.MONGODB_URI;
    if (originalTimeout) process.env.MONGODB_TIMEOUT_MS = originalTimeout;
    else delete process.env.MONGODB_TIMEOUT_MS;
    if (originalCooldown) process.env.MONGODB_RECONNECT_COOLDOWN_MS = originalCooldown;
    else delete process.env.MONGODB_RECONNECT_COOLDOWN_MS;
  }
});

