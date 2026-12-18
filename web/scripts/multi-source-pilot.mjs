#!/usr/bin/env node
/**
 * ScamShield AI - Multi-Source Open Threat Intelligence Controlled Import Script
 * 
 * Phase 3.2 Approved Specification:
 * - Sources: Phishunt (max 100), Phishing.Database (max 100, UNVERIFIED), TweetFeed (max 20, UNVERIFIED)
 * - Excluded: Spamhaus DROP (excluded until CIDR subnet matching is implemented)
 * - Maximum Batch Ceiling: 220 records
 * - Mode: Dry-run by default.
 * - Production Write: Requires explicit `--execute-production-write` flag.
 * - FAIL CLOSED: If `--execute-production-write` is supplied but MongoDB is disconnected,
 *   the script halts immediately with an error. Local fail-open fallback is strictly prohibited for writes.
 */

import { connectMongo, closeMongo, isMongoConnected, getThreatCollection } from '../db/mongo.mjs';
import { PhishuntAdapter, DEFAULT_PHISHUNT_FEED } from '../services/adapters/phishunt.adapter.mjs';
import { PhishingDatabaseAdapter, DEFAULT_PHISHING_DB_DOMAINS } from '../services/adapters/phishing-database.adapter.mjs';
import { TweetFeedAdapter, DEFAULT_TWEETFEED_TODAY } from '../services/adapters/tweetfeed.adapter.mjs';
import { UrlhausAdapter, TRUSTED_URLHAUS_ENDPOINT } from '../services/adapters/urlhaus.adapter.mjs';
import { ThreatFoxAdapter, DEFAULT_THREATFOX_ENDPOINT } from '../services/adapters/threatfox.adapter.mjs';
import { validateThreatRecord } from '../db/threat.schema.mjs';
import { runIngestionBatch } from '../services/ingestion.service.mjs';

export const APPROVED_SOURCE_LIMITS = Object.freeze({
  phishunt: 100,
  phishing_database: 100,
  tweetfeed: 20,
  urlhaus: 25,
  threatfox: 25
});

export const TOTAL_BATCH_CEILING = 270;

/**
 * Downloads a feed endpoint safely tracking HTTP status, download byte size, and duration.
 * @param {string} url
 * @param {Object} [options]
 * @returns {Promise<{ status: number, sizeBytes: number, data: string, durationMs: number }>}
 */
async function safeDownloadFeed(url, options = {}) {
  const timeoutMs = options.timeoutMs || 15000;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const start = Date.now();

  try {
    const res = await fetch(url, {
      method: 'GET',
      headers: {
        'User-Agent': 'ScamShield-AI-ThreatBot/1.0 (+https://scamsheild-ai-jhga.onrender.com)',
        'Accept': options.accept || '*/*'
      },
      signal: controller.signal
    });

    const status = res.status;
    if (!res.ok) {
      throw new Error(`HTTP Error ${status}: ${res.statusText}`);
    }

    const text = await res.text();
    const durationMs = Date.now() - start;
    const sizeBytes = Buffer.byteLength(text, 'utf8');

    return { status, sizeBytes, data: text, durationMs };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Audits or ingests an approved threat intelligence feed.
 * @param {import('../services/adapters/base.adapter.mjs').BaseFeedAdapter} adapter
 * @param {string} endpointUrl
 * @param {Object} [config]
 */
export async function processApprovedSource(adapter, endpointUrl, config = {}) {
  const isDryRun = config.isDryRun !== false;
  const maxLimit = APPROVED_SOURCE_LIMITS[adapter.sourceId] || 100;
  const limit = Math.min(maxLimit, Math.max(1, config.limit || maxLimit));
  const db = config.db || null;
  const threatCollection = db ? getThreatCollection(db) : null;

  const result = {
    sourceId: adapter.sourceId,
    sourceName: adapter.name,
    licenseType: adapter.licenseType,
    commercialAllowed: adapter.commercialAllowed,
    attributionRequired: adapter.attributionRequired,
    attributionText: adapter.attributionText,
    endpointUrl,
    httpStatus: null,
    downloadSizeBytes: 0,
    downloadDurationMs: 0,
    totalRecordsFetched: 0,
    recordsParsed: 0,
    validRecords: 0,
    verifiedCount: 0,
    unverifiedCount: 0,
    rejectedRecords: 0,
    rejectionReasons: [],
    duplicatesInBatch: 0,
    duplicatesInDb: 0,
    eligibleForInsertion: 0,
    eligibleForUpdate: 0,
    schemaValidationPass: false,
    sampleIndicators: [],
    writtenInserted: 0,
    writtenUpdated: 0,
    error: null
  };

  try {
    // 1. License Check
    adapter.checkLicensing(true);

    // 2. Safe Download
    const download = await safeDownloadFeed(endpointUrl);
    result.httpStatus = download.status;
    result.downloadSizeBytes = download.sizeBytes;
    result.downloadDurationMs = download.durationMs;

    // 3. Parse items
    let parsedRaw;
    if (adapter.feedType === 'API_JSON') {
      parsedRaw = JSON.parse(download.data);
    } else {
      parsedRaw = download.data;
    }

    const rawCandidates = adapter.parse(parsedRaw, { limit: limit * 2, sourceUrl: endpointUrl });
    result.totalRecordsFetched = rawCandidates.length;

    // 4. Validate schema and evaluate deduplication
    const seenBatchKeys = new Set();
    const validatedCandidates = [];

    for (const cand of rawCandidates) {
      if (validatedCandidates.length >= limit) break;

      result.recordsParsed++;
      const val = validateThreatRecord(cand);

      if (!val.valid) {
        result.rejectedRecords++;
        result.rejectionReasons.push(`[${cand.key || 'UNKNOWN'}] ${val.errors.join('; ')}`);
        continue;
      }

      if (seenBatchKeys.has(cand.key)) {
        result.duplicatesInBatch++;
        continue;
      }
      seenBatchKeys.add(cand.key);

      result.validRecords++;
      if (cand.verified) {
        result.verifiedCount++;
      } else {
        result.unverifiedCount++;
      }
      validatedCandidates.push(cand);
    }

    result.schemaValidationPass = result.validRecords > 0 && result.rejectedRecords === 0;

    // 5. Check against DB if live MongoDB connection exists
    for (const cand of validatedCandidates) {
      if (threatCollection) {
        const existing = await threatCollection.findOne({ type: cand.type, key: cand.key });
        if (existing) {
          result.duplicatesInDb++;
          result.eligibleForUpdate++;
        } else {
          result.eligibleForInsertion++;
        }
      } else {
        result.eligibleForInsertion++;
      }
    }

    result.sampleIndicators = validatedCandidates.slice(0, 3).map(c => ({
      type: c.type,
      key: c.key,
      category: c.category,
      verified: c.verified,
      riskScore: c.riskScore,
      sourceRef: c.sourceRef
    }));

    // 6. Execute batch write only if NOT dry-run
    if (!isDryRun && validatedCandidates.length > 0) {
      if (!db || !isMongoConnected()) {
        throw new Error('FAIL-CLOSED: Cannot execute production write without active MongoDB connection.');
      }

      const batchResult = await runIngestionBatch(adapter, validatedCandidates, {
        customDb: db,
        dryRun: false,
        isCommercialProduction: true
      });
      result.writtenInserted = batchResult.insertedCount;
      result.writtenUpdated = batchResult.updatedCount;
    }

  } catch (err) {
    result.error = err.message;
  }

  return result;
}

async function main() {
  const args = process.argv.slice(2);
  const isExecuteWrite = args.includes('--execute-production-write');
  const isDryRun = !isExecuteWrite;

  console.log('================================================================');
  console.log(' ScamShield AI — Phase 3.2 Controlled Open Threat Import');
  console.log(` Mode:    ${isDryRun ? 'DRY-RUN (READ-ONLY, ZERO WRITES)' : 'PRODUCTION WRITE (CONTROLLED)'}`);
  console.log(` Ceiling: Maximum ${TOTAL_BATCH_CEILING} records across 3 approved sources`);
  console.log('================================================================\n');

  // Verify DB connection
  let db = null;
  const uri = process.env.MONGODB_URI;

  if (isExecuteWrite && !uri) {
    console.error('FATAL ERROR: --execute-production-write specified but MONGODB_URI is not set.');
    console.error('FAIL-CLOSED: Production write aborted. Local fallback mode is prohibited for production import.');
    process.exit(1);
  }

  if (uri) {
    console.log('[DB] Connecting to MongoDB Atlas cluster...');
    db = await connectMongo();
    if (!db || !isMongoConnected()) {
      if (isExecuteWrite) {
        console.error('FATAL ERROR: Failed to connect to MongoDB Atlas cluster.');
        console.error('FAIL-CLOSED: Production write aborted. Database is offline.');
        process.exit(1);
      }
      console.warn('[DB] Warning: MongoDB Atlas connection failed; falling back to in-memory evaluation for dry run.');
    } else {
      console.log(`[DB] Connected successfully to database: "${db.databaseName}"\n`);
    }
  } else {
    console.log('[DB] MONGODB_URI not provided; executing in-memory dry-run evaluation.\n');
  }

  // Explicit approved sources allowlist (Spamhaus DROP is EXCLUDED)
  const approvedSources = [
    {
      sourceId: 'phishunt',
      name: 'Phishunt',
      adapter: new PhishuntAdapter(),
      endpoint: DEFAULT_PHISHUNT_FEED,
      limit: APPROVED_SOURCE_LIMITS.phishunt // 100
    },
    {
      sourceId: 'phishing_database',
      name: 'Phishing.Database',
      adapter: new PhishingDatabaseAdapter(),
      endpoint: DEFAULT_PHISHING_DB_DOMAINS,
      limit: APPROVED_SOURCE_LIMITS.phishing_database // 100
    },
    {
      sourceId: 'tweetfeed',
      name: 'TweetFeed',
      adapter: new TweetFeedAdapter(),
      endpoint: DEFAULT_TWEETFEED_TODAY,
      limit: APPROVED_SOURCE_LIMITS.tweetfeed // 20
    },
    {
      sourceId: 'urlhaus',
      name: 'URLhaus (abuse.ch)',
      adapter: new UrlhausAdapter(),
      endpoint: TRUSTED_URLHAUS_ENDPOINT,
      limit: APPROVED_SOURCE_LIMITS.urlhaus, // 25
      requiresEnv: 'URLHAUS_AUTH_KEY'
    },
    {
      sourceId: 'threatfox',
      name: 'ThreatFox (abuse.ch)',
      adapter: new ThreatFoxAdapter({ requireKeyStrict: false }),
      endpoint: DEFAULT_THREATFOX_ENDPOINT,
      limit: APPROVED_SOURCE_LIMITS.threatfox, // 25
      requiresEnv: 'THREATFOX_AUTH_KEY'
    }
  ];

  const summaryReports = [];

  for (const s of approvedSources) {
    console.log(`--- Processing Approved Source: ${s.name} (Max: ${s.limit}) ---`);
    console.log(`  Endpoint:    ${s.endpoint}`);
    console.log(`  License:     ${s.adapter.licenseType} (Commercial: ${s.adapter.commercialAllowed ? 'YES' : 'NO'})`);
    console.log(`  Attribution: ${s.adapter.attributionText || 'None required'}`);

    if (s.requiresEnv && !process.env[s.requiresEnv]) {
      console.log(`  [SKIP] Skipping live fetch: Missing required environment variable ${s.requiresEnv}.`);
      summaryReports.push({
        sourceName: s.name,
        licenseType: s.adapter.licenseType,
        httpStatus: 'AUTH_REQUIRED',
        downloadSizeBytes: 0,
        totalRecordsFetched: 0,
        validRecords: 0,
        duplicatesInBatch: 0,
        duplicatesInDb: 0,
        eligibleForInsertion: 0,
        schemaValidationPass: false,
        writtenInserted: 0,
        writtenUpdated: 0,
        error: `Requires ${s.requiresEnv}`
      });
      console.log('');
      continue;
    }

    const result = await processApprovedSource(s.adapter, s.endpoint, {
      isDryRun,
      limit: s.limit,
      db
    });

    summaryReports.push(result);

    if (result.error) {
      console.log(`  [FAIL] Error: ${result.error}\n`);
      if (isExecuteWrite) {
        console.error('FAIL-CLOSED: Halting import due to source error.');
        await closeMongo();
        process.exit(1);
      }
    } else {
      console.log(`  [OK] HTTP Status:       ${result.httpStatus} (${result.downloadDurationMs}ms, ${result.downloadSizeBytes} bytes)`);
      console.log(`       Records Fetched:   ${result.totalRecordsFetched}`);
      console.log(`       Valid Candidates:  ${result.validRecords} (Verified: ${result.verifiedCount}, Unverified: ${result.unverifiedCount})`);
      console.log(`       Batch Duplicates:  ${result.duplicatesInBatch}`);
      console.log(`       Live Atlas Dups:   ${result.duplicatesInDb}`);
      console.log(`       Eligible Inserts:  ${result.eligibleForInsertion}`);
      console.log(`       Schema Validation: ${result.schemaValidationPass ? 'PASSED (100%)' : 'WARNING/FAIL'}`);
      if (!isDryRun) {
        console.log(`       Inserted to DB:    ${result.writtenInserted}`);
        console.log(`       Updated in DB:     ${result.writtenUpdated}`);
      }
      console.log('');
    }
  }

  if (db) {
    await closeMongo();
  }

  const totalValid = summaryReports.reduce((acc, r) => acc + r.validRecords, 0);
  const totalInserts = summaryReports.reduce((acc, r) => acc + r.eligibleForInsertion, 0);
  const totalWritten = summaryReports.reduce((acc, r) => acc + r.writtenInserted, 0);

  console.log('================================================================');
  console.log(' CONTROLLED INGESTION BATCH SUMMARY');
  console.log('================================================================');
  console.table(summaryReports.map(r => ({
    Source: r.sourceName,
    License: r.licenseType,
    HTTP: r.httpStatus,
    Size_KB: (r.downloadSizeBytes / 1024).toFixed(1),
    Fetched: r.totalRecordsFetched,
    Valid: r.validRecords,
    Verified: r.verifiedCount || 0,
    Unverified: r.unverifiedCount || 0,
    Batch_Dups: r.duplicatesInBatch,
    Atlas_Dups: r.duplicatesInDb,
    Eligible_Insert: r.eligibleForInsertion,
    Schema_Pass: r.schemaValidationPass ? 'YES' : 'NO',
    Writes_Done: isExecuteWrite ? (r.writtenInserted + r.writtenUpdated) : 0
  })));

  console.log(`Total Candidates Validated: ${totalValid} / ${TOTAL_BATCH_CEILING}`);
  console.log(`Total Eligible for Insert:  ${totalInserts}`);
  console.log(`Total Records Written:      ${totalWritten}`);
  console.log('================================================================\n');

  return summaryReports;
}

if (process.argv[1] && process.argv[1].endsWith('multi-source-pilot.mjs')) {
  main().catch(async (err) => {
    console.error('Fatal unhandled error:', err.message);
    try { await closeMongo(); } catch {}
    process.exit(1);
  });
}
