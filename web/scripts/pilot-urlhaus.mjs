#!/usr/bin/env node
/**
 * ScamShield AI - Controlled Live URLhaus Pilot Ingestion Script
 * 
 * Standalone pilot runner for Day 3.5 live intelligence ingestion.
 * Enforces a strict hard maximum of 25 records.
 * Explicitly invoked only; NEVER run automatically during server startup.
 */

import { connectMongo, closeMongo, isMongoConnected } from '../db/mongo.mjs';
import { UrlhausAdapter, MAX_PILOT_LIMIT } from '../services/adapters/urlhaus.adapter.mjs';
import { runIngestionBatch } from '../services/ingestion.service.mjs';

async function main() {
  console.log('========================================================');
  console.log(' ScamShield AI - URLhaus Threat Intelligence Pilot');
  console.log(` Batch Ceiling: Hard maximum of ${MAX_PILOT_LIMIT} records`);
  console.log('========================================================\n');

  // 1. Verify MongoDB connectivity
  console.log('[1/4] Verifying MongoDB database connectivity...');
  const uri = process.env.MONGODB_URI;
  if (!uri) {
    console.error('ERROR: MONGODB_URI environment variable is not configured.');
    console.error('Ingestion aborted: Cannot proceed without a database connection.');
    process.exit(1);
  }

  const db = await connectMongo();
  if (!db || !isMongoConnected()) {
    console.error('ERROR: Failed to establish connection to MongoDB.');
    console.error('Ingestion aborted: Database is offline.');
    process.exit(1);
  }
  console.log(`[1/4] Connected to database: "${db.databaseName}"\n`);

  // 2. Fetch candidates from URLhaus recent feed with strict 25 limit
  console.log(`[2/4] Fetching URLhaus live feed (enforcing ${MAX_PILOT_LIMIT} record limit)...`);
  const adapter = new UrlhausAdapter();
  let candidates;
  try {
    candidates = await adapter.fetchLive(MAX_PILOT_LIMIT);
    console.log(`[2/4] Live fetch successful: ${candidates.length} validated candidate indicators parsed.`);
    console.log(`      (Safeguard 8: In-memory URL parsing only; no target URLs visited)\n`);
  } catch (err) {
    console.error(`ERROR: Live fetch failed: ${err.message}`);
    await closeMongo();
    process.exit(1);
  }

  // 3. Execute batch ingestion with deduplication and provenance tracking
  console.log('[3/4] Ingesting candidates into threat_records with deduplication & provenance...');
  let logSummary;
  try {
    logSummary = await runIngestionBatch(adapter, candidates, {
      customDb: db,
      isCommercialProduction: true
    });
  } catch (err) {
    console.error(`ERROR: Batch execution failed: ${err.message}`);
    await closeMongo();
    process.exit(1);
  }

  // 4. Output structured CLI summary
  console.log('\n[4/4] Ingestion Batch Execution Complete:');
  console.log('========================================================');
  console.log(` Batch ID:          ${logSummary.batchId}`);
  console.log(` Source ID:         ${logSummary.sourceId}`);
  console.log(` Overall Status:    ${logSummary.status}`);
  console.log(` Execution Time:    ${logSummary.durationMs}ms`);
  console.log(` Fetched Count:     ${logSummary.fetchedCount}`);
  console.log(` Inserted (New):    ${logSummary.insertedCount}`);
  console.log(` Updated (Seen):    ${logSummary.updatedCount}`);
  console.log(` Skipped Records:   ${logSummary.skippedCount}`);
  console.log(` Errors Encountered:${logSummary.errorCount}`);
  console.log('========================================================');

  if (logSummary.errors && logSummary.errors.length > 0) {
    console.log('\nAudit Errors (Sanitized):');
    logSummary.errors.forEach((e, idx) => {
      console.log(`  ${idx + 1}. [${e.code}] ${e.message} (Key sample: ${e.sample || 'N/A'})`);
    });
  }

  console.log('\nClosing MongoDB connection cleanly...');
  await closeMongo();
  console.log('Pilot script complete.');
}

// Ensure execution only when invoked directly from CLI
if (process.argv[1] && process.argv[1].endsWith('pilot-urlhaus.mjs')) {
  main().catch(async (err) => {
    console.error('Unhandled fatal error in pilot execution:', err.message);
    try { await closeMongo(); } catch {}
    process.exit(1);
  });
}

