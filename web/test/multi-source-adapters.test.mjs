/**
 * ScamShield AI - Multi-Source Open Threat Intelligence Adapters Test Suite
 * 
 * Verifies Phase 3 public threat feed adapters:
 * 1. Phishunt (CC0 1.0)
 * 2. Phishing.Database (MIT)
 * 3. Spamhaus DROP (Attribution)
 * 4. TweetFeed (CC0 1.0)
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import { PhishuntAdapter, TRUSTED_PHISHUNT_HOSTS } from '../services/adapters/phishunt.adapter.mjs';
import { PhishingDatabaseAdapter } from '../services/adapters/phishing-database.adapter.mjs';
import { SpamhausDropAdapter } from '../services/adapters/spamhaus-drop.adapter.mjs';
import { TweetFeedAdapter } from '../services/adapters/tweetfeed.adapter.mjs';
import { validateThreatRecord } from '../db/threat.schema.mjs';
import { runIngestionBatch } from '../services/ingestion.service.mjs';

/* =========================================================================
   1. PHISHUNT ADAPTER TESTS
   ========================================================================= */

test('PhishuntAdapter: metadata, CC0 licensing, and trusted hosts validation', () => {
  const adapter = new PhishuntAdapter();
  assert.equal(adapter.sourceId, 'phishunt');
  assert.equal(adapter.licenseType, 'CC0-1.0');
  assert.equal(adapter.commercialAllowed, true);
  assert.equal(adapter.requiresApiKey, false);
  assert.doesNotThrow(() => adapter.checkLicensing(true));

  // Endpoint validation
  const validUrl = PhishuntAdapter.validateTrustedEndpoint('https://phishunt.io/feed.json');
  assert.equal(validUrl.hostname, 'phishunt.io');

  assert.throws(() => {
    PhishuntAdapter.validateTrustedEndpoint('http://phishunt.io/feed.json');
  }, /Untrusted Phishunt feed endpoint/);

  assert.throws(() => {
    PhishuntAdapter.validateTrustedEndpoint('https://malicious-phishunt-clone.com/feed.json');
  }, /Untrusted Phishunt feed endpoint/);
});

test('PhishuntAdapter: parses payload, classifies verified vs suspicious, and extracts timestamps', () => {
  const adapter = new PhishuntAdapter();
  const sampleData = [
    {
      url: 'https://kucoinspro.com/login',
      domain: 'kucoinspro.com',
      company: 'kucoin',
      date: '2026-11-10T09:06:44.903120+00:00',
      first_seen: '2026-11-10T07:57:47.510192+00:00',
      uuid: '4fb18c30-05c9-4f8c-8ddc-303eab4d3e55',
      ip: '188.114.97.3',
      country: 'United States',
      malicious_google: true,
      verdict: 'high',
      score: 85
    },
    {
      url: 'http://suspicious-test-site.xyz/path',
      domain: 'suspicious-test-site.xyz',
      company: 'unknown',
      date: '2026-11-10T08:00:00.000Z',
      first_seen: '2026-11-10T08:00:00.000Z',
      uuid: 'uuid-heuristic-001',
      malicious_google: false,
      malicious_phishtank: false,
      verdict: 'low',
      score: 20
    }
  ];

  const candidates = adapter.parse(sampleData);
  assert.equal(candidates.length, 2);

  // First candidate: confirmed via upstream engine & high verdict
  const verifiedRecord = candidates[0];
  assert.equal(verifiedRecord.type, 'URL');
  assert.equal(verifiedRecord.key, 'kucoinspro.com');
  assert.equal(verifiedRecord.verified, true);
  assert.equal(verifiedRecord.verificationStatus, 'VERIFIED');
  assert.equal(verifiedRecord.riskScore, 5);
  assert.equal(verifiedRecord.sourceId, 'phishunt');
  assert.ok(verifiedRecord.firstSeen instanceof Date);

  const val1 = validateThreatRecord(verifiedRecord);
  assert.equal(val1.valid, true, `Validation failed: ${val1.errors?.join(', ')}`);

  // Second candidate: low verdict heuristic -> strictly UNVERIFIED
  const unverifiedRecord = candidates[1];
  assert.equal(unverifiedRecord.verified, false);
  assert.equal(unverifiedRecord.verificationStatus, 'UNVERIFIED');
  assert.equal(unverifiedRecord.riskScore, 3);
  assert.equal(unverifiedRecord.isEphemeral, true);

  const val2 = validateThreatRecord(unverifiedRecord);
  assert.equal(val2.valid, true);
});

/* =========================================================================
   2. PHISHING.DATABASE ADAPTER TESTS
   ========================================================================= */

test('PhishingDatabaseAdapter: MIT license, attribution requirement, and line parsing', () => {
  const adapter = new PhishingDatabaseAdapter();
  assert.equal(adapter.sourceId, 'phishing_database');
  assert.equal(adapter.licenseType, 'MIT');
  assert.equal(adapter.commercialAllowed, true);
  assert.equal(adapter.attributionRequired, true);
  assert.ok(adapter.attributionText.includes('Mitchell Krog'));

  // Endpoint validation
  const validUrl = PhishingDatabaseAdapter.validateTrustedEndpoint('https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-domains-ACTIVE.txt');
  assert.equal(validUrl.hostname, 'raw.githubusercontent.com');

  assert.throws(() => {
    PhishingDatabaseAdapter.validateTrustedEndpoint('https://evil-server.org/phishing-domains.txt');
  }, /Untrusted Phishing.Database endpoint/);

  // Text Parsing
  const rawSample = `
# Comment line should be ignored
00000000000000000000000000000000000000000.xyz
100.25.1.9
http://malicious-bank-login.com/auth/verify.php
`;

  const candidates = adapter.parse(rawSample);
  assert.equal(candidates.length, 3);

  // Domain entry
  assert.equal(candidates[0].type, 'URL');
  assert.equal(candidates[0].key, '00000000000000000000000000000000000000000.xyz');
  assert.equal(candidates[0].category, 'PHISHING_DOMAIN');
  assert.equal(candidates[0].verified, false); // Safeguard: Open community list without detonation proofs is unverified
  assert.equal(candidates[0].verificationStatus, 'UNVERIFIED');
  assert.equal(validateThreatRecord(candidates[0]).valid, true);

  // IP entry
  assert.equal(candidates[1].type, 'URL');
  assert.equal(candidates[1].key, '100.25.1.9');
  assert.equal(candidates[1].category, 'MALICIOUS_IP');
  assert.equal(validateThreatRecord(candidates[1]).valid, true);

  // URL entry
  assert.equal(candidates[2].type, 'URL');
  assert.equal(candidates[2].key, 'malicious-bank-login.com');
  assert.equal(validateThreatRecord(candidates[2]).valid, true);
});

/* =========================================================================
   3. SPAMHAUS DROP ADAPTER TESTS
   ========================================================================= */

test('SpamhausDropAdapter: NDJSON parsing, SBL ID attribution, and verified status', () => {
  const adapter = new SpamhausDropAdapter();
  assert.equal(adapter.sourceId, 'spamhaus_drop');
  assert.equal(adapter.attributionRequired, true);
  assert.ok(adapter.attributionText.includes('Spamhaus'));

  const validEndpoint = SpamhausDropAdapter.validateTrustedEndpoint('https://www.spamhaus.org/drop/drop_v4.json');
  assert.equal(validEndpoint.hostname, 'www.spamhaus.org');

  const ndjsonSample = `
{"cidr":"1.10.16.0/20","sblid":"SBL256894","rir":"apnic"}
{"cidr":"2001:678:254::/48","sblid":"SBL697648","rir":"ripencc"}
`;

  const candidates = adapter.parse(ndjsonSample);
  assert.equal(candidates.length, 2);

  const ipv4Cidr = candidates[0];
  assert.equal(ipv4Cidr.type, 'URL');
  assert.equal(ipv4Cidr.key, '1.10.16.0/20');
  assert.equal(ipv4Cidr.category, 'MALICIOUS_CIDR');
  assert.equal(ipv4Cidr.sourceRef, 'SBL256894');
  assert.equal(ipv4Cidr.verified, false); // Safeguard: Unverified until scanner implements subnet expansion
  assert.equal(ipv4Cidr.verificationStatus, 'UNVERIFIED');
  assert.equal(ipv4Cidr.riskScore, 4);
  assert.equal(validateThreatRecord(ipv4Cidr).valid, true);

  const ipv6Cidr = candidates[1];
  assert.equal(ipv6Cidr.key, '2001:678:254::/48');
  assert.equal(ipv6Cidr.sourceRef, 'SBL697648');
  assert.equal(validateThreatRecord(ipv6Cidr).valid, true);
});

/* =========================================================================
   4. TWEETFEED ADAPTER TESTS
   ========================================================================= */

test('TweetFeedAdapter: CSV parsing, strict unverified status, and indicator types', () => {
  const adapter = new TweetFeedAdapter();
  assert.equal(adapter.sourceId, 'tweetfeed');
  assert.equal(adapter.licenseType, 'CC0-1.0');

  const csvSample = `
2026-11-10 00:24:44,naumovax,domain,bmwadvent.com,#phishing #scam,https://x.com/naumovax/status/1
2026-11-10 00:24:44,naumovax,url,http://malicious-download.com/setup.exe,#malware,https://x.com/naumovax/status/2
2026-11-10 01:04:44,researcher,ip,192.0.2.1,#phishing,https://x.com/researcher/status/3
`;

  const candidates = adapter.parse(csvSample);
  assert.equal(candidates.length, 3);

  // Domain candidate
  assert.equal(candidates[0].type, 'URL');
  assert.equal(candidates[0].key, 'bmwadvent.com');
  assert.equal(candidates[0].verified, false); // Safeguard: OSINT crowdsourced indicators are UNVERIFIED
  assert.equal(candidates[0].verificationStatus, 'UNVERIFIED');
  assert.equal(candidates[0].riskScore, 3);
  assert.equal(candidates[0].isEphemeral, true);
  assert.equal(validateThreatRecord(candidates[0]).valid, true);

  // Malware URL candidate
  assert.equal(candidates[1].category, 'MALWARE_DISTRIBUTION');
  assert.equal(candidates[1].key, 'malicious-download.com');
  assert.equal(validateThreatRecord(candidates[1]).valid, true);

  // IP candidate
  assert.equal(candidates[2].key, '192.0.2.1');
  assert.equal(candidates[2].category, 'MALICIOUS_IP');
  assert.equal(validateThreatRecord(candidates[2]).valid, true);
});

/* =========================================================================
   5. DRY RUN EXECUTION VIA INGESTION ORCHESTRATOR
   ========================================================================= */

test('Orchestrator: runIngestionBatch works in dryRun mode without database writes', async () => {
  const adapter = new PhishuntAdapter();
  const sample = [
    {
      url: 'https://test-dryrun-phish.com',
      domain: 'test-dryrun-phish.com',
      company: 'test',
      verdict: 'high',
      malicious_google: true
    }
  ];

  const log = await runIngestionBatch(adapter, sample, { dryRun: true });
  assert.equal(log.status, 'SUCCESS');
  assert.equal(log.fetchedCount, 1);
  assert.equal(log.insertedCount, 1);
  assert.equal(log.dryRun, true);
});

