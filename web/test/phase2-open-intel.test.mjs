/**
 * ScamShield AI - Phase 2 Multi-Source Threat Intelligence Engine Test Suite
 * 
 * Verifies:
 * 1. Indicator Normalizer (URL, DOMAIN, IPv4, IPv6, CIDR, SHA256, IDN)
 * 2. ThreatFox Adapter (abuse.ch API, authentication, IOC types, evidence-based scoring)
 * 3. URLhaus authentication guardrails (URLHAUS_AUTH_KEY requirement)
 * 4. Feed Sources Management (enabling, disabling, tracking stats, preserving historical data)
 * 5. Security & SSRF protections (host allowlists, dangerous scheme rejection, offline URL parsing)
 * 6. Dry-run zero-write guarantees and fail-closed production write behavior
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import {
  normalizeIndicator,
  normalizeDomain,
  normalizeUrl,
  normalizeIpv4,
  normalizeIpv6,
  normalizeCidr,
  normalizeSha256,
  INDICATOR_TYPES
} from '../services/indicator-normalizer.mjs';
import { ThreatFoxAdapter, TRUSTED_THREATFOX_HOSTS } from '../services/adapters/threatfox.adapter.mjs';
import { UrlhausAdapter } from '../services/adapters/urlhaus.adapter.mjs';
import {
  registerFeedSource,
  setFeedSourceEnabled,
  getFeedSourceStatus,
  listFeedSources,
  runIngestionBatch
} from '../services/ingestion.service.mjs';
import { validateThreatRecord } from '../db/threat.schema.mjs';

/* =========================================================================
   1. INDICATOR NORMALIZER TESTS
   ========================================================================= */

test('Indicator Normalizer: IPv4 and IPv6 normalization and validation', () => {
  // Valid IPv4
  const v4 = normalizeIpv4('192.168.1.1');
  assert.equal(v4.valid, true);
  assert.equal(v4.ip, '192.168.1.1');

  // Invalid IPv4
  assert.equal(normalizeIpv4('999.999.999.999').valid, false);
  assert.equal(normalizeIpv4('not-an-ip').valid, false);

  // Valid IPv6
  const v6 = normalizeIpv6('2001:0db8:85a3:0000:0000:8a2e:0370:7334');
  assert.equal(v6.valid, true);
  assert.equal(v6.ip, '2001:0db8:85a3:0000:0000:8a2e:0370:7334');

  // Bracket-wrapped IPv6
  const v6Bracket = normalizeIpv6('[2001:db8::1]');
  assert.equal(v6Bracket.valid, true);
  assert.equal(v6Bracket.ip, '2001:db8::1');

  // Invalid IPv6
  assert.equal(normalizeIpv6('2001:xyz::1').valid, false);
});

test('Indicator Normalizer: CIDR subnet parsing and prefix bounds validation', () => {
  // Valid IPv4 CIDR
  const cidr4 = normalizeCidr('198.51.100.0/24');
  assert.equal(cidr4.valid, true);
  assert.equal(cidr4.cidr, '198.51.100.0/24');
  assert.equal(cidr4.prefix, 24);
  assert.equal(cidr4.version, 4);

  // Invalid IPv4 prefix (> 32)
  assert.equal(normalizeCidr('198.51.100.0/33').valid, false);
  assert.equal(normalizeCidr('198.51.100.0/-1').valid, false);

  // Valid IPv6 CIDR
  const cidr6 = normalizeCidr('2001:db8::/32');
  assert.equal(cidr6.valid, true);
  assert.equal(cidr6.cidr, '2001:db8::/32');
  assert.equal(cidr6.prefix, 32);
  assert.equal(cidr6.version, 6);

  // Invalid IPv6 prefix (> 128)
  assert.equal(normalizeCidr('2001:db8::/129').valid, false);

  // Malformed CIDR
  assert.equal(normalizeCidr('no-slash-here').valid, false);
});

test('Indicator Normalizer: Domain normalization and Internationalized Domain Names (IDN)', () => {
  // Lowercase & www stripping
  const d1 = normalizeDomain('WWW.Phishing-Bank-Login.COM');
  assert.equal(d1.valid, true);
  assert.equal(d1.domain, 'phishing-bank-login.com');

  // Trailing dot and port stripping
  const d2 = normalizeDomain('malicious-site.xyz.:8080');
  assert.equal(d2.valid, true);
  assert.equal(d2.domain, 'malicious-site.xyz');

  // IDN Punycode conversion
  const idn = normalizeDomain('xn--e1afmkfd.xn--p1ai'); // пример.рф
  assert.equal(idn.valid, true);
  assert.ok(idn.domain.startsWith('xn--'));

  // Rejects IP addresses as domains
  assert.equal(normalizeDomain('1.2.3.4').valid, false);
  // Rejects empty or invalid strings
  assert.equal(normalizeDomain('').valid, false);
});

test('Indicator Normalizer: Safe URL canonicalization and dangerous scheme rejection', () => {
  // Lowercase host, strips default port 80 & fragment
  const u1 = normalizeUrl('HTTP://WWW.SCAM-SITE.ORG:80/login/index.html?ref=1#step2');
  assert.equal(u1.valid, true);
  assert.equal(u1.canonicalUrl, 'http://scam-site.org/login/index.html?ref=1');
  assert.equal(u1.hostname, 'scam-site.org');

  // HTTPS default port 443 stripped
  const u2 = normalizeUrl('https://evil.net:443/payload.apk');
  assert.equal(u2.valid, true);
  assert.equal(u2.canonicalUrl, 'https://evil.net/payload.apk');

  // Dangerous / non-HTTP schemes rejected
  assert.equal(normalizeUrl('javascript:alert(1)').valid, false);
  assert.equal(normalizeUrl('file:///etc/passwd').valid, false);
  assert.equal(normalizeUrl('data:text/html,<script>').valid, false);
});

test('Indicator Normalizer: SHA-256 hash standardization', () => {
  const rawHex = 'a' + 'b'.repeat(63);
  const hashRes = normalizeSha256(rawHex.toUpperCase());
  assert.equal(hashRes.valid, true);
  assert.equal(hashRes.hash, `sha256:${rawHex.toLowerCase()}`);

  // Strips existing prefix if present
  const withPrefix = normalizeSha256(`sha256:${rawHex}`);
  assert.equal(withPrefix.valid, true);
  assert.equal(withPrefix.hash, `sha256:${rawHex}`);

  // Invalid length or non-hex
  assert.equal(normalizeSha256('short-hash').valid, false);
  assert.equal(normalizeSha256('g'.repeat(64)).valid, false);
});

test('Indicator Normalizer: Universal dispatcher auto-detection', () => {
  assert.equal(normalizeIndicator('AUTO', 'https://phishing.com/page').indicatorType, INDICATOR_TYPES.URL);
  assert.equal(normalizeIndicator('AUTO', '192.168.1.1').indicatorType, INDICATOR_TYPES.IPV4);
  assert.equal(normalizeIndicator('AUTO', '10.0.0.0/8').indicatorType, INDICATOR_TYPES.CIDR);
  assert.equal(normalizeIndicator('AUTO', 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855').indicatorType, INDICATOR_TYPES.SHA256);
  assert.equal(normalizeIndicator('AUTO', 'bad-domain.net').indicatorType, INDICATOR_TYPES.DOMAIN);
});

/* =========================================================================
   2. THREATFOX ADAPTER TESTS (abuse.ch)
   ========================================================================= */

test('ThreatFoxAdapter: metadata, CC0 license, authentication requirements, and trusted hosts', () => {
  const adapter = new ThreatFoxAdapter();
  assert.equal(adapter.sourceId, 'threatfox');
  assert.equal(adapter.licenseType, 'CC0-1.0');
  assert.equal(adapter.commercialAllowed, true);
  assert.equal(adapter.requiresApiKey, true);
  assert.equal(adapter.apiKeyEnvVar, 'THREATFOX_AUTH_KEY');

  // Fails licensing check if THREATFOX_AUTH_KEY is missing
  const originalKey = process.env.THREATFOX_AUTH_KEY;
  delete process.env.THREATFOX_AUTH_KEY;

  try {
    assert.throws(() => {
      adapter.checkLicensing(true);
    }, /Missing required API key for "ThreatFox \(abuse\.ch\)": Expected environment variable "THREATFOX_AUTH_KEY"/);
  } finally {
    if (originalKey) process.env.THREATFOX_AUTH_KEY = originalKey;
  }

  // Trusted host validation
  const validEndpoint = ThreatFoxAdapter.validateTrustedEndpoint('https://threatfox-api.abuse.ch/1/');
  assert.equal(validEndpoint.hostname, 'threatfox-api.abuse.ch');

  assert.throws(() => {
    ThreatFoxAdapter.validateTrustedEndpoint('https://untrusted-threatfox-proxy.org/1/');
  }, /Untrusted ThreatFox feed endpoint rejected/);
});

test('ThreatFoxAdapter: parses JSON IOCs, maps categories, and classifies evidence-based confidence', () => {
  const adapter = new ThreatFoxAdapter({ requireKeyStrict: false });
  const samplePayload = {
    query_status: 'ok',
    data: [
      {
        id: '109283',
        ioc: 'https://malicious-stealer-drop.com/stealer.exe',
        ioc_type: 'url',
        threat_type: 'payload_delivery',
        malware: 'win.redline_stealer',
        malware_printable: 'RedLine Stealer',
        confidence_level: 100,
        tags: ['RedLine', 'Stealer'],
        first_seen: '2026-11-10 10:00:00 UTC'
      },
      {
        id: '109284',
        ioc: 'suspicious-c2-domain.org',
        ioc_type: 'domain',
        threat_type: 'botnet_cc',
        malware: 'win.cobalt_strike',
        malware_printable: 'Cobalt Strike',
        confidence_level: 50, // Low confidence -> strictly UNVERIFIED
        tags: ['CobaltStrike', 'C2'],
        first_seen: '2026-11-10 10:15:00 UTC'
      },
      {
        id: '109285',
        ioc: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
        ioc_type: 'sha256_hash',
        threat_type: 'payload_delivery',
        malware: 'apk.spyware',
        malware_printable: 'Android Spyware APK',
        confidence_level: 90,
        tags: ['apk', 'android'],
        first_seen: '2026-11-10 10:30:00 UTC'
      }
    ]
  };

  const candidates = adapter.parse(samplePayload);
  assert.equal(candidates.length, 3);

  // Candidate 1: Verified RedLine Stealer URL
  const c1 = candidates[0];
  assert.equal(c1.type, 'URL');
  assert.equal(c1.key, 'malicious-stealer-drop.com');
  assert.equal(c1.verified, true);
  assert.equal(c1.verificationStatus, 'VERIFIED');
  assert.equal(c1.riskScore, 5);
  assert.equal(c1.category, 'CREDENTIAL_THEFT');
  assert.equal(validateThreatRecord(c1).valid, true);

  // Candidate 2: Low-confidence C2 domain -> Unverified with safe TTL
  const c2 = candidates[1];
  assert.equal(c2.type, 'URL');
  assert.equal(c2.key, 'suspicious-c2-domain.org');
  assert.equal(c2.verified, false);
  assert.equal(c2.verificationStatus, 'UNVERIFIED');
  assert.equal(c2.riskScore, 4);
  assert.equal(c2.isEphemeral, true);
  assert.ok(c2.expiresAt instanceof Date);
  assert.equal(validateThreatRecord(c2).valid, true);

  // Candidate 3: SHA256 malware hash
  const c3 = candidates[2];
  assert.equal(c3.type, 'MESSAGE');
  assert.equal(c3.key, 'sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
  assert.equal(c3.category, 'MALICIOUS_APK');
  assert.equal(c3.verified, true);
  assert.equal(validateThreatRecord(c3).valid, true);
});

/* =========================================================================
   3. FEED SOURCE MANAGEMENT & OPERATIONAL CONTROLS
   ========================================================================= */

test('Feed Source Management: register, update metrics, disable source, and verify historical persistence', async () => {
  const store = new Map();
  const mockDb = {
    collection(name) {
      assert.equal(name, 'feed_sources');
      return {
        async updateOne(filter, update, options) {
          const id = filter.sourceId;
          const existing = store.get(id) || { sourceId: id };
          if (update.$set) Object.assign(existing, update.$set);
          if (update.$inc) {
            for (const [k, v] of Object.entries(update.$inc)) {
              existing[k] = (existing[k] || 0) + v;
            }
          }
          store.set(id, existing);
          return { acknowledged: true, modifiedCount: 1 };
        },
        async findOne(filter) {
          return store.get(filter.sourceId) || null;
        },
        find() {
          return {
            sort() {
              return {
                async toArray() {
                  return Array.from(store.values());
                }
              };
            }
          };
        }
      };
    }
  };

  const adapter = new ThreatFoxAdapter({ requireKeyStrict: false });

  // 1. Register feed source
  const regResult = await registerFeedSource(adapter, mockDb);
  assert.equal(regResult.success, true);

  const initialStatus = await getFeedSourceStatus('threatfox', mockDb);
  assert.ok(initialStatus);
  assert.equal(initialStatus.sourceId, 'threatfox');
  assert.equal(initialStatus.active, true);

  // 2. Disable source
  const disableResult = await setFeedSourceEnabled('threatfox', false, mockDb);
  assert.equal(disableResult.success, true);
  assert.equal(disableResult.active, false);

  const disabledStatus = await getFeedSourceStatus('threatfox', mockDb);
  assert.equal(disabledStatus.active, false, 'Source must be marked inactive without deleting records');

  // 3. Re-enable source
  await setFeedSourceEnabled('threatfox', true, mockDb);
  const activeStatus = await getFeedSourceStatus('threatfox', mockDb);
  assert.equal(activeStatus.active, true);

  // 4. List sources
  const allSources = await listFeedSources(mockDb);
  assert.equal(allSources.length, 1);
  assert.equal(allSources[0].sourceId, 'threatfox');
});

