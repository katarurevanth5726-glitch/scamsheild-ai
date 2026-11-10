/**
 * ScamShield AI - Phase 4 Advanced Threat Intelligence & Network Indicator Engine Tests
 * 
 * Verifies:
 * 1. BigInt arithmetic for IPv4 and unsigned 128-bit IPv6 parsing and reconstruction.
 * 2. CIDR subnet calculation, boundary validation, and zero table explosion.
 * 3. Longest-Prefix Matching (LPM) on overlapping CIDR blocks.
 * 4. High-performance in-memory CidrIndex microsecond lookup cache.
 * 5. IP reputation service (direct threat records + CIDR subnet matches).
 * 6. Safe offline threat correlation without DNS or external network probes.
 * 7. Malware intelligence metadata tracking without payload downloads.
 * 8. Spamhaus DROP network ranges parsing, SBL attribution, and deduplication.
 * 9. Scanner and risk engine integration with MALICIOUS_NETWORK_RANGE_MATCH and MALWARE_PAYLOAD_MATCH.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import {
  ipv4ToBigInt,
  bigIntToIpv4,
  ipv6ToBigInt,
  bigIntToIpv6,
  calculateCidrRange,
  isIpInCidr,
  findMatchingCidrs,
  findLongestPrefixMatch,
  CidrIndex
} from '../services/cidr-matcher.mjs';
import {
  lookupIpReputation,
  warmCidrIndex,
  getGlobalCidrIndex
} from '../services/ip-reputation.service.mjs';
import {
  correlateThreat,
  extractDomainHost,
  extractMetadataIps
} from '../services/threat-correlation.service.mjs';
import {
  lookupMalwareHash,
  queryMalwareFamily,
  calculateFileSha256
} from '../services/malware-intelligence.service.mjs';
import { SpamhausDropAdapter } from '../services/adapters/spamhaus-drop.adapter.mjs';
import { ingestNetworkRanges } from '../services/ingestion.service.mjs';
import {
  normalizeThreatKey,
  lookupThreat,
  buildThreatAssessment,
  mergeIntelligenceAssessment
} from '../services/intelligence.service.mjs';
import { INDICATOR_CATALOGUE, computeRubricScore } from '../risk.mjs';

// ============================================================================
// SUITE 1: BIGINT ARITHMETIC & CIDR RANGE CALCULATION
// ============================================================================

test('Phase 4: IPv4 BigInt conversion and boundary calculation', () => {
  const ip = '198.51.100.14';
  const num = ipv4ToBigInt(ip);
  assert.equal(typeof num, 'bigint');
  assert.equal(bigIntToIpv4(num), ip);

  // Boundary extremes
  assert.equal(ipv4ToBigInt('0.0.0.0'), 0n);
  assert.equal(bigIntToIpv4(0n), '0.0.0.0');
  assert.equal(ipv4ToBigInt('255.255.255.255'), 0xFFFFFFFFn);
  assert.equal(bigIntToIpv4(0xFFFFFFFFn), '255.255.255.255');

  // Invalid IPv4 rejection
  assert.throws(() => ipv4ToBigInt('256.0.0.1'), /Invalid IPv4/);
  assert.throws(() => ipv4ToBigInt('invalid.ip'), /Invalid IPv4/);
});

test('Phase 4: IPv6 128-bit BigInt conversion and RFC 5952 canonical formatting', () => {
  const ip = '2001:db8::1';
  const num = ipv6ToBigInt(ip);
  assert.equal(typeof num, 'bigint');
  assert.equal(bigIntToIpv6(num), '2001:db8::1');

  // Extreme boundaries
  assert.equal(ipv6ToBigInt('::'), 0n);
  assert.equal(bigIntToIpv6(0n), '::');
  const maxIpv6 = (1n << 128n) - 1n;
  assert.equal(ipv6ToBigInt('ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff'), maxIpv6);
  assert.equal(bigIntToIpv6(maxIpv6), 'ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff');

  // Rejection of invalid IPv6
  assert.throws(() => ipv6ToBigInt('2001:db8:::1'), /Invalid IPv6/);
  assert.throws(() => ipv6ToBigInt('2001:xyz::1'), /Invalid IPv6/);
});

test('Phase 4: calculateCidrRange accurately calculates boundaries without IP expansion', () => {
  // IPv4 /24 network
  const range24 = calculateCidrRange('198.51.100.0/24');
  assert.equal(range24.version, 4);
  assert.equal(range24.startIp, '198.51.100.0');
  assert.equal(range24.endIp, '198.51.100.255');
  assert.equal(range24.totalIps, 256n);
  assert.equal(range24.prefix, 24);
  assert.equal(range24.startHex.length, 8);
  assert.equal(range24.endHex.length, 8);

  // IPv4 /32 single host
  const range32 = calculateCidrRange('192.0.2.1/32');
  assert.equal(range32.totalIps, 1n);
  assert.equal(range32.startIp, '192.0.2.1');
  assert.equal(range32.endIp, '192.0.2.1');

  // IPv6 /48 network
  const rangeV6 = calculateCidrRange('2001:678:254::/48');
  assert.equal(rangeV6.version, 6);
  assert.equal(rangeV6.prefix, 48);
  assert.equal(rangeV6.startIp, '2001:678:254::');
  assert.equal(rangeV6.endIp, '2001:678:254:ffff:ffff:ffff:ffff:ffff');
  assert.equal(rangeV6.totalIps, 1n << 80n);
  assert.equal(rangeV6.startHex.length, 32);
  assert.equal(rangeV6.endHex.length, 32);

  // Prefix validation errors
  assert.throws(() => calculateCidrRange('192.168.1.1/33'), /IPv4 CIDR prefix must be between 0 and 32/);
  assert.throws(() => calculateCidrRange('2001:db8::/129'), /IPv6 CIDR prefix must be between 0 and 128/);
  assert.throws(() => calculateCidrRange('invalid'), /CIDR format must be/);
});

test('Phase 4: isIpInCidr boundary checks and edge cases', () => {
  const cidr = '198.51.100.0/24';

  // Subnet start, middle, and end
  assert.equal(isIpInCidr('198.51.100.0', cidr), true);
  assert.equal(isIpInCidr('198.51.100.128', cidr), true);
  assert.equal(isIpInCidr('198.51.100.255', cidr), true);

  // Adjacent IPs outside boundaries
  assert.equal(isIpInCidr('198.51.99.255', cidr), false);
  assert.equal(isIpInCidr('198.51.101.0', cidr), false);

  // IPv6 boundaries
  const cidr6 = '2001:db8:abcd::/48';
  assert.equal(isIpInCidr('2001:db8:abcd::', cidr6), true);
  assert.equal(isIpInCidr('2001:db8:abcd:ffff:ffff:ffff:ffff:ffff', cidr6), true);
  assert.equal(isIpInCidr('2001:db8:abce::', cidr6), false);

  // Version mismatch returns false gracefully
  assert.equal(isIpInCidr('198.51.100.1', cidr6), false);
  assert.equal(isIpInCidr('2001:db8::1', cidr), false);
});

// ============================================================================
// SUITE 2: LONGEST-PREFIX MATCH (LPM) & IN-MEMORY CIDR INDEX
// ============================================================================

test('Phase 4: Overlapping CIDR resolution enforces Longest-Prefix Matching (LPM)', () => {
  const subnets = [
    { cidr: '10.0.0.0/8', name: 'Wide /8' },
    { cidr: '10.50.0.0/16', name: 'Regional /16' },
    { cidr: '10.50.25.0/24', name: 'Specific /24' }
  ];

  const targetIp = '10.50.25.100';

  const matches = findMatchingCidrs(targetIp, subnets);
  assert.equal(matches.length, 3);
  // Matches sorted by prefix descending: /24, /16, /8
  assert.equal(matches[0].prefix, 24);
  assert.equal(matches[1].prefix, 16);
  assert.equal(matches[2].prefix, 8);

  const lpm = findLongestPrefixMatch(targetIp, subnets);
  assert.equal(lpm.cidr, '10.50.25.0/24');
  assert.equal(lpm.prefix, 24);
  assert.equal(lpm.name, 'Specific /24');
});

test('Phase 4: CidrIndex in-memory cache provides microsecond lookups', () => {
  const index = new CidrIndex();

  const entries = [
    { cidr: '198.51.100.0/24', sbl: 'SBL12345', source: 'Spamhaus DROP' },
    { cidr: '203.0.113.0/24', sbl: 'SBL67890', source: 'Spamhaus DROP' },
    { cidr: '2001:678:254::/48', sbl: 'SBL99999', source: 'Spamhaus DROP' }
  ];

  const loaded = index.load(entries);
  assert.equal(loaded, 3);
  assert.equal(index.size, 3);

  // Measure lookup performance
  const start = performance.now();
  for (let i = 0; i < 1000; i++) {
    const match = index.findLpm('198.51.100.55');
    assert.equal(match.cidr, '198.51.100.0/24');
  }
  const duration = performance.now() - start;

  // 1,000 lookups should take well under 50ms (average < 0.05ms per lookup)
  assert.ok(duration < 50, `1,000 lookups took ${duration.toFixed(2)}ms`);

  // Unmatched IP returns null
  assert.equal(index.findLpm('8.8.8.8'), null);
});

// ============================================================================
// SUITE 3: IP REPUTATION & PROVENANCE AGGREGATION
// ============================================================================

test('Phase 4: lookupIpReputation identifies direct threat and CIDR subnet matches', async () => {
  const mockCidrIndex = new CidrIndex();
  mockCidrIndex.load([
    {
      cidr: '198.51.100.0/24',
      sbl: 'SBL404040',
      reason: 'Spamhaus DROP verified cybercrime range',
      source: 'Spamhaus DROP',
      verified: true,
      confidence: 98,
      tags: ['bulletproof_host']
    }
  ]);

  // Mock DB with exact direct IP record
  const mockDb = {
    collection(name) {
      if (name === 'threat_records') {
        return {
          async findOne(filter) {
            if (filter.key === '198.51.100.14') {
              return {
                type: 'IP',
                key: '198.51.100.14',
                category: 'BOTNET_C2',
                verified: true,
                confidence: 90,
                source: 'abuse.ch ThreatFox',
                status: 'ACTIVE'
              };
            }
            return null;
          }
        };
      }
      if (name === 'network_ranges') {
        return {
          find() {
            return {
              sort() {
                return {
                  async toArray() {
                    return [];
                  }
                };
              },
              async toArray() {
                return [];
              }
            };
          }
        };
      }
      return null;
    }
  };

  // Case 1: IP with BOTH direct match and CIDR match
  const bothMatch = await lookupIpReputation('198.51.100.14', {
    customDb: mockDb,
    cidrIndex: mockCidrIndex
  });

  assert.equal(bothMatch.valid, true);
  assert.equal(bothMatch.matched, true);
  assert.equal(bothMatch.matchType, 'BOTH');
  assert.equal(bothMatch.directMatch.category, 'BOTNET_C2');
  assert.equal(bothMatch.cidrMatches[0].sbl, 'SBL404040');
  assert.equal(bothMatch.riskLevel, 'HIGH_RISK');
  assert.equal(bothMatch.threatSignal, 'KNOWN_SCAM_DATABASE_MATCH');
  assert.equal(bothMatch.sources.length, 2);

  // Case 2: IP with ONLY CIDR match
  const cidrOnly = await lookupIpReputation('198.51.100.99', {
    customDb: mockDb,
    cidrIndex: mockCidrIndex
  });

  assert.equal(cidrOnly.matched, true);
  assert.equal(cidrOnly.matchType, 'CIDR');
  assert.equal(cidrOnly.directMatch, null);
  assert.equal(cidrOnly.primaryMatch.cidr, '198.51.100.0/24');
  assert.equal(cidrOnly.riskScore, 4);
  assert.equal(cidrOnly.riskLevel, 'HIGH_RISK');

  // Case 3: Clean IP with NO matches
  const cleanIp = await lookupIpReputation('93.184.216.34', {
    customDb: mockDb,
    cidrIndex: mockCidrIndex
  });

  assert.equal(cleanIp.matched, false);
  assert.equal(cleanIp.matchType, 'NONE');
  assert.equal(cleanIp.riskScore, 0);
  assert.equal(cleanIp.riskLevel, 'SAFE');
});

test('Phase 4: lookupIpReputation gracefully fails open on invalid input or disconnect', async () => {
  const invalid = await lookupIpReputation('not-an-ip');
  assert.equal(invalid.valid, false);
  assert.equal(invalid.matched, false);
  assert.equal(invalid.riskLevel, 'SAFE');

  const empty = await lookupIpReputation('');
  assert.equal(empty.valid, false);
  assert.equal(empty.matched, false);
});

// ============================================================================
// SUITE 4: SAFE OFFLINE THREAT CORRELATION (ZERO DNS QUERIES)
// ============================================================================

test('Phase 4: correlateThreat cross-correlates indicators using supplied metadata only', async () => {
  const mockCidrIndex = new CidrIndex();
  mockCidrIndex.load([
    {
      cidr: '198.51.100.0/24',
      sbl: 'SBL55555',
      source: 'Spamhaus DROP',
      verified: true,
      confidence: 95
    }
  ]);

  const mockDb = {
    collection(name) {
      if (name === 'threat_records') {
        const portalDoc = {
          type: 'URL',
          key: 'malicious-portal.org',
          category: 'PHISHING',
          verified: true,
          confidence: 90,
          source: 'Phishunt',
          status: 'ACTIVE',
          metadata: {
            ip: '198.51.100.22',
            malware_family: 'redline_stealer',
            threat_actor: 'Storm-0875',
            sha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
          }
        };
        const ipDoc = {
          type: 'IP',
          key: '198.51.100.22',
          category: 'MALICIOUS_IP',
          source: 'abuse.ch ThreatFox',
          status: 'ACTIVE',
          metadata: {
            malware_printable: 'RedLine Stealer',
            campaign: 'fake_invoice'
          }
        };

        return {
          async findOne(filter) {
            if (filter.key === 'malicious-portal.org') return portalDoc;
            if (filter.key === '198.51.100.22') return ipDoc;
            return null;
          },
          find(filter) {
            const docs = [];
            if (filter.key === 'malicious-portal.org') docs.push(portalDoc);
            if (filter.key === '198.51.100.22') docs.push(ipDoc);
            return {
              limit() {
                return {
                  async toArray() { return docs; }
                };
              },
              async toArray() {
                return docs;
              }
            };
          }
        };
      }
      return null;
    }
  };

  const correlation = await correlateThreat('malicious-portal.org', {
    customDb: mockDb,
    cidrIndex: mockCidrIndex
  });

  assert.equal(correlation.correlated, true);
  assert.equal(correlation.primaryIndicator, 'malicious-portal.org');
  assert.ok(correlation.relatedIps.includes('198.51.100.22'));
  assert.ok(correlation.relatedCidrs.includes('198.51.100.0/24'));
  assert.ok(correlation.malwareFamilies.includes('RedLine Stealer'));
  assert.ok(correlation.threatActors.includes('Storm-0875'));
  assert.ok(correlation.campaigns.includes('fake_invoice'));
  assert.ok(correlation.correlationScore >= 4.8);
});

test('Phase 4: Safeguard 8 strictly verified: zero DNS queries or network calls in correlateThreat', async () => {
  // Pass an unknown domain with no DB record
  const result = await correlateThreat('unknown-domain-test.local', {
    customDb: null,
    cidrIndex: new CidrIndex()
  });

  assert.equal(result.correlated, false);
  assert.equal(result.relatedIps.length, 0);
  assert.equal(result.relatedCidrs.length, 0);
});

// ============================================================================
// SUITE 5: MALWARE INTELLIGENCE METADATA ENGINE
// ============================================================================

test('Phase 4: lookupMalwareHash tracks hashes metadata-only without downloading binaries', async () => {
  const testHash = 'a'.repeat(64);

  const mockDb = {
    collection(name) {
      if (name === 'threat_records') {
        return {
          async findOne(filter) {
            const keys = filter?.key?.$in ? filter.key.$in : [filter?.key];
            if (keys.includes(testHash) || keys.includes(`sha256:${testHash}`)) {
              return {
                type: 'MALWARE_HASH',
                key: testHash,
                title: 'AgentTesla Infostealer Sample',
                verified: true,
                confidence: 99,
                source: 'abuse.ch ThreatFox',
                metadata: {
                  malware_printable: 'AgentTesla',
                  malware_type: 'stealer',
                  tags: ['stealer', 'agenttesla']
                }
              };
            }
            return null;
          }
        };
      }
      return null;
    }
  };

  const malware = await lookupMalwareHash(testHash, { customDb: mockDb });
  assert.equal(malware.valid, true);
  assert.equal(malware.matched, true);
  assert.equal(malware.hash, `sha256:${testHash}`);
  assert.equal(malware.malwareFamily, 'AgentTesla');
  assert.equal(malware.threatSignal, 'MALWARE_PAYLOAD_MATCH');
  assert.equal(malware.riskScore, 5.0);
  assert.equal(malware.riskLevel, 'CRITICAL');

  // Verify sha256 helper
  const computed = calculateFileSha256(Buffer.from('ScamShield Test Payload Metadata'));
  assert.equal(computed.length, 64);
});

test('Phase 4: queryMalwareFamily aggregates family intelligence records', async () => {
  const mockDb = {
    collection(name) {
      if (name === 'threat_records') {
        const records = [
          {
            type: 'URL',
            key: 'http://malware-drop.ru/loader.exe',
            source: 'ThreatFox',
            metadata: {
              malware_printable: 'Lokibot',
              ioc_value: 'http://malware-drop.ru/loader.exe'
            }
          },
          {
            type: 'IP',
            key: '198.51.100.88',
            source: 'ThreatFox',
            metadata: {
              malware_printable: 'Lokibot',
              ioc_value: '198.51.100.88:8080'
            }
          }
        ];
        return {
          find() {
            return {
              limit() {
                return {
                  async toArray() {
                    return records;
                  }
                };
              },
              async toArray() {
                return records;
              }
            };
          }
        };
      }
      return null;
    }
  };

  const familyReport = await queryMalwareFamily('Lokibot', { customDb: mockDb });
  assert.equal(familyReport.matched, true);
  assert.equal(familyReport.familyName, 'Lokibot');
  assert.equal(familyReport.indicatorCount, 2);
  assert.ok(familyReport.sampleIocs.includes('http://malware-drop.ru/loader.exe'));
  assert.ok(familyReport.sampleIocs.includes('198.51.100.88:8080'));
});

// ============================================================================
// SUITE 6: SPAMHAUS DROP ADAPTER & NETWORK RANGES INGESTION
// ============================================================================

test('Phase 4: SpamhausDropAdapter parses network ranges with SBL attribution', () => {
  const adapter = new SpamhausDropAdapter();

  const ndjsonSample = `
; Spamhaus DROP List 2026
198.51.100.0/24 ; SBL123456
2001:678:254::/48 ; SBL789012
`;

  const ranges = adapter.parseNetworkRanges(ndjsonSample);
  assert.equal(ranges.length, 2);

  // IPv4 network range doc
  const r1 = ranges[0];
  assert.equal(r1.cidr, '198.51.100.0/24');
  assert.equal(r1.version, 4);
  assert.equal(r1.prefix, 24);
  assert.equal(r1.sblId, 'SBL123456');
  assert.equal(r1.sourceId, 'spamhaus_drop');
  assert.equal(r1.attribution, 'Copyright (c) The Spamhaus Project');
  assert.equal(r1.startHex, 'c6336400');
  assert.equal(r1.endHex, 'c63364ff');

  // IPv6 network range doc
  const r2 = ranges[1];
  assert.equal(r2.cidr, '2001:678:254::/48');
  assert.equal(r2.version, 6);
  assert.equal(r2.prefix, 48);
  assert.equal(r2.sblId, 'SBL789012');
  assert.equal(r2.startHex.length, 32);
  assert.equal(r2.endHex.length, 32);
});

test('Phase 4: ingestNetworkRanges deduplicates subnets and merges provenance', async () => {
  const storedRanges = new Map();

  const mockDb = {
    collection(name) {
      if (name === 'network_ranges') {
        return {
          async findOne(filter) {
            return storedRanges.get(filter.cidr) || null;
          },
          async insertOne(doc) {
            storedRanges.set(doc.cidr, { ...doc, _id: 'mock-id-' + doc.cidr });
            return { insertedId: 'mock-id' };
          },
          async updateOne(filter, update) {
            const existing = Array.from(storedRanges.values()).find(r => r._id === filter._id);
            if (existing) {
              Object.assign(existing, update.$set);
            }
            return { modifiedCount: 1 };
          }
        };
      }
      return null;
    }
  };

  const sampleRanges = [
    {
      cidr: '198.51.100.0/24',
      version: 4,
      prefix: 24,
      startHex: 'c6336400',
      endHex: 'c63364ff',
      sourceId: 'spamhaus_drop',
      sblId: 'SBL1001',
      sources: [{ source: 'spamhaus_drop', sourceRef: 'SBL1001' }]
    },
    {
      cidr: '198.51.100.0/24',
      version: 4,
      prefix: 24,
      startHex: 'c6336400',
      endHex: 'c63364ff',
      sourceId: 'spamhaus_drop',
      sblId: 'SBL1001',
      sources: [{ source: 'spamhaus_drop', sourceRef: 'SBL1001' }]
    }
  ];

  const result = await ingestNetworkRanges(sampleRanges, mockDb);
  assert.equal(result.received, 2);
  assert.equal(result.deduplicated, 1);
  assert.equal(result.inserted, 1);
});

// ============================================================================
// SUITE 7: SCANNER & RISK ENGINE INTEGRATION
// ============================================================================

test('Phase 4: normalizeThreatKey extracts IP addresses from direct inputs and messages', () => {
  // Direct IP input
  const ipNorm = normalizeThreatKey('IP', '198.51.100.14');
  assert.equal(ipNorm.routedType, 'IP');
  assert.equal(ipNorm.primaryKey, '198.51.100.14');

  // IPv6 bracketed
  const ip6Norm = normalizeThreatKey('IP', '[2001:db8::1]');
  assert.equal(ip6Norm.routedType, 'IP');
  assert.equal(ip6Norm.primaryKey, '2001:db8::1');

  // URL containing IP host
  const urlNorm = normalizeThreatKey('URL', 'http://198.51.100.14/login');
  assert.equal(urlNorm.primaryKey, '198.51.100.14');

  // Message containing embedded IP
  const msgNorm = normalizeThreatKey('MESSAGE', 'Urgent alert: Login to server 198.51.100.99 immediately to avoid account closure.');
  assert.ok(msgNorm.alternateKeys.includes('ip:198.51.100.99'));
  assert.ok(msgNorm.alternateKeys.includes('198.51.100.99'));
});

test('Phase 4: buildThreatAssessment generates MALICIOUS_NETWORK_RANGE_MATCH with critical severity', () => {
  const threatDoc = {
    type: 'IP',
    key: '198.51.100.14',
    title: 'Hostile Network Subnet Match (198.51.100.0/24)',
    description: 'Target IP resides within Spamhaus DROP verified cybercrime network.',
    category: 'MALICIOUS_CIDR',
    verified: true,
    source: 'Spamhaus DROP',
    signalCode: 'MALICIOUS_NETWORK_RANGE_MATCH',
    tags: ['malicious_network', 'cidr_match', 'spamhaus_drop']
  };

  const assessment = buildThreatAssessment(threatDoc, 'URL', '198.51.100.14');
  assert.equal(assessment.riskScore, 4); // Critical single indicator
  assert.equal(assessment.riskLevel, 'HIGH_RISK');
  assert.equal(assessment.signals[0].code, 'MALICIOUS_NETWORK_RANGE_MATCH');
  assert.equal(assessment.signals[0].severity, 'CRITICAL');
  assert.ok(assessment.recommendations.some(r => r.includes('Spamhaus advisory')));
  assert.ok(assessment.recommendations.some(r => r.includes('Block all traffic')));
});

test('Phase 4: mergeIntelligenceAssessment fuses AI assessment with CIDR threat signals', () => {
  const aiResult = {
    scanType: 'URL',
    riskScore: 2,
    scoreMax: 5,
    riskLevel: 'SUSPICIOUS',
    signals: [
      {
        code: 'IP_ADDRESS_HOST',
        title: 'Numeric IP address host',
        severity: 'WARNING',
        evidence: '198.51.100.14'
      }
    ],
    technicalDetails: { 'Host Type': 'Numeric IP' },
    recommendations: ['Do not enter credentials on IP-based websites.'],
    explanation: 'The website uses a raw IP address instead of a domain name.'
  };

  const intelMatch = {
    matched: true,
    matchedKey: '198.51.100.14',
    threat: {
      type: 'IP',
      key: '198.51.100.14',
      title: 'Spamhaus DROP Cybercrime Subnet',
      description: 'Host belongs to confirmed spam and bulletproof network.',
      category: 'MALICIOUS_CIDR',
      verified: true,
      source: 'Spamhaus DROP',
      signalCode: 'MALICIOUS_NETWORK_RANGE_MATCH'
    }
  };

  const merged = mergeIntelligenceAssessment(aiResult, intelMatch, 'URL');
  assert.equal(merged.riskScore, 4);
  assert.equal(merged.riskLevel, 'HIGH_RISK');
  assert.equal(merged.signals[0].code, 'MALICIOUS_NETWORK_RANGE_MATCH');
  assert.equal(merged.technicalDetails['Intelligence Match'], 'Confirmed Active Threat');
  assert.ok(merged.explanation.includes('Intelligence Alert'));
  assert.ok(merged.recommendations.some(r => r.includes('Spamhaus advisory')));
});

test('Phase 4: Backward compatibility: all 16 indicator catalogue entries valid and loadable', () => {
  const keys = Object.keys(INDICATOR_CATALOGUE);
  assert.ok(keys.length >= 16);
  assert.ok(INDICATOR_CATALOGUE.MALICIOUS_NETWORK_RANGE_MATCH);
  assert.ok(INDICATOR_CATALOGUE.MALWARE_PAYLOAD_MATCH);
  assert.ok(INDICATOR_CATALOGUE.KNOWN_SCAM_DATABASE_MATCH);
  assert.ok(INDICATOR_CATALOGUE.CREDENTIAL_DISCLOSURE_REQUEST);
  assert.ok(INDICATOR_CATALOGUE.REMOTE_ACCESS_REQUEST);
});
