/**
 * ScamShield AI - IP Reputation & Network Intelligence Service
 * 
 * Provides unified, multi-source IP reputation analysis:
 * - Direct IP match in threat_records (exact IPv4/IPv6 indicators).
 * - Subnet match in network_ranges (IPv4/IPv6 CIDR ranges, e.g. Spamhaus DROP).
 * - Longest-Prefix Matching (LPM) for overlapping networks.
 * - Multi-source provenance aggregation.
 * - Safe fail-open degradation if database is unreachable.
 */

import net from 'node:net';
import { getThreatCollection, getNetworkRangesCollection, isMongoConnected } from '../db/mongo.mjs';
import {
  ipv4ToBigInt,
  ipv6ToBigInt,
  calculateCidrRange,
  CidrIndex
} from './cidr-matcher.mjs';

// Global warm in-memory CIDR index cache for microsecond scanner lookups
const globalCidrIndex = new CidrIndex();
let isIndexWarm = false;

/**
 * Warms or synchronizes the in-memory CIDR index from MongoDB network_ranges collection.
 * @param {import('mongodb').Db} [customDb]
 * @returns {Promise<number>} Number of loaded CIDR subnets
 */
export async function warmCidrIndex(customDb) {
  const collection = getNetworkRangesCollection(customDb);
  if (!collection) return globalCidrIndex.size;

  try {
    const records = await collection.find({ active: { $ne: false } }).toArray();
    globalCidrIndex.clear();
    const count = globalCidrIndex.load(records);
    isIndexWarm = true;
    return count;
  } catch (err) {
    if (process.env.NODE_ENV !== 'test') {
      console.warn('ScamShield: Could not warm CIDR index from MongoDB (using local cache):', err.message);
    }
    return globalCidrIndex.size;
  }
}

/**
 * Returns the current in-memory CIDR index instance.
 * @returns {CidrIndex}
 */
export function getGlobalCidrIndex() {
  return globalCidrIndex;
}

/**
 * Looks up IP reputation across both exact indicator records and CIDR network ranges.
 * 
 * @param {string} ipStr
 * @param {Object} [options]
 * @param {import('mongodb').Db} [options.customDb]
 * @param {CidrIndex} [options.cidrIndex]
 * @returns {Promise<{
 *   valid: boolean,
 *   ip: string,
 *   version: 4 | 6,
 *   matched: boolean,
 *   matchType: 'DIRECT' | 'CIDR' | 'BOTH' | 'NONE',
 *   directMatch: Record<string, any> | null,
 *   cidrMatches: Array<Record<string, any>>,
 *   primaryMatch: Record<string, any> | null,
 *   riskScore: number,
 *   riskLevel: string,
 *   threatSignal: string | null,
 *   sources: Array<Record<string, any>>,
 *   error?: string
 * }>}
 */
export async function lookupIpReputation(ipStr, options = {}) {
  if (!ipStr || typeof ipStr !== 'string') {
    return {
      valid: false,
      ip: '',
      version: 4,
      matched: false,
      matchType: 'NONE',
      directMatch: null,
      cidrMatches: [],
      primaryMatch: null,
      riskScore: 0,
      riskLevel: 'SAFE',
      threatSignal: null,
      sources: [],
      error: 'IP address must be a non-empty string.'
    };
  }

  let cleanIp = ipStr.trim().toLowerCase();
  if (cleanIp.startsWith('[') && cleanIp.endsWith(']')) {
    cleanIp = cleanIp.slice(1, -1);
  }

  const isV4 = net.isIPv4(cleanIp);
  const isV6 = !isV4 && net.isIPv6(cleanIp);

  if (!isV4 && !isV6) {
    return {
      valid: false,
      ip: cleanIp,
      version: 4,
      matched: false,
      matchType: 'NONE',
      directMatch: null,
      cidrMatches: [],
      primaryMatch: null,
      riskScore: 0,
      riskLevel: 'SAFE',
      threatSignal: null,
      sources: [],
      error: `Invalid IP address format: ${ipStr}`
    };
  }

  const version = isV4 ? 4 : 6;
  const targetDb = options.customDb;
  const index = options.cidrIndex || globalCidrIndex;

  let directMatch = null;
  let cidrMatches = [];

  try {
    // 1. Direct match query in threat_records
    const threatCol = getThreatCollection(targetDb);
    if (threatCol) {
      directMatch = await threatCol.findOne({
        type: 'URL',
        key: cleanIp,
        status: 'ACTIVE'
      });
    }

    // 2. CIDR Subnet match
    // Check in-memory index first (ultra-fast)
    const indexResult = index.lookup(cleanIp);
    if (indexResult.matched) {
      cidrMatches = indexResult.allMatches;
    } else {
      // Fallback query directly against network_ranges collection using hex range bounds
      const networkCol = getNetworkRangesCollection(targetDb);
      if (networkCol) {
        let ipHex;
        if (isV4) {
          const ipInt = ipv4ToBigInt(cleanIp);
          ipHex = ipInt.toString(16).padStart(8, '0');
        } else {
          const ipInt = ipv6ToBigInt(cleanIp);
          ipHex = ipInt.toString(16).padStart(32, '0');
        }

        let query = networkCol.find({
          version,
          startHex: { $lte: ipHex },
          endHex: { $gte: ipHex },
          active: { $ne: false }
        });
        if (typeof query?.sort === 'function') {
          query = query.sort({ prefix: -1 });
        }
        const dbMatches = await query.toArray();

        cidrMatches = dbMatches;
      }
    }
  } catch (err) {
    if (process.env.NODE_ENV !== 'test') {
      console.warn('ScamShield IP reputation lookup error (failing open):', err.message);
    }
  }

  // 3. Combine results & establish Longest-Prefix Match (LPM)
  const hasDirect = Boolean(directMatch);
  const hasCidr = cidrMatches.length > 0;
  const matched = hasDirect || hasCidr;

  let matchType = 'NONE';
  if (hasDirect && hasCidr) matchType = 'BOTH';
  else if (hasDirect) matchType = 'DIRECT';
  else if (hasCidr) matchType = 'CIDR';

  // Primary match precedence: Exact indicator takes priority; otherwise Longest-Prefix CIDR
  const primaryMatch = directMatch || (hasCidr ? cidrMatches[0] : null);

  // 4. Aggregate sources & provenance
  const sourceMap = new Map();

  if (directMatch && Array.isArray(directMatch.sources)) {
    for (const s of directMatch.sources) {
      sourceMap.set(s.source, s);
    }
  } else if (directMatch && directMatch.source) {
    sourceMap.set(directMatch.source, {
      source: directMatch.source,
      sourceRef: directMatch.sourceRef || null,
      confidence: directMatch.confidence || 0.9,
      lastSeen: directMatch.lastSeen || new Date()
    });
  }

  for (const cm of cidrMatches) {
    const sName = cm.sourceId || cm.source || 'spamhaus_drop';
    if (!sourceMap.has(sName)) {
      sourceMap.set(sName, {
        source: sName,
        sourceRef: cm.sblId || cm.sourceRef || cm.cidr,
        confidence: cm.confidence || 0.8,
        lastSeen: cm.lastSeen || new Date()
      });
    }
  }

  const mergedSources = Array.from(sourceMap.values());

  // 5. Determine aggregated risk score & signal
  let riskScore = 0;
  let riskLevel = 'SAFE';
  let threatSignal = null;

  if (matched) {
    if (directMatch) {
      riskScore = directMatch.riskScore || 5;
      riskLevel = directMatch.riskLevel || (riskScore >= 4 ? 'HIGH_RISK' : 'SUSPICIOUS');
      threatSignal = directMatch.verified !== false ? 'KNOWN_SCAM_DATABASE_MATCH' : 'SUSPICIOUS_DATABASE_REPORT';
    } else {
      // CIDR match (e.g. Spamhaus DROP)
      const topCidr = cidrMatches[0];
      riskScore = topCidr.riskScore || 4;
      riskLevel = riskScore >= 4 ? 'HIGH_RISK' : 'SUSPICIOUS';
      threatSignal = 'MALICIOUS_NETWORK_RANGE_MATCH';
    }
  }

  return {
    valid: true,
    ip: cleanIp,
    version,
    matched,
    matchType,
    directMatch,
    cidrMatches,
    primaryMatch,
    riskScore,
    riskLevel,
    threatSignal,
    sources: mergedSources
  };
}
