/**
 * ScamShield AI - Threat Correlation Engine
 * 
 * Performs safe, offline threat intelligence correlation across multiple dimensions:
 * 1. Domain -> IP Correlation (using safely supplied feed metadata only, NEVER resolving DNS).
 * 2. IP -> Network CIDR Correlation (via IP Reputation & CIDR Subnet Engine).
 * 3. IOC -> Malware Family & Hash Correlation (via ThreatFox & URLhaus relationship metadata).
 * 4. Multi-Feed Consensus Aggregation (cross-corroborating independent intelligence sources).
 * 
 * Day 3 Safeguard 8: NEVER visits, crawls, or resolves suspicious domains over live network.
 */

import net from 'node:net';
import { lookupIpReputation } from './ip-reputation.service.mjs';
import { getThreatCollection } from '../db/mongo.mjs';

/**
 * Extracts a normalized hostname/domain from a string without network calls.
 * @param {string} content
 * @returns {string}
 */
export function extractDomainHost(content) {
  if (!content || typeof content !== 'string') return '';
  let str = content.trim().toLowerCase();
  str = str.replace(/^https?:\/\//i, '');
  return str.split(/[\/?#]/)[0].replace(/^www\./, '');
}

/**
 * Extracts all valid IP addresses referenced in an intelligence document's metadata.
 * @param {Record<string, any>} doc
 * @returns {string[]}
 */
export function extractMetadataIps(doc) {
  if (!doc) return [];
  const ips = new Set();
  if (doc.metadata?.ip && net.isIP(doc.metadata.ip)) ips.add(doc.metadata.ip);
  if (doc.metadata?.ips && Array.isArray(doc.metadata.ips)) {
    doc.metadata.ips.forEach(ip => { if (net.isIP(ip)) ips.add(ip); });
  }
  return Array.from(ips);
}

/**
 * Correlates a candidate or matched threat record with related network, IP, and malware intelligence.
 * Strictly operates offline using supplied feed metadata (Safeguard 8: ZERO DNS queries).
 * 
 * @param {Record<string, any> | string} inputThreat - Candidate object or indicator string
 * @param {Object} [options]
 * @param {import('mongodb').Db} [options.customDb]
 * @param {import('./cidr-matcher.mjs').CidrIndex} [options.cidrIndex]
 * @returns {Promise<{
 *   correlated: boolean,
 *   primaryIndicator: string,
 *   indicator: string,
 *   type: string,
 *   hasCorrelations: boolean,
 *   correlationCount: number,
 *   correlations: Array<{
 *     type: 'ASSOCIATED_IP' | 'MALICIOUS_CIDR' | 'MALWARE_FAMILY' | 'THREAT_ACTOR' | 'MULTI_FEED_AGREEMENT',
 *     description: string,
 *     source: string,
 *     confidence: number,
 *     evidence?: any
 *   }>,
 *   relatedIps: string[],
 *   relatedCidrs: string[],
 *   malwareFamilies: string[],
 *   threatActors: string[],
 *   campaigns: string[],
 *   correlationScore: number,
 *   feedConsensusCount: number,
 *   correlatedMalware: string | null,
 *   associatedIp: string | null,
 *   associatedCidr: string | null
 * }>}
 */
export async function correlateThreat(inputThreat, options = {}) {
  let threat = typeof inputThreat === 'string'
    ? { key: inputThreat, type: 'URL' }
    : { ...(inputThreat || {}) };

  const indicator = String(threat.key || threat.content || '').trim();
  const type = String(threat.type || 'URL').toUpperCase().trim();

  // If input was a string indicator, lookup corresponding threat metadata from DB if provided
  const collection = getThreatCollection(options.customDb);
  if (collection && indicator) {
    try {
      const records = await collection.find({
        key: indicator,
        status: 'ACTIVE'
      }).toArray();
      if (records.length > 0) {
        threat = {
          ...records[0],
          metadata: {
            ...records[0].metadata,
            ...records.reduce((acc, curr) => ({ ...acc, ...(curr.metadata || {}) }), {})
          },
          sources: records.flatMap(r => r.sources || [])
        };
      }
    } catch {}
  }

  const correlations = [];
  const relatedIps = new Set();
  const relatedCidrs = new Set();
  const malwareFamilies = new Set();
  const threatActors = new Set();
  const campaigns = new Set();

  let feedConsensusCount = Array.isArray(threat.sources) ? threat.sources.length : 1;
  let correlatedMalware = threat.metadata?.malwarePrintable || threat.metadata?.malware_printable || threat.metadata?.malware || null;
  let associatedIp = threat.metadata?.ip || (net.isIP(indicator) ? indicator : null);
  let associatedCidr = null;

  if (associatedIp) relatedIps.add(associatedIp);
  if (threat.metadata?.threat_actor) threatActors.add(threat.metadata.threat_actor);
  if (threat.metadata?.threatActor) threatActors.add(threat.metadata.threatActor);
  if (threat.metadata?.campaign) campaigns.add(threat.metadata.campaign);

  if (correlatedMalware) {
    malwareFamilies.add(correlatedMalware);
  }

  // 1. IP & CIDR Correlation (Safeguard 8: metadata only, zero DNS lookups)
  for (const ip of Array.from(relatedIps)) {
    try {
      const ipRep = await lookupIpReputation(ip, {
        customDb: options.customDb,
        cidrIndex: options.cidrIndex
      });

      if (ipRep.matched) {
        if (ipRep.directMatch) {
          correlations.push({
            type: 'ASSOCIATED_IP',
            description: `Associated IP address ${ip} is flagged as malicious in threat_records`,
            source: ipRep.directMatch.source || 'intelligence_database',
            confidence: ipRep.directMatch.confidence || 0.9,
            evidence: { ip, riskScore: ipRep.directMatch.riskScore }
          });
          if (ipRep.directMatch.metadata?.malware_printable || ipRep.directMatch.metadata?.malware) {
            const mal = ipRep.directMatch.metadata.malware_printable || ipRep.directMatch.metadata.malware;
            malwareFamilies.add(mal);
          }
          if (ipRep.directMatch.metadata?.campaign) {
            campaigns.add(ipRep.directMatch.metadata.campaign);
          }
        }

        if (ipRep.cidrMatches.length > 0) {
          for (const cm of ipRep.cidrMatches) {
            relatedCidrs.add(cm.cidr);
          }
          const topCidr = ipRep.cidrMatches[0];
          associatedCidr = topCidr.cidr;
          correlations.push({
            type: 'MALICIOUS_CIDR',
            description: `IP ${ip} falls within known malicious network block ${topCidr.cidr} (${topCidr.sourceId || 'Spamhaus DROP'})`,
            source: topCidr.sourceId || 'spamhaus_drop',
            confidence: topCidr.confidence || 0.85,
            evidence: { cidr: topCidr.cidr, sblId: topCidr.sblId || topCidr.sourceRef }
          });
        }
      }
    } catch {}
  }

  // 2. Malware Family Correlation
  for (const mf of malwareFamilies) {
    correlations.push({
      type: 'MALWARE_FAMILY',
      description: `Indicator associated with known malware family "${mf}"`,
      source: threat.source || 'threatfox',
      confidence: threat.confidence || 0.9,
      evidence: { malware: mf }
    });
  }

  // 3. Threat Actor Correlation
  for (const ta of threatActors) {
    correlations.push({
      type: 'THREAT_ACTOR',
      description: `Threat attributed to adversary/campaign "${ta}"`,
      source: threat.source || 'intelligence_reports',
      confidence: 0.85,
      evidence: { threatActor: ta }
    });
  }

  // 4. Multi-Feed Agreement Correlation
  if (Array.isArray(threat.sources) && threat.sources.length >= 2) {
    const sourceNames = threat.sources.map(s => s.source).join(', ');
    correlations.push({
      type: 'MULTI_FEED_AGREEMENT',
      description: `Threat independently corroborated across ${threat.sources.length} intelligence providers (${sourceNames})`,
      source: 'multi_source_engine',
      confidence: Math.min(1.0, 0.85 + threat.sources.length * 0.05),
      evidence: { sources: threat.sources.map(s => s.source) }
    });
  }

  const hasCorrelations = correlations.length > 0 || relatedIps.size > 0 || relatedCidrs.size > 0;
  const correlationScore = relatedCidrs.size > 0 || malwareFamilies.size > 0 ? 5.0 : (hasCorrelations ? 4.8 : 0);

  return {
    correlated: hasCorrelations,
    primaryIndicator: indicator,
    indicator,
    type,
    hasCorrelations,
    correlationCount: correlations.length,
    correlations,
    relatedIps: Array.from(relatedIps),
    relatedCidrs: Array.from(relatedCidrs),
    malwareFamilies: Array.from(malwareFamilies),
    threatActors: Array.from(threatActors),
    campaigns: Array.from(campaigns),
    correlationScore,
    feedConsensusCount,
    correlatedMalware: Array.from(malwareFamilies)[0] || null,
    associatedIp,
    associatedCidr
  };
}
