/**
 * ScamShield AI - Spamhaus DROP Feed Adapter
 * License: Spamhaus DROP Terms - Commercial use permitted for threat defense with attribution.
 * Source: https://www.spamhaus.org/drop/
 * Copyright (c) The Spamhaus Project.
 */

import { BaseFeedAdapter } from './base.adapter.mjs';
import { calculateCidrRange } from '../cidr-matcher.mjs';

export const TRUSTED_SPAMHAUS_HOSTS = Object.freeze([
  'www.spamhaus.org',
  'spamhaus.org'
]);

export const DEFAULT_SPAMHAUS_DROP_V4 = 'https://www.spamhaus.org/drop/drop_v4.json';
export const DEFAULT_SPAMHAUS_DROP_V6 = 'https://www.spamhaus.org/drop/drop_v6.json';
export const DEFAULT_TIMEOUT_MS = 15000;

export class SpamhausDropAdapter extends BaseFeedAdapter {
  constructor(options = {}) {
    super({
      sourceId: 'spamhaus_drop',
      name: 'Spamhaus DROP',
      feedType: 'API_JSON',
      licenseType: 'Spamhaus DROP Terms',
      commercialAllowed: true,
      attributionRequired: true,
      attributionText: 'Spamhaus "Don\'t Route Or Peer" (DROP) List. Copyright (c) The Spamhaus Project. https://www.spamhaus.org/drop/',
      requiresApiKey: false
    }, options);
  }

  /**
   * Validates that an upstream URL belongs to trusted spamhaus.org host.
   * @param {string} rawUrl
   * @returns {URL}
   */
  static validateTrustedEndpoint(rawUrl) {
    let endpointUrl;
    try {
      endpointUrl = new URL(rawUrl);
    } catch {
      throw new Error('Malformed Spamhaus DROP feed endpoint URL.');
    }

    if (endpointUrl.protocol !== 'https:' || !TRUSTED_SPAMHAUS_HOSTS.includes(endpointUrl.hostname)) {
      throw new Error(`Untrusted Spamhaus endpoint rejected: ${endpointUrl.hostname}. Only spamhaus.org is permitted.`);
    }

    return endpointUrl;
  }

  /**
   * Safely fetches live Spamhaus DROP feed entries.
   * 
   * @param {number} [limit=100]
   * @param {Object} [runtimeOptions]
   * @returns {Promise<Array<Record<string, any>>>}
   */
  async fetchLive(limit = 100, runtimeOptions = {}) {
    this.checkLicensing(true);

    const safeLimit = Math.max(1, Math.min(5000, Number(limit) || 100));
    const timeoutMs = Number(runtimeOptions.timeoutMs) || DEFAULT_TIMEOUT_MS;
    const fetchFn = runtimeOptions.fetchFn || this.options.fetchFn || globalThis.fetch;

    if (typeof fetchFn !== 'function') {
      throw new Error('No fetch implementation available for Spamhaus DROP adapter.');
    }

    const rawTarget = runtimeOptions.endpointUrl || this.options.endpointUrl || DEFAULT_SPAMHAUS_DROP_V4;
    const endpointUrl = SpamhausDropAdapter.validateTrustedEndpoint(rawTarget);

    const controller = new AbortController();
    const timeoutTimer = setTimeout(() => controller.abort(), timeoutMs);

    try {
      const response = await fetchFn(endpointUrl.href, {
        method: 'GET',
        headers: {
          'Accept': 'application/json, text/plain',
          'User-Agent': 'ScamShield-AI-ThreatBot/1.0 (+https://scamsheild-ai-jhga.onrender.com)'
        },
        signal: controller.signal
      });

      if (!response || !response.ok) {
        throw new Error(`Spamhaus DROP feed HTTP error: ${response ? response.status : 'Unknown'}`);
      }

      const rawText = await response.text();
      return this.parse(rawText, { limit: safeLimit });
    } catch (err) {
      if (err.name === 'AbortError' || controller.signal?.aborted) {
        throw new Error(`Spamhaus DROP feed request timed out after ${timeoutMs}ms`);
      }
      throw new Error(`Spamhaus DROP network request failed: ${err.message}`);
    } finally {
      clearTimeout(timeoutTimer);
    }
  }

  /**
   * Parses raw Spamhaus DROP NDJSON or JSON lines into candidate threat records.
   * 
   * @param {string|Array<any>} rawData
   * @param {Object} [options]
   * @param {number} [options.limit]
   * @returns {Array<Record<string, any>>}
   */
  parse(rawData, options = {}) {
    let rows = [];

    if (Array.isArray(rawData)) {
      rows = rawData;
    } else if (typeof rawData === 'string') {
      const lines = rawData.trim().split(/\r?\n/);
      for (const line of lines) {
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith(';') || trimmed.startsWith('#')) continue;
        try {
          const parsed = JSON.parse(trimmed);
          rows.push(parsed);
        } catch {
          // Support classic text lines: <cidr> ; <sblid>
          const textMatch = trimmed.match(/^([0-9a-fA-F:.\/]+)\s*;\s*([A-Za-z0-9_-]+)/);
          if (textMatch) {
            rows.push({
              cidr: textMatch[1].trim(),
              sblid: textMatch[2].trim()
            });
          }
        }
      }
    } else if (typeof rawData === 'object' && rawData !== null) {
      rows = [rawData];
    }

    const limit = options.limit ? Math.min(rows.length, options.limit) : rows.length;
    const candidates = [];
    const seenCidrs = new Set();

    for (let i = 0; i < limit; i++) {
      const item = rows[i];
      if (!item || !item.cidr || typeof item.cidr !== 'string') continue;

      const cidr = item.cidr.trim();
      // Basic CIDR validation (IPv4 or IPv6 with prefix)
      if (!cidr.includes('/')) continue;

      if (seenCidrs.has(cidr)) continue;
      seenCidrs.add(cidr);

      const sblid = item.sblid ? String(item.sblid).trim() : 'SBL_UNKNOWN';
      const rir = item.rir ? String(item.rir).trim().toUpperCase() : 'UNKNOWN';

      let range = null;
      try {
        range = calculateCidrRange(cidr);
      } catch {
        continue;
      }

      // Phase 3.1 & Phase 4 CIDR Support:
      // In Phase 4, CIDR matching is performed via CidrIndex & network_ranges collection.
      // Stores computed numerical ranges for microsecond LPM queries.
      candidates.push({
        type: 'URL',
        key: range.cidr,
        riskScore: 4,
        riskLevel: 'HIGH_RISK',
        category: 'MALICIOUS_CIDR',
        title: `Spamhaus DROP Malicious CIDR (${range.cidr})`,
        description: `Stolen, hijacked or cybercrime-controlled network range. Direct advisory from Spamhaus DROP list (${sblid}, RIR: ${rir}).`,
        source: 'spamhaus_drop',
        sourceId: 'spamhaus_drop',
        sourceRef: sblid,
        verified: false,
        verificationStatus: 'UNVERIFIED',
        confidence: 0.85,
        status: 'ACTIVE',
        isEphemeral: true,
        tags: ['spamhaus', 'drop', 'malicious_cidr', rir.toLowerCase()].filter(Boolean),
        metadata: {
          cidr: range.cidr,
          version: range.version,
          prefix: range.prefix,
          startHex: range.startHex,
          endHex: range.endHex,
          startIp: range.startIp,
          endIp: range.endIp,
          sblid,
          rir,
          attribution: 'Copyright (c) The Spamhaus Project'
        }
      });
    }

    return candidates;
  }

  /**
   * Parses raw Spamhaus DROP payload into dedicated network_ranges documents.
   * @param {string|Array<any>} rawData
   * @param {Object} [options]
   * @returns {Array<Record<string, any>>}
   */
  parseNetworkRanges(rawData, options = {}) {
    const threatCandidates = this.parse(rawData, options);
    const now = new Date();

    return threatCandidates.map(c => ({
      cidr: c.metadata.cidr,
      version: c.metadata.version,
      prefix: c.metadata.prefix,
      startHex: c.metadata.startHex,
      endHex: c.metadata.endHex,
      startIp: c.metadata.startIp,
      endIp: c.metadata.endIp,
      sourceId: 'spamhaus_drop',
      sourceName: 'Spamhaus DROP',
      sblId: c.metadata.sblid,
      rir: c.metadata.rir,
      confidence: c.confidence,
      riskScore: c.riskScore,
      riskLevel: c.riskLevel,
      category: c.category,
      active: true,
      attribution: 'Copyright (c) The Spamhaus Project',
      sources: [
        {
          source: 'spamhaus_drop',
          sourceRef: c.metadata.sblid,
          confidence: c.confidence,
          lastSeen: now
        }
      ],
      createdAt: now,
      updatedAt: now
    }));
  }
}

