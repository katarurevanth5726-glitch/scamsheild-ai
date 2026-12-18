/**
 * ScamShield AI - Spamhaus DROP Feed Adapter
 * License: Spamhaus DROP Terms - Commercial use permitted for threat defense with attribution.
 * Source: https://www.spamhaus.org/drop/
 * Copyright (c) The Spamhaus Project.
 */

import { BaseFeedAdapter } from './base.adapter.mjs';
import { calculateCidrRange } from '../cidr-matcher.mjs';
import { DEFAULT_MAX_SIZE_BYTES, cancelResponseBody, readResponseTextWithLimit } from '../feed-fetcher.service.mjs';

export const TRUSTED_SPAMHAUS_HOSTS = Object.freeze([
  'www.spamhaus.org',
  'spamhaus.org'
]);

export const DEFAULT_SPAMHAUS_DROP_V4 = 'https://www.spamhaus.org/drop/drop_v4.json';
export const DEFAULT_SPAMHAUS_DROP_V6 = 'https://www.spamhaus.org/drop/drop_v6.json';
export const DEFAULT_TIMEOUT_MS = 15000;
export const DEFAULT_MAX_PARSE_RECORDS = 5000;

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
        await cancelResponseBody(response);
        throw new Error(`Spamhaus DROP feed HTTP error: ${response ? response.status : 'Unknown'}`);
      }

      const maxSizeBytes = Number(runtimeOptions.maxSizeBytes) > 0
        ? Number(runtimeOptions.maxSizeBytes)
        : DEFAULT_MAX_SIZE_BYTES;
      const { text: rawText } = await readResponseTextWithLimit(response, maxSizeBytes, {
        abortController: controller
      });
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
   * Internal single-pass parser supporting NDJSON, classic text lines, arrays, or single objects
   * without allocating full intermediate line/row arrays.
   *
   * @param {string|Array<any>|Record<string, any>} rawData
   * @param {Object} [options]
   * @param {boolean} [asNetworkRange=false]
   * @returns {Array<Record<string, any>>}
   */
  _parseInternal(rawData, options = {}, asNetworkRange = false) {
    const limit = Number(options.limit) > 0
      ? Math.min(DEFAULT_MAX_PARSE_RECORDS, Math.floor(Number(options.limit)))
      : DEFAULT_MAX_PARSE_RECORDS;
    const results = [];
    const seenCidrs = new Set();
    const now = asNetworkRange ? new Date() : null;

    const processEntry = (item) => {
      if (results.length >= limit) return false;
      if (!item || !item.cidr || typeof item.cidr !== 'string') return true;

      const cidr = item.cidr.trim();
      if (!cidr.includes('/') || seenCidrs.has(cidr)) return true;

      let range = null;
      try {
        range = calculateCidrRange(cidr);
      } catch {
        return true;
      }

      seenCidrs.add(cidr);
      const sblid = item.sblid ? String(item.sblid).trim() : 'SBL_UNKNOWN';
      const rir = item.rir ? String(item.rir).trim().toUpperCase() : 'UNKNOWN';

      if (asNetworkRange) {
        results.push({
          cidr: range.cidr,
          version: range.version,
          prefix: range.prefix,
          startHex: range.startHex,
          endHex: range.endHex,
          startIp: range.startIp,
          endIp: range.endIp,
          sourceId: 'spamhaus_drop',
          sourceName: 'Spamhaus DROP',
          sblId: sblid,
          rir,
          confidence: 0.85,
          riskScore: 4,
          riskLevel: 'HIGH_RISK',
          category: 'MALICIOUS_CIDR',
          active: true,
          attribution: 'Copyright (c) The Spamhaus Project',
          sources: [
            {
              source: 'spamhaus_drop',
              sourceRef: sblid,
              confidence: 0.85,
              lastSeen: now
            }
          ],
          createdAt: now,
          updatedAt: now
        });
      } else {
        results.push({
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

      return results.length < limit;
    };

    if (Array.isArray(rawData)) {
      for (let i = 0; i < rawData.length; i++) {
        if (!processEntry(rawData[i])) break;
      }
    } else if (typeof rawData === 'string') {
      let pos = 0;
      const len = rawData.length;
      while (pos < len && results.length < limit) {
        const nextNl = rawData.indexOf('\n', pos);
        const end = nextNl === -1 ? len : nextNl;
        const trimmed = rawData.slice(pos, end).trim();
        pos = end + 1;

        if (!trimmed || trimmed.startsWith(';') || trimmed.startsWith('#')) continue;
        try {
          const parsed = JSON.parse(trimmed);
          if (Array.isArray(parsed)) {
            for (const entry of parsed) {
              if (!processEntry(entry)) break;
            }
          } else {
            processEntry(parsed);
          }
        } catch {
          const textMatch = trimmed.match(/^([0-9a-fA-F:.\/]+)\s*;\s*([A-Za-z0-9_-]+)/);
          if (textMatch) {
            processEntry({
              cidr: textMatch[1].trim(),
              sblid: textMatch[2].trim()
            });
          }
        }
      }
    } else if (typeof rawData === 'object' && rawData !== null) {
      processEntry(rawData);
    }

    seenCidrs.clear();
    return results;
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
    return this._parseInternal(rawData, options, false);
  }

  /**
   * Parses raw Spamhaus DROP payload directly into dedicated network_ranges documents.
   * @param {string|Array<any>} rawData
   * @param {Object} [options]
   * @returns {Array<Record<string, any>>}
   */
  parseNetworkRanges(rawData, options = {}) {
    return this._parseInternal(rawData, options, true);
  }
}

