/**
 * ScamShield AI - Phishing.Database Feed Adapter
 * License: MIT License - Commercial use permitted with attribution.
 * Source: https://github.com/Phishing-Database/Phishing.Database
 * Copyright (c) Mitchell Krog, Nissar Chababy, Phishing.Database Contributors.
 */

import { BaseFeedAdapter } from './base.adapter.mjs';
import { normalizeThreatKey } from '../intelligence.service.mjs';
import { THREAT_CATEGORIES } from '../../db/threat.schema.mjs';
import { DEFAULT_MAX_SIZE_BYTES, cancelResponseBody } from '../feed-fetcher.service.mjs';

export const TRUSTED_GITHUB_HOSTS = Object.freeze([
  'raw.githubusercontent.com',
  'github.com'
]);

export const DEFAULT_PHISHING_DB_DOMAINS = 'https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-domains-ACTIVE.txt';
export const DEFAULT_PHISHING_DB_IPS = 'https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-IPs-ACTIVE.txt';
export const DEFAULT_PHISHING_DB_LINKS = 'https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-links-ACTIVE.txt';
export const DEFAULT_TIMEOUT_MS = 20000;
export const MAX_LINE_BUFFER = 20000;
export const DEFAULT_MAX_PARSE_RECORDS = 5000;

export class PhishingDatabaseAdapter extends BaseFeedAdapter {
  constructor(options = {}) {
    super({
      sourceId: 'phishing_database',
      name: 'Phishing.Database',
      feedType: 'TEXT_FEED',
      licenseType: 'MIT',
      commercialAllowed: true,
      attributionRequired: true,
      attributionText: 'Data provided by Phishing.Database (Copyright (c) Mitchell Krog, Nissar Chababy, Phishing.Database Contributors under MIT License)',
      requiresApiKey: false
    }, options);
  }

  /**
   * Validates that an upstream URL belongs to trusted raw GitHub host.
   * @param {string} rawUrl
   * @returns {URL}
   */
  static validateTrustedEndpoint(rawUrl) {
    let endpointUrl;
    try {
      endpointUrl = new URL(rawUrl);
    } catch {
      throw new Error('Malformed Phishing.Database feed endpoint URL.');
    }

    if (endpointUrl.protocol !== 'https:' || !TRUSTED_GITHUB_HOSTS.includes(endpointUrl.hostname)) {
      throw new Error(`Untrusted Phishing.Database endpoint rejected: ${endpointUrl.hostname}. Only raw.githubusercontent.com is permitted.`);
    }

    return endpointUrl;
  }

  /**
   * Safely fetches live Phishing.Database feed entries.
   * Supports stream-aborting once target line count is satisfied to prevent excessive bandwidth usage.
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
      throw new Error('No fetch implementation available for Phishing.Database adapter.');
    }

    const rawTarget = runtimeOptions.endpointUrl || this.options.endpointUrl || DEFAULT_PHISHING_DB_DOMAINS;
    const endpointUrl = PhishingDatabaseAdapter.validateTrustedEndpoint(rawTarget);

    const controller = new AbortController();
    const timeoutTimer = setTimeout(() => controller.abort(), timeoutMs);
    const maxSizeBytes = Number(runtimeOptions.maxSizeBytes) > 0
      ? Number(runtimeOptions.maxSizeBytes)
      : DEFAULT_MAX_SIZE_BYTES;
    let rawText = '';
    let truncatedEarly = false;

    try {
      const response = await fetchFn(endpointUrl.href, {
        method: 'GET',
        headers: {
          'Accept': 'text/plain',
          'User-Agent': 'ScamShield-AI-ThreatBot/1.0 (+https://scamsheild-ai-jhga.onrender.com)'
        },
        signal: controller.signal
      });

      if (!response || !response.ok) {
        await cancelResponseBody(response);
        throw new Error(`Phishing.Database feed HTTP error: ${response ? response.status : 'Unknown'}`);
      }

      // Stream text reader with safe early-break and byte ceiling
      if (response.body && typeof response.body.getReader === 'function') {
        const reader = response.body.getReader();
        const decoder = new TextDecoder('utf-8');
        let linesCount = 0;
        let totalBytes = 0;

        try {
          while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            if (!value) continue;

            totalBytes += value.byteLength ?? Buffer.byteLength(value);
            if (totalBytes > maxSizeBytes) {
              rawText = '';
              try { await reader.cancel('Payload size limit exceeded'); } catch {}
              controller.abort();
              throw new Error(`Phishing.Database feed exceeded maximum size limit (${maxSizeBytes} bytes).`);
            }

            const chunk = decoder.decode(value, { stream: true });
            rawText += chunk;
            for (let i = 0; i < chunk.length; i++) {
              if (chunk.charCodeAt(i) === 10) linesCount++;
            }
            if (linesCount >= safeLimit * 3) {
              truncatedEarly = true;
              try { await reader.cancel('Target line limit reached'); } catch {}
              controller.abort();
              break;
            }
          }
        } catch (readErr) {
          if (readErr.name !== 'AbortError' && !controller.signal.aborted) {
            throw readErr;
          }
        }
      } else {
        rawText = await response.text();
        if (Buffer.byteLength(rawText, 'utf8') > maxSizeBytes) {
          rawText = '';
          throw new Error(`Phishing.Database feed exceeded maximum size limit (${maxSizeBytes} bytes).`);
        }
      }

      const parsed = this.parse(rawText, { limit: safeLimit, sourceUrl: endpointUrl.href });
      rawText = '';
      return parsed;
    } catch (err) {
      if (truncatedEarly && rawText && rawText.length > 50) {
        const parsed = this.parse(rawText, { limit: safeLimit, sourceUrl: endpointUrl.href });
        rawText = '';
        return parsed;
      }
      rawText = '';
      if (err.name === 'AbortError' || controller.signal?.aborted) {
        throw new Error(`Phishing.Database feed request timed out after ${timeoutMs}ms`);
      }
      throw new Error(`Phishing.Database network request failed: ${err.message}`);
    } finally {
      clearTimeout(timeoutTimer);
    }
  }

  /**
   * Parses raw line-delimited text into candidate threat records without splitting into a full lines array.
   * NEVER visits target URLs or domains.
   * 
   * @param {string} rawText
   * @param {Object} [options]
   * @param {number} [options.limit]
   * @param {string} [options.sourceUrl]
   * @returns {Array<Record<string, any>>}
   */
  parse(rawText, options = {}) {
    if (typeof rawText !== 'string' || !rawText.trim()) {
      return [];
    }

    const limit = Number(options.limit) > 0
      ? Math.min(DEFAULT_MAX_PARSE_RECORDS, Math.floor(Number(options.limit)))
      : DEFAULT_MAX_PARSE_RECORDS;
    const candidates = [];
    const seenKeys = new Set();
    const sourceUrl = options.sourceUrl || '';
    const isInactiveFeed = sourceUrl.toLowerCase().includes('inactive');

    let pos = 0;
    const len = rawText.length;

    while (pos < len && candidates.length < limit) {
      const nextNl = rawText.indexOf('\n', pos);
      const end = nextNl === -1 ? len : nextNl;
      const line = rawText.slice(pos, end).trim();
      pos = end + 1;

      if (!line || line.startsWith('#')) continue;

      let key = null;
      let category = THREAT_CATEGORIES.PHISHING_DOMAIN;
      let title = '';
      let description = '';

      // Check if line is an IPv4 or IPv6 address
      const isIPv4 = /^(\d{1,3}\.){3}\d{1,3}$/.test(line);
      const isIPv6 = line.includes(':') && !line.includes('/') && !line.startsWith('http');

      if (isIPv4 || isIPv6) {
        key = line.toLowerCase();
        category = 'MALICIOUS_IP';
        title = `Confirmed phishing host IP (${line})`;
        description = `Malicious IP address associated with active phishing campaigns. Identified by Phishing.Database.`;
      } else {
        // Treat as URL or Domain
        let urlTarget = line;
        if (!/^https?:\/\//i.test(line)) {
          urlTarget = `http://${line}`;
        }

        const parseResult = BaseFeedAdapter.safeParseTargetUrl(urlTarget);
        if (!parseResult.valid) continue;

        const norm = normalizeThreatKey('URL', urlTarget);
        if (!norm.primaryKey) continue;
        key = norm.primaryKey;

        category = THREAT_CATEGORIES.PHISHING_DOMAIN;
        title = `Confirmed phishing domain: ${key}`;
        description = `Active phishing infrastructure verified and tracked in Phishing.Database community list.`;
      }

      if (seenKeys.has(key)) continue;
      seenKeys.add(key);

      // Phase 3.1 Verification Policy: Open community aggregator records without
      // independent multi-engine detonation logs are treated as high-confidence unverified heuristics.
      const verified = false;
      const verificationStatus = 'UNVERIFIED';
      const status = isInactiveFeed ? 'RESOLVED' : 'ACTIVE';
      const riskScore = isInactiveFeed ? 2 : 4;
      const riskLevel = 'SUSPICIOUS';
      const confidence = 0.50;

      candidates.push({
        type: 'URL',
        key,
        riskScore,
        riskLevel,
        category,
        title,
        description,
        source: 'phishing_database',
        sourceId: 'phishing_database',
        sourceRef: `phishdb_${key}`,
        verified,
        verificationStatus,
        confidence,
        status,
        isEphemeral: true, // Safeguard 3: non-destructive TTL safe
        tags: ['phishing_database', 'phishing', category.toLowerCase()].filter(Boolean),
        metadata: {
          rawEntry: line,
          feedSection: isIPv4 || isIPv6 ? 'ips' : 'domains',
          license: 'MIT',
          attribution: 'Mitchell Krog / Nissar Chababy / Phishing.Database'
        }
      });
    }

    seenKeys.clear();
    return candidates;
  }
}

