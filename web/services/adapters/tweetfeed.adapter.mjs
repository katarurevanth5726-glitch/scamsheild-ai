/**
 * ScamShield AI - TweetFeed Feed Adapter
 * License: CC0 1.0 Universal (Public Domain) - Commercial use allowed.
 * Source: https://github.com/0xDanielLopez/TweetFeed
 * Aggregates OSINT threat indicators shared by infosec researchers on Twitter/X.
 */

import { BaseFeedAdapter } from './base.adapter.mjs';
import { normalizeThreatKey } from '../intelligence.service.mjs';
import { THREAT_CATEGORIES } from '../../db/threat.schema.mjs';
import { splitCsvLine } from './urlhaus.adapter.mjs';
import { DEFAULT_MAX_SIZE_BYTES, cancelResponseBody, readResponseTextWithLimit } from '../feed-fetcher.service.mjs';

export const TRUSTED_TWEETFEED_HOSTS = Object.freeze([
  'raw.githubusercontent.com',
  'github.com'
]);

export const DEFAULT_TWEETFEED_TODAY = 'https://raw.githubusercontent.com/0xDanielLopez/TweetFeed/master/today.csv';
export const DEFAULT_TWEETFEED_WEEK = 'https://raw.githubusercontent.com/0xDanielLopez/TweetFeed/master/week.csv';
export const DEFAULT_TIMEOUT_MS = 15000;
export const DEFAULT_MAX_PARSE_RECORDS = 5000;

export class TweetFeedAdapter extends BaseFeedAdapter {
  constructor(options = {}) {
    super({
      sourceId: 'tweetfeed',
      name: 'TweetFeed',
      feedType: 'CSV_FEED',
      licenseType: 'CC0-1.0',
      commercialAllowed: true,
      attributionRequired: false,
      attributionText: 'Data provided by TweetFeed (https://tweetfeed.live / Daniel Lopez) under CC0 1.0 Universal',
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
      throw new Error('Malformed TweetFeed endpoint URL.');
    }

    if (endpointUrl.protocol !== 'https:' || !TRUSTED_TWEETFEED_HOSTS.includes(endpointUrl.hostname)) {
      throw new Error(`Untrusted TweetFeed endpoint rejected: ${endpointUrl.hostname}. Only raw.githubusercontent.com is permitted.`);
    }

    return endpointUrl;
  }

  /**
   * Safely fetches live TweetFeed entries.
   * 
   * @param {number} [limit=100]
   * @param {Object} [runtimeOptions]
   * @returns {Promise<Array<Record<string, any>>>}
   */
  async fetchLive(limit = 100, runtimeOptions = {}) {
    this.checkLicensing(true);

    const safeLimit = Math.max(1, Math.min(2500, Number(limit) || 100));
    const timeoutMs = Number(runtimeOptions.timeoutMs) || DEFAULT_TIMEOUT_MS;
    const fetchFn = runtimeOptions.fetchFn || this.options.fetchFn || globalThis.fetch;

    if (typeof fetchFn !== 'function') {
      throw new Error('No fetch implementation available for TweetFeed adapter.');
    }

    const rawTarget = runtimeOptions.endpointUrl || this.options.endpointUrl || DEFAULT_TWEETFEED_TODAY;
    const endpointUrl = TweetFeedAdapter.validateTrustedEndpoint(rawTarget);

    const controller = new AbortController();
    const timeoutTimer = setTimeout(() => controller.abort(), timeoutMs);

    try {
      const response = await fetchFn(endpointUrl.href, {
        method: 'GET',
        headers: {
          'Accept': 'text/plain, text/csv',
          'User-Agent': 'ScamShield-AI-ThreatBot/1.0 (+https://scamsheild-ai-jhga.onrender.com)'
        },
        signal: controller.signal
      });

      if (!response || !response.ok) {
        await cancelResponseBody(response);
        throw new Error(`TweetFeed feed HTTP error: ${response ? response.status : 'Unknown'}`);
      }

      const maxSizeBytes = Number(runtimeOptions.maxSizeBytes) > 0
        ? Number(runtimeOptions.maxSizeBytes)
        : DEFAULT_MAX_SIZE_BYTES;
      const { text: rawCsv } = await readResponseTextWithLimit(response, maxSizeBytes, {
        abortController: controller,
        maxLines: safeLimit * 3
      });
      const parsed = this.parse(rawCsv, { limit: safeLimit });
      return parsed;
    } catch (err) {
      if (err.name === 'AbortError' || controller.signal?.aborted) {
        throw new Error(`TweetFeed feed request timed out after ${timeoutMs}ms`);
      }
      throw new Error(`TweetFeed network request failed: ${err.message}`);
    } finally {
      clearTimeout(timeoutTimer);
    }
  }

  /**
   * Parses raw TweetFeed CSV text into candidate threat records without splitting into a full lines array.
   * Format: date, user, type, value, tags, tweet_url
   * 
   * @param {string} rawCsv
   * @param {Object} [options]
   * @param {number} [options.limit]
   * @returns {Array<Record<string, any>>}
   */
  parse(rawCsv, options = {}) {
    if (typeof rawCsv !== 'string' || !rawCsv.trim()) {
      return [];
    }

    const limit = Number(options.limit) > 0
      ? Math.min(DEFAULT_MAX_PARSE_RECORDS, Math.floor(Number(options.limit)))
      : DEFAULT_MAX_PARSE_RECORDS;
    const candidates = [];
    const seenKeys = new Set();

    let pos = 0;
    const len = rawCsv.length;

    while (pos < len && candidates.length < limit) {
      const nextNl = rawCsv.indexOf('\n', pos);
      const end = nextNl === -1 ? len : nextNl;
      const line = rawCsv.slice(pos, end).trim();
      pos = end + 1;

      if (!line || line.startsWith('#')) continue;

      const fields = splitCsvLine(line);
      if (fields.length < 4) continue;

      const [dateStr, user, entryType, value, rawTags = '', tweetUrl = ''] = fields;
      if (!value || !entryType) continue;

      const lowerType = entryType.toLowerCase().trim();
      let threatType = 'URL';
      let key = null;
      let category = THREAT_CATEGORIES.PHISHING_DOMAIN;

      const tagsList = rawTags.toLowerCase().split(/\s+/).filter(Boolean);
      const isMalware = tagsList.some(t => t.includes('malware') || t.includes('ransomware') || t.includes('stealer'));
      const isPhishing = tagsList.some(t => t.includes('phish') || t.includes('scam'));

      if (lowerType === 'url') {
        const parseResult = BaseFeedAdapter.safeParseTargetUrl(value);
        if (!parseResult.valid) continue;

        const norm = normalizeThreatKey('URL', value);
        if (!norm.primaryKey) continue;
        key = norm.primaryKey;
        threatType = 'URL';
        category = isMalware ? 'MALWARE_DISTRIBUTION' : THREAT_CATEGORIES.PHISHING_DOMAIN;
      } else if (lowerType === 'domain') {
        const cleanDomain = value.toLowerCase().replace(/^www\./, '').trim();
        if (!cleanDomain || cleanDomain.includes(' ')) continue;
        key = cleanDomain;
        threatType = 'URL';
        category = isMalware ? 'MALWARE_DISTRIBUTION' : THREAT_CATEGORIES.PHISHING_DOMAIN;
      } else if (lowerType === 'ip') {
        key = value.trim();
        threatType = 'URL';
        category = 'MALICIOUS_IP';
      } else if (lowerType === 'sha256' || lowerType === 'md5') {
        key = `${lowerType}:${value.toLowerCase().trim()}`;
        threatType = 'MESSAGE';
        category = 'MALICIOUS_HASH';
      } else {
        // Unknown indicator type
        continue;
      }

      if (seenKeys.has(key)) continue;
      seenKeys.add(key);

      // TweetFeed is crowdsourced OSINT without central verification:
      // In accordance with Phase B & C requirements, records are strictly UNVERIFIED / SUSPICIOUS
      const verified = false;
      const verificationStatus = 'UNVERIFIED';
      const riskScore = 3;
      const riskLevel = 'SUSPICIOUS';
      const confidence = 0.65;

      let firstSeen = dateStr ? new Date(dateStr) : undefined;
      if (firstSeen && isNaN(firstSeen.getTime())) firstSeen = undefined;
      const lastSeen = firstSeen;

      candidates.push({
        type: threatType,
        key,
        riskScore,
        riskLevel,
        category,
        title: `Crowdsourced indicator: ${key} (${entryType})`,
        description: `OSINT threat reported by @${user || 'researcher'} on X/Twitter. Tags: ${rawTags || 'none'}. Ref: ${tweetUrl || 'TweetFeed'}.`,
        source: 'tweetfeed',
        sourceId: 'tweetfeed',
        sourceRef: tweetUrl || `tweetfeed_${user}_${dateStr}`,
        verified,
        verificationStatus,
        confidence,
        status: 'ACTIVE',
        isEphemeral: true, // Safe TTL allowed for unverified OSINT
        firstSeen,
        lastSeen,
        tags: ['tweetfeed', 'osint', lowerType, ...tagsList.map(t => t.replace(/^#/, ''))].filter(Boolean),
        metadata: {
          reporter: user || null,
          tweetUrl: tweetUrl || null,
          rawType: entryType,
          rawValue: value,
          tags: tagsList
        }
      });
    }

    return candidates;
  }
}

