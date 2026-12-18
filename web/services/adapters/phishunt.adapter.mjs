/**
 * ScamShield AI - Phishunt Feed Adapter
 * License: CC0 1.0 Universal (Public Domain) - Commercial use allowed.
 * Hourly updated phishing domain intelligence feed from Phishunt.io.
 */

import { BaseFeedAdapter } from './base.adapter.mjs';
import { normalizeThreatKey } from '../intelligence.service.mjs';
import { THREAT_CATEGORIES } from '../../db/threat.schema.mjs';
import { DEFAULT_MAX_SIZE_BYTES, cancelResponseBody, readResponseTextWithLimit } from '../feed-fetcher.service.mjs';

export const TRUSTED_PHISHUNT_HOSTS = Object.freeze([
  'phishunt.io',
  'api.phishunt.io'
]);

export const DEFAULT_PHISHUNT_FEED = 'https://phishunt.io/feed.json';
export const PHISHUNT_DOMAINS_API = 'https://phishunt.io/api/v1/domains';
export const DEFAULT_TIMEOUT_MS = 15000;
export const MAX_RESPONSE_SIZE = DEFAULT_MAX_SIZE_BYTES; // 8 MB safeguard

export class PhishuntAdapter extends BaseFeedAdapter {
  constructor(options = {}) {
    super({
      sourceId: 'phishunt',
      name: 'Phishunt',
      feedType: 'API_JSON',
      licenseType: 'CC0-1.0',
      commercialAllowed: true,
      attributionRequired: false,
      attributionText: 'Data provided by Phishunt (https://phishunt.io) under CC0 1.0 Universal',
      requiresApiKey: false
    }, options);
  }

  /**
   * Validates that an upstream URL belongs to trusted phishunt hosts over HTTPS.
   * @param {string} rawUrl
   * @returns {URL}
   */
  static validateTrustedEndpoint(rawUrl) {
    let endpointUrl;
    try {
      endpointUrl = new URL(rawUrl);
    } catch {
      throw new Error('Malformed Phishunt feed endpoint URL.');
    }

    if (endpointUrl.protocol !== 'https:' || !TRUSTED_PHISHUNT_HOSTS.includes(endpointUrl.hostname)) {
      throw new Error(`Untrusted Phishunt feed endpoint rejected: ${endpointUrl.hostname}. Only trusted phishunt.io hosts are permitted.`);
    }

    return endpointUrl;
  }

  /**
   * Safely fetches live Phishunt feed entries.
   * NEVER visits destination target URLs.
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
      throw new Error('No fetch implementation available for Phishunt adapter.');
    }

    const rawTarget = runtimeOptions.endpointUrl || this.options.endpointUrl || DEFAULT_PHISHUNT_FEED;
    const endpointUrl = PhishuntAdapter.validateTrustedEndpoint(rawTarget);

    const controller = new AbortController();
    const timeoutTimer = setTimeout(() => controller.abort(), timeoutMs);

    try {
      const response = await fetchFn(endpointUrl.href, {
        method: 'GET',
        headers: {
          'Accept': 'application/json',
          'User-Agent': 'ScamShield-AI-ThreatBot/1.0 (+https://scamsheild-ai-jhga.onrender.com)'
        },
        signal: controller.signal
      });

      if (!response || !response.ok) {
        await cancelResponseBody(response);
        throw new Error(`Phishunt feed HTTP error: ${response ? response.status : 'Unknown'}`);
      }

      const maxSizeBytes = Number(runtimeOptions.maxSizeBytes) > 0
        ? Number(runtimeOptions.maxSizeBytes)
        : MAX_RESPONSE_SIZE;
      let payload;
      if (response.body || typeof response.text === 'function') {
        let { text } = await readResponseTextWithLimit(response, maxSizeBytes, { abortController: controller });
        payload = JSON.parse(text);
        text = null;
      } else if (typeof response.json === 'function') {
        payload = await response.json();
      } else {
        throw new Error('Phishunt response does not expose JSON payload.');
      }

      const parsed = this.parse(payload, { limit: safeLimit });
      payload = null;
      return parsed;
    } catch (err) {
      if (err.name === 'AbortError' || controller.signal?.aborted) {
        throw new Error(`Phishunt feed request timed out after ${timeoutMs}ms`);
      }
      throw new Error(`Phishunt network request failed: ${err.message}`);
    } finally {
      clearTimeout(timeoutTimer);
    }
  }

  /**
   * Parses raw Phishunt JSON payload into standardized threat candidate records.
   * NEVER visits target URLs.
   * 
   * @param {any} rawData
   * @param {Object} [options]
   * @param {number} [options.limit]
   * @returns {Array<Record<string, any>>}
   */
  parse(rawData, options = {}) {
    let items = [];
    if (Array.isArray(rawData)) {
      items = rawData;
    } else if (rawData && Array.isArray(rawData.results)) {
      items = rawData.results;
    } else {
      return [];
    }

    const maxItems = options.limit ? Math.min(items.length, options.limit) : items.length;
    const candidates = [];
    const seenKeys = new Set();

    for (let i = 0; i < maxItems; i++) {
      const item = items[i];
      if (!item) continue;

      const rawUrl = item.url || (item.domain ? `http://${item.domain}` : null);
      if (!rawUrl) continue;

      const parseResult = BaseFeedAdapter.safeParseTargetUrl(rawUrl);
      if (!parseResult.valid) continue;

      const norm = normalizeThreatKey('URL', rawUrl);
      if (!norm.primaryKey) continue;

      if (seenKeys.has(norm.primaryKey)) continue;
      seenKeys.add(norm.primaryKey);

      // Data classification per Phase C & 3.1 Verification Policy:
      // Source reputation alone does not imply independent verification.
      // Require multi-engine upstream corroboration (Google Safe Browsing, OpenPhish, or PhishTank).
      const verdict = String(item.verdict || '').toLowerCase();
      const isUpstreamConfirmed = Boolean(
        item.malicious_google ||
        item.malicious_openphish ||
        item.malicious_phishtank
      );

      const isNoise = verdict === 'noise';

      let verified = false;
      let verificationStatus = 'UNVERIFIED';
      let riskScore = 3;
      let riskLevel = 'SUSPICIOUS';
      let confidence = 0.60;
      let category = THREAT_CATEGORIES.PHISHING_DOMAIN;

      if (isUpstreamConfirmed) {
        verified = true;
        verificationStatus = 'VERIFIED';
        riskScore = 5;
        riskLevel = 'HIGH_RISK';
        confidence = 0.90;
        category = THREAT_CATEGORIES.PHISHING_DOMAIN;
      } else if (verdict === 'critical' || verdict === 'high') {
        // High heuristic score from Phishunt alone without independent corroboration
        verified = false;
        verificationStatus = 'UNVERIFIED';
        riskScore = 4;
        riskLevel = 'SUSPICIOUS';
        confidence = 0.75;
        category = THREAT_CATEGORIES.PHISHING_DOMAIN;
      } else if (isNoise) {
        verified = false;
        verificationStatus = 'UNVERIFIED';
        riskScore = 1;
        riskLevel = 'LOW';
        confidence = 0.30;
        category = THREAT_CATEGORIES.PHISHING_DOMAIN;
      }

      const targetCompany = item.company ? String(item.company).trim() : 'Unknown';
      const title = verified
        ? `Confirmed phishing domain targeting ${targetCompany} (Phishunt #${item.uuid ? item.uuid.slice(0, 8) : 'N/A'})`
        : `Suspicious phishing domain targeting ${targetCompany} (Phishunt heuristic)`;

      const description = `Phishing intelligence from Phishunt. Target: ${targetCompany}. Verdict: ${verdict || 'unspecified'}. Score: ${item.score ?? 'N/A'}. IP: ${item.ip || 'Unknown'}. Country: ${item.country || 'Unknown'}.`;

      // Timestamps from source when supplied
      let firstSeen = item.first_seen ? new Date(item.first_seen) : undefined;
      if (firstSeen && isNaN(firstSeen.getTime())) firstSeen = undefined;

      let lastSeen = item.date ? new Date(item.date) : undefined;
      if (lastSeen && isNaN(lastSeen.getTime())) lastSeen = undefined;

      candidates.push({
        type: 'URL',
        key: norm.primaryKey,
        riskScore,
        riskLevel,
        category,
        title,
        description,
        source: 'phishunt',
        sourceId: 'phishunt',
        sourceRef: item.uuid ? String(item.uuid) : null,
        verified,
        verificationStatus,
        confidence,
        status: 'ACTIVE',
        isEphemeral: !verified, // Safely allow TTL for unverified heuristics
        firstSeen,
        lastSeen,
        tags: ['phishunt', 'phishing', targetCompany.toLowerCase().replace(/[^a-z0-9]/g, '_'), verdict].filter(Boolean),
        metadata: {
          uuid: item.uuid || null,
          domain: item.domain || null,
          targetCompany,
          ip: item.ip || null,
          country: item.country || null,
          asn: item.asn || null,
          verdict,
          score: item.score ?? null,
          upstreamEngines: {
            google: Boolean(item.malicious_google),
            openphish: Boolean(item.malicious_openphish),
            phishtank: Boolean(item.malicious_phishtank),
            tweetfeed: Boolean(item.malicious_tweetfeed),
            urlscan: Boolean(item.malicious_urlscan)
          },
          alternateKeys: norm.alternateKeys
        }
      });
    }

    return candidates;
  }
}

