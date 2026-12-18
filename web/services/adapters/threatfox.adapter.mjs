/**
 * ScamShield AI - ThreatFox Feed Adapter (abuse.ch)
 * License: CC0 1.0 Universal (Public Domain) - Commercial use allowed.
 * Source: https://threatfox.abuse.ch/
 * 
 * Ingests malware Indicators of Compromise (IOCs) including domains, URLs, IPs, and file hashes.
 * Requires authenticated abuse.ch API key via environment variable THREATFOX_AUTH_KEY.
 */

import { BaseFeedAdapter } from './base.adapter.mjs';
import { normalizeIndicator, INDICATOR_TYPES } from '../indicator-normalizer.mjs';
import { THREAT_CATEGORIES } from '../../db/threat.schema.mjs';
import { DEFAULT_MAX_SIZE_BYTES, cancelResponseBody, readResponseTextWithLimit } from '../feed-fetcher.service.mjs';

export const TRUSTED_THREATFOX_HOSTS = Object.freeze([
  'threatfox-api.abuse.ch',
  'threatfox.abuse.ch'
]);

export const DEFAULT_THREATFOX_ENDPOINT = 'https://threatfox-api.abuse.ch/1/';
export const DEFAULT_TIMEOUT_MS = 15000;
export const MAX_IOC_LIMIT = 2500;

export class ThreatFoxAdapter extends BaseFeedAdapter {
  constructor(options = {}) {
    super({
      sourceId: 'threatfox',
      name: 'ThreatFox (abuse.ch)',
      feedType: 'API_JSON',
      licenseType: 'CC0-1.0',
      commercialAllowed: true,
      attributionRequired: false,
      attributionText: 'Data provided by ThreatFox (abuse.ch) under CC0 1.0 Universal',
      requiresApiKey: true,
      apiKeyEnvVar: 'THREATFOX_AUTH_KEY'
    }, options);
  }

  /**
   * Validates that an upstream URL belongs to trusted abuse.ch ThreatFox host over HTTPS.
   * @param {string} rawUrl
   * @returns {URL}
   */
  static validateTrustedEndpoint(rawUrl) {
    let endpointUrl;
    try {
      endpointUrl = new URL(rawUrl);
    } catch {
      throw new Error('Malformed ThreatFox feed endpoint URL.');
    }

    if (endpointUrl.protocol !== 'https:' || !TRUSTED_THREATFOX_HOSTS.includes(endpointUrl.hostname)) {
      throw new Error(`Untrusted ThreatFox feed endpoint rejected: ${endpointUrl.hostname}. Only trusted abuse.ch hosts are permitted.`);
    }

    return endpointUrl;
  }

  /**
   * Maps ThreatFox threat/malware types to ScamShield threat categories.
   * @param {string} [threatType='']
   * @param {string} [malware='']
   * @param {string[]} [tags=[]]
   * @returns {string}
   */
  mapCategory(threatType = '', malware = '', tags = []) {
    const combined = `${threatType} ${malware} ${(tags || []).join(' ')}`.toLowerCase();

    if (combined.includes('apk') || combined.includes('android') || combined.includes('spyware')) {
      return THREAT_CATEGORIES.MALICIOUS_APK;
    }
    if (combined.includes('stealer') || combined.includes('credential') || combined.includes('phish')) {
      return THREAT_CATEGORIES.CREDENTIAL_THEFT;
    }
    if (combined.includes('bank') || combined.includes('finance') || combined.includes('upi')) {
      return THREAT_CATEGORIES.ADVANCE_FEE;
    }
    if (combined.includes('impersonat')) {
      return THREAT_CATEGORIES.IMPERSONATION;
    }
    return THREAT_CATEGORIES.PHISHING_DOMAIN;
  }

  /**
   * Safely fetches live ThreatFox feed entries using authenticated JSON POST.
   * NEVER visits destination target URLs.
   * 
   * @param {number} [limit=100]
   * @param {Object} [runtimeOptions]
   * @returns {Promise<Array<Record<string, any>>>}
   */
  async fetchLive(limit = 100, runtimeOptions = {}) {
    this.checkLicensing(true);

    const safeLimit = Math.max(1, Math.min(MAX_IOC_LIMIT, Number(limit) || 100));
    const timeoutMs = Number(runtimeOptions.timeoutMs) || DEFAULT_TIMEOUT_MS;
    const fetchFn = runtimeOptions.fetchFn || this.options.fetchFn || globalThis.fetch;

    if (typeof fetchFn !== 'function') {
      throw new Error('No fetch implementation available for ThreatFox adapter.');
    }

    const authKey = process.env.THREATFOX_AUTH_KEY || runtimeOptions.authKey || this.options.apiKey;
    if (!authKey || typeof authKey !== 'string' || !authKey.trim()) {
      throw new Error('Missing required environment variable THREATFOX_AUTH_KEY. ThreatFox API requires an authenticated abuse.ch Auth-Key.');
    }

    const rawTarget = runtimeOptions.endpointUrl || this.options.endpointUrl || DEFAULT_THREATFOX_ENDPOINT;
    const endpointUrl = ThreatFoxAdapter.validateTrustedEndpoint(rawTarget);

    const controller = new AbortController();
    const timeoutTimer = setTimeout(() => controller.abort(), timeoutMs);

    const requestBody = JSON.stringify({
      query: 'get_iocs',
      days: runtimeOptions.days || 1
    });

    try {
      const response = await fetchFn(endpointUrl.href, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Accept': 'application/json',
          'Auth-Key': authKey.trim(),
          'User-Agent': 'ScamShield-AI-ThreatBot/1.0 (+https://scamsheild-ai-jhga.onrender.com)'
        },
        body: requestBody,
        signal: controller.signal
      });

      if (!response || !response.ok) {
        await cancelResponseBody(response);
        throw new Error(`ThreatFox feed HTTP error: ${response ? response.status : 'Unknown'}`);
      }

      const maxSizeBytes = Number(runtimeOptions.maxSizeBytes) > 0
        ? Number(runtimeOptions.maxSizeBytes)
        : DEFAULT_MAX_SIZE_BYTES;
      let payload;
      if (response.body || typeof response.text === 'function') {
        let { text } = await readResponseTextWithLimit(response, maxSizeBytes, { abortController: controller });
        payload = JSON.parse(text);
        text = null;
      } else if (typeof response.json === 'function') {
        payload = await response.json();
      } else {
        throw new Error('ThreatFox response does not expose JSON payload.');
      }

      const parsed = this.parse(payload, { limit: safeLimit });
      payload = null;
      return parsed;
    } catch (err) {
      if (err.name === 'AbortError' || controller.signal?.aborted) {
        throw new Error(`ThreatFox feed request timed out after ${timeoutMs}ms`);
      }
      throw new Error(`ThreatFox network request failed: ${err.message}`);
    } finally {
      clearTimeout(timeoutTimer);
    }
  }

  /**
   * Parses ThreatFox API JSON payload into structured ThreatRecord candidates.
   * Day 3 Safeguard 8: URL parsing only; NEVER issues network/DNS requests to candidate targets.
   * 
   * @param {any} rawData
   * @param {Object} [options]
   * @returns {Array<Record<string, any>>}
   */
  parse(rawData, options = {}) {
    if (!rawData || typeof rawData !== 'object') {
      return [];
    }

    const limit = Math.max(1, Math.min(MAX_IOC_LIMIT, Number(options.limit) || 100));
    const candidates = [];
    const now = new Date();

    const processItem = (item) => {
      if (candidates.length >= limit) return false;
      if (!item || typeof item !== 'object') return true;

      const rawIoc = String(item.ioc || '').trim();
      const iocType = String(item.ioc_type || '').toLowerCase().trim();
      if (!rawIoc) return true;

      let normalized;
      let routedType = 'URL';

      if (iocType === 'url') {
        normalized = normalizeIndicator(INDICATOR_TYPES.URL, rawIoc);
        routedType = 'URL';
      } else if (iocType === 'domain') {
        normalized = normalizeIndicator(INDICATOR_TYPES.DOMAIN, rawIoc);
        routedType = 'URL';
      } else if (iocType === 'ip:port' || iocType === 'ip') {
        const ipOnly = rawIoc.split(':')[0];
        normalized = normalizeIndicator(INDICATOR_TYPES.IPV4, ipOnly);
        routedType = 'URL';
      } else if (iocType.includes('sha256')) {
        normalized = normalizeIndicator(INDICATOR_TYPES.SHA256, rawIoc);
        routedType = 'MESSAGE';
      } else {
        normalized = normalizeIndicator('AUTO', rawIoc);
      }

      if (!normalized || !normalized.valid || !normalized.key) {
        return true;
      }

      const confidenceLevel = Number(item.confidence_level);
      const confidence = Number.isFinite(confidenceLevel) ? Math.max(0, Math.min(1, confidenceLevel / 100)) : 0.8;
      const isVerified = confidence >= 0.75;

      const malwareName = item.malware_printable || item.malware || 'Unknown Malware';
      const threatType = item.threat_type || 'Malware IOC';
      const tags = Array.isArray(item.tags) ? item.tags.map(t => String(t).trim()).filter(Boolean) : [];

      const category = this.mapCategory(threatType, malwareName, tags);
      const riskScore = isVerified ? 5 : 4;
      const riskLevel = 'HIGH_RISK';

      candidates.push({
        type: routedType,
        key: normalized.key,
        riskScore,
        riskLevel,
        category,
        title: `ThreatFox: ${malwareName}`,
        description: `Malicious indicator identified as ${malwareName} (${threatType}). Verified confidence: ${Math.round(confidence * 100)}%.`,
        source: 'threatfox',
        sourceId: 'threatfox',
        sourceRef: String(item.id || normalized.key),
        sources: [
          {
            source: 'threatfox',
            sourceRef: String(item.id || normalized.key),
            confidence,
            lastSeen: now
          }
        ],
        status: 'ACTIVE',
        verified: isVerified,
        verificationStatus: isVerified ? 'VERIFIED' : 'UNVERIFIED',
        confidence,
        isEphemeral: !isVerified,
        collectedAt: now,
        lastSeen: now,
        expiresAt: isVerified ? null : new Date(now.getTime() + 14 * 24 * 60 * 60 * 1000), // 14-day expiry for unverified
        tags: Array.from(new Set(['threatfox', 'malware', ...tags])),
        metadata: {
          malware: item.malware || null,
          malwarePrintable: malwareName,
          threatType,
          reporter: item.reporter || null,
          firstSeen: item.first_seen || null,
          iocType
        }
      });

      return candidates.length < limit;
    };

    if (Array.isArray(rawData)) {
      for (let i = 0; i < rawData.length; i++) {
        if (!processItem(rawData[i])) break;
      }
    } else if (Array.isArray(rawData.data)) {
      for (let i = 0; i < rawData.data.length; i++) {
        if (!processItem(rawData.data[i])) break;
      }
    } else if (rawData.query_status === undefined && rawData.data === undefined) {
      // Support ThreatFox export JSON keyed by IOC ID: { "12345": [ { ... } ] }
      for (const val of Object.values(rawData)) {
        if (candidates.length >= limit) break;
        if (Array.isArray(val)) {
          for (let j = 0; j < val.length; j++) {
            if (!processItem(val[j])) break;
          }
        } else if (val && typeof val === 'object') {
          processItem(val);
        }
      }
    }

    return candidates;
  }
}

