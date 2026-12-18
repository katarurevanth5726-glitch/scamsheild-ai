/**
 * ScamShield AI - URLhaus Feed Adapter (abuse.ch)
 * License: CC0 1.0 Universal (Public Domain) - Commercial use allowed.
 * Feeds verified malware & phishing distribution URLs into threat_records.
 */

import zlib from 'node:zlib';
import { BaseFeedAdapter } from './base.adapter.mjs';
import { normalizeThreatKey } from '../intelligence.service.mjs';
import { THREAT_CATEGORIES } from '../../db/threat.schema.mjs';
import {
  DEFAULT_MAX_SIZE_BYTES,
  cancelResponseBody,
  readResponseTextWithLimit,
  readResponseBufferWithLimit
} from '../feed-fetcher.service.mjs';

export const TRUSTED_URLHAUS_HOSTS = Object.freeze([
  'urlhaus-api.abuse.ch',
  'urlhaus.abuse.ch'
]);

export const TRUSTED_URLHAUS_ENDPOINT = 'https://urlhaus-api.abuse.ch/v1/urls/recent/';
export const TRUSTED_URLHAUS_BULK_ENDPOINT = 'https://urlhaus-api.abuse.ch/v2/files/exports/{AUTH_KEY}/recent.csv';
export const TRUSTED_URLHAUS_EXPORT_TEMPLATE = 'https://urlhaus-api.abuse.ch/v2/files/exports/{AUTH_KEY}/recent.csv';
export const MAX_PILOT_LIMIT = 25;
export const MAX_BULK_LIMIT = 2500;
export const DEFAULT_TIMEOUT_MS = 15000;
export const DEFAULT_BULK_TIMEOUT_MS = 30000;
export const MAX_DECOMPRESSION_SIZE = 16 * 1024 * 1024; // 16 MB decompression guard for Render safety
export const MIN_EXPORT_INTERVAL_MS = 5 * 60 * 1000; // 5 minutes (300,000 ms)

/**
 * Splits a single CSV row line respecting quoted fields.
 * Strips outer enclosing double quotes and unescapes double double-quotes.
 * @param {string} line
 * @returns {string[]}
 */
export function splitCsvLine(line) {
  const fields = [];
  let current = '';
  let inQuotes = false;

  for (let i = 0; i < line.length; i++) {
    const char = line[i];
    if (char === '"') {
      if (inQuotes && line[i + 1] === '"') {
        current += '"';
        i++; // skip escaped quote
      } else {
        inQuotes = !inQuotes;
      }
    } else if (char === ',' && !inQuotes) {
      fields.push(cleanCsvField(current));
      current = '';
    } else {
      current += char;
    }
  }
  fields.push(cleanCsvField(current));
  return fields;
}

function cleanCsvField(str) {
  let trimmed = str.trim();
  if (trimmed.startsWith('"') && trimmed.endsWith('"') && trimmed.length >= 2) {
    trimmed = trimmed.slice(1, -1);
  }
  return trimmed;
}

/**
 * Parses URLhaus CSV export text into structured indicator row objects line-by-line
 * without allocating a full lines array.
 * Skips lines starting with '#' unless it's the column header row.
 * Validates that required headers ('id', 'url') are present.
 * 
 * @param {string} csvText
 * @param {Object} [options]
 * @param {number} [options.maxRows]
 * @returns {Array<Record<string, any>>}
 */
export function parseUrlhausCsv(csvText, options = {}) {
  if (typeof csvText !== 'string' || !csvText.trim()) {
    return [];
  }

  const maxRows = Number.isInteger(options.maxRows) && options.maxRows > 0
    ? options.maxRows
    : Infinity;
  const dataRows = [];
  let headerColumns = null;

  let pos = 0;
  const len = csvText.length;

  while (pos < len && dataRows.length < maxRows) {
    const nextNl = csvText.indexOf('\n', pos);
    const end = nextNl === -1 ? len : nextNl;
    const line = csvText.slice(pos, end).trim();
    pos = end + 1;

    if (!line) continue;

    let effectiveLine = line;
    if (effectiveLine.startsWith('#')) {
      const stripped = effectiveLine.replace(/^#+\s*/, '');
      const lower = stripped.toLowerCase();
      if (lower.startsWith('id,') || lower.startsWith('"id",')) {
        effectiveLine = stripped;
      } else {
        continue; // Informational metadata comment line
      }
    }

    const fields = splitCsvLine(effectiveLine);

    if (!headerColumns) {
      const lower = fields.map(f => f.toLowerCase().trim());
      if (!lower.includes('url') || !lower.includes('id')) {
        throw new Error('Invalid URLhaus CSV structure: Missing required columns (id, url).');
      }
      headerColumns = lower;
      continue;
    }

    if (fields.length < headerColumns.length) {
      continue; // Skip truncated rows
    }

    const rowObj = {};
    for (let i = 0; i < headerColumns.length; i++) {
      rowObj[headerColumns[i]] = fields[i] ?? '';
    }
    dataRows.push(rowObj);
  }

  if (!headerColumns) {
    throw new Error('Invalid URLhaus CSV export: No valid header found.');
  }

  return dataRows;
}

export class UrlhausAdapter extends BaseFeedAdapter {
  static lastBulkExportAt = 0;

  constructor(options = {}) {
    super({
      sourceId: 'urlhaus',
      name: 'URLhaus (abuse.ch)',
      feedType: 'CSV_EXPORT',
      licenseType: 'CC0-1.0',
      commercialAllowed: true,
      attributionRequired: false,
      attributionText: 'Data provided by URLhaus (abuse.ch under CC0 1.0)',
      requiresApiKey: false,
      apiKeyEnvVar: 'URLHAUS_AUTH_KEY'
    }, options);
  }

  /**
   * Maps URLhaus threat tags to ScamShield threat categories.
   * @param {string} [threat]
   * @param {string[]} [tags]
   * @returns {string}
   */
  mapCategory(threat = '', tags = []) {
    const combined = `${threat} ${(tags || []).join(' ')}`.toLowerCase();

    if (combined.includes('apk') || combined.includes('android') || combined.includes('spyware')) {
      return THREAT_CATEGORIES.MALICIOUS_APK;
    }
    if (combined.includes('phish') || combined.includes('stealer') || combined.includes('credential')) {
      return THREAT_CATEGORIES.CREDENTIAL_THEFT;
    }
    if (combined.includes('bank') || combined.includes('upi') || combined.includes('finance')) {
      return THREAT_CATEGORIES.ADVANCE_FEE;
    }
    return THREAT_CATEGORIES.PHISHING_DOMAIN;
  }

  /**
   * Applies the scoring rubric to assign an explainable risk score (0-5)
   * rather than a universal score of 5.
   * 
   * - Level 5: Active weaponized payload delivery (APK, trojan, stealer, direct executable)
   * - Level 4: Active phishing domain or credential theft
   * - Level 3: Offline/inactive threat indicator
   * 
   * @param {string} category
   * @param {string} threat
   * @param {string[]} tags
   * @param {boolean} isOnline
   * @returns {{ riskScore: number, riskLevel: string }}
   */
  computeRiskScore(category, threat = '', tags = [], isOnline = true) {
    if (!isOnline) {
      return { riskScore: 3, riskLevel: 'SUSPICIOUS' };
    }

    const combined = `${threat} ${tags.join(' ')}`.toLowerCase();
    if (
      category === THREAT_CATEGORIES.MALICIOUS_APK ||
      combined.includes('apk') ||
      combined.includes('payload') ||
      combined.includes('executable') ||
      combined.includes('trojan') ||
      combined.includes('stealer') ||
      combined.includes('malware_download')
    ) {
      return { riskScore: 5, riskLevel: 'HIGH_RISK' };
    }

    return { riskScore: 4, riskLevel: 'HIGH_RISK' };
  }

  /**
   * Validates that an upstream URL belongs to a trusted abuse.ch URLhaus host over HTTPS.
   * @param {string} rawUrl
   * @returns {URL}
   */
  static validateTrustedEndpoint(rawUrl) {
    let endpointUrl;
    try {
      endpointUrl = new URL(rawUrl);
    } catch {
      throw new Error('Malformed URLhaus feed endpoint URL.');
    }

    if (endpointUrl.protocol !== 'https:' || !TRUSTED_URLHAUS_HOSTS.includes(endpointUrl.hostname)) {
      throw new Error(`Untrusted URLhaus feed endpoint rejected: ${endpointUrl.hostname}. Only trusted abuse.ch hosts are permitted.`);
    }

    return endpointUrl;
  }

  /**
   * Safely decompresses gzip payload buffer with size limits.
   * @param {Buffer|ArrayBuffer} inputBuffer
   * @returns {string}
   */
  static safeDecompressGzip(inputBuffer) {
    const buf = Buffer.isBuffer(inputBuffer) ? inputBuffer : Buffer.from(inputBuffer);
    // Check gzip magic bytes 0x1f 0x8b
    if (buf.length >= 2 && buf[0] === 0x1f && buf[1] === 0x8b) {
      try {
        const decompressed = zlib.gunzipSync(buf, { maxOutputLength: MAX_DECOMPRESSION_SIZE });
        return decompressed.toString('utf8');
      } catch (err) {
        throw new Error(`Gzip decompression failed: ${err.message}`);
      }
    }
    return buf.toString('utf8');
  }

  /**
   * Safely fetches live URLhaus feed entries for controlled pilot ingestion.
   * Enforces strict host validation, 15s timeout, and a hard 25-record maximum ceiling.
   * NEVER visits destination target URLs.
   * 
   * @param {number} [limit=25]
   * @param {Object} [runtimeOptions]
   * @param {Function} [runtimeOptions.fetchFn]
   * @param {number} [runtimeOptions.timeoutMs]
   * @returns {Promise<Array<Record<string, any>>>} Sanitized candidate records (max 25)
   */
  async fetchLive(limit = MAX_PILOT_LIMIT, runtimeOptions = {}) {
    this.checkLicensing(true);

    const parsedLimit = Number(limit);
    const safeLimit = (Number.isFinite(parsedLimit) && parsedLimit > 0)
      ? Math.max(1, Math.min(MAX_PILOT_LIMIT, Math.floor(parsedLimit)))
      : MAX_PILOT_LIMIT;

    const timeoutMs = Number.isInteger(runtimeOptions.timeoutMs) && runtimeOptions.timeoutMs > 0
      ? runtimeOptions.timeoutMs
      : DEFAULT_TIMEOUT_MS;

    const fetchFn = runtimeOptions.fetchFn || this.options.fetchFn || globalThis.fetch;
    if (typeof fetchFn !== 'function') {
      throw new Error('No fetch implementation available for URLhaus adapter.');
    }

    const rawTarget = runtimeOptions.endpointUrl || this.options.endpointUrl || TRUSTED_URLHAUS_ENDPOINT;
    const endpointUrl = UrlhausAdapter.validateTrustedEndpoint(rawTarget);

    const controller = new AbortController();
    const timeoutTimer = setTimeout(() => controller.abort(), timeoutMs);

    const headers = {
      'Accept': 'application/json',
      'User-Agent': 'ScamShield-AI-ThreatBot/1.0 (+https://scamsheild-ai-jhga.onrender.com)'
    };

    const authKey = process.env.URLHAUS_AUTH_KEY || process.env.URLHAUS_API_KEY || runtimeOptions.authKey || this.options.authKey;
    if (authKey && typeof authKey === 'string' && authKey.trim()) {
      headers['Auth-Key'] = authKey.trim();
    }

    let response;
    try {
      response = await fetchFn(endpointUrl.href, {
        method: 'GET',
        headers,
        signal: controller.signal
      });
    } catch (err) {
      if (err.name === 'AbortError' || controller.signal.aborted) {
        throw new Error(`URLhaus feed request timed out after ${timeoutMs}ms`);
      }
      throw new Error(`URLhaus network request failed: ${err.message}`);
    } finally {
      clearTimeout(timeoutTimer);
    }

    if (!response || !response.ok) {
      await cancelResponseBody(response);
      const status = response ? response.status : 'Unknown';
      throw new Error(`URLhaus feed HTTP error: ${status}`);
    }

    const maxSizeBytes = Number(runtimeOptions.maxSizeBytes) > 0
      ? Number(runtimeOptions.maxSizeBytes)
      : DEFAULT_MAX_SIZE_BYTES;
    let payload;
    try {
      if (response.body || typeof response.text === 'function') {
        let { text } = await readResponseTextWithLimit(response, maxSizeBytes, { abortController: controller });
        payload = JSON.parse(text);
        text = null;
      } else {
        payload = await response.json();
      }
    } catch (err) {
      if (err?.code === 'PAYLOAD_TOO_LARGE') {
        throw new Error(`URLhaus response rejected: ${err.message}`);
      }
      throw new Error(`URLhaus response parsing failed: Invalid JSON (${err.message})`);
    }

    if (!payload || typeof payload !== 'object') {
      throw new Error('URLhaus response rejected: Payload must be a JSON object.');
    }

    if (payload.query_status !== 'ok') {
      throw new Error(`URLhaus query status not ok: ${payload.query_status || 'unknown'}`);
    }

    if (!Array.isArray(payload.urls)) {
      throw new Error('URLhaus response rejected: Missing urls array in feed payload.');
    }

    const sliced = payload.urls.slice(0, safeLimit);
    payload = null;
    return this.parse(sliced);
  }

  /**
   * Helper to parse export payload text, supporting both CSV export format and fallback JSON.
   * @param {string} text
   * @param {Object} [options]
   * @param {number} [options.maxRows]
   * @returns {Array<Record<string, any>>}
   */
  parseRawExport(text, options = {}) {
    if (!text || typeof text !== 'string') return [];
    const trimmed = text.trim();
    if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
      try {
        const parsed = JSON.parse(trimmed);
        return Array.isArray(parsed) ? parsed : (Array.isArray(parsed?.urls) ? parsed.urls : Object.values(parsed));
      } catch {}
    }
    return parseUrlhausCsv(trimmed, options);
  }

  /**
   * Bulk acquisition method to collect up to 2,500 genuine URLhaus threat indicators.
   * Uses the official authenticated export endpoint:
   * https://urlhaus-api.abuse.ch/v2/files/exports/{AUTH_KEY}/recent.csv
   * Supports CSV parsing, gzip decompression, 5-minute interval enforcement,
   * 30-second timeouts, and strict 2,500-record clamping.
   * NEVER visits destination target URLs.
   * 
   * @param {number} [targetCount=2500]
   * @param {Object} [runtimeOptions]
   * @param {Function} [runtimeOptions.fetchFn]
   * @param {number} [runtimeOptions.timeoutMs]
   * @param {string} [runtimeOptions.endpointUrl]
   * @param {string} [runtimeOptions.authKey]
   * @param {boolean} [runtimeOptions.ignoreInterval]
   * @returns {Promise<Array<Record<string, any>>>} Sanitized candidate records (max 2500)
   */
  async fetchBulk(targetCount = MAX_BULK_LIMIT, runtimeOptions = {}) {
    this.checkLicensing(true);

    const parsedTarget = Number(targetCount);
    const safeTargetCount = (Number.isFinite(parsedTarget) && parsedTarget > 0)
      ? Math.max(1, Math.min(MAX_BULK_LIMIT, Math.floor(parsedTarget)))
      : MAX_BULK_LIMIT;

    const timeoutMs = Number.isInteger(runtimeOptions.timeoutMs) && runtimeOptions.timeoutMs > 0
      ? runtimeOptions.timeoutMs
      : DEFAULT_BULK_TIMEOUT_MS;

    const fetchFn = runtimeOptions.fetchFn || this.options.fetchFn || globalThis.fetch;
    if (typeof fetchFn !== 'function') {
      throw new Error('No fetch implementation available for URLhaus bulk adapter.');
    }

    // Rate-limit guard: Respect provider's 5-minute minimum interval between export downloads
    const now = Date.now();
    const elapsed = now - UrlhausAdapter.lastBulkExportAt;
    if (UrlhausAdapter.lastBulkExportAt > 0 && elapsed < MIN_EXPORT_INTERVAL_MS && !runtimeOptions.ignoreInterval) {
      const waitSeconds = Math.ceil((MIN_EXPORT_INTERVAL_MS - elapsed) / 1000);
      throw new Error(`URLhaus export download cooldown active: Please wait ${waitSeconds}s before requesting another export (provider enforces 5-minute minimum interval).`);
    }

    // Read authentication from URLHAUS_AUTH_KEY only
    const authKey = process.env.URLHAUS_AUTH_KEY || runtimeOptions.authKey || this.options.authKey;
    if (!authKey || typeof authKey !== 'string' || !authKey.trim()) {
      throw new Error('Missing required environment variable URLHAUS_AUTH_KEY. URLhaus bulk export requires an authenticated abuse.ch Auth-Key.');
    }

    const cleanKey = encodeURIComponent(authKey.trim());
    const rawTarget = runtimeOptions.endpointUrl || this.options.endpointUrl || TRUSTED_URLHAUS_EXPORT_TEMPLATE.replace('{AUTH_KEY}', cleanKey);
    const endpointUrl = UrlhausAdapter.validateTrustedEndpoint(rawTarget);

    const controller = new AbortController();
    const timeoutTimer = setTimeout(() => controller.abort(), timeoutMs);

    const headers = {
      'Accept': 'text/csv, text/plain, application/json, */*',
      'User-Agent': 'ScamShield-AI-ThreatBot/1.0 (+https://scamsheild-ai-jhga.onrender.com)'
    };

    let response;
    try {
      response = await fetchFn(endpointUrl.href, {
        method: 'GET',
        headers,
        signal: controller.signal
      });
    } catch (err) {
      if (err.name === 'AbortError' || controller.signal.aborted) {
        throw new Error(`URLhaus bulk feed request timed out after ${timeoutMs}ms`);
      }
      // Never expose the authKey in error messages
      const sanitizedErr = String(err.message || '').replace(cleanKey, '[REDACTED]');
      throw new Error(`URLhaus bulk network request failed: ${sanitizedErr}`);
    } finally {
      clearTimeout(timeoutTimer);
    }

    if (!response || !response.ok) {
      await cancelResponseBody(response);
      const status = response ? response.status : 'Unknown';
      if (status === 401 || status === 403) {
        throw new Error(`URLhaus bulk export authentication failed (HTTP ${status}): Invalid or unauthorized URLHAUS_AUTH_KEY. Please verify your abuse.ch Auth-Key.`);
      }
      if (status === 410) {
        throw new Error('URLhaus bulk export endpoint unavailable (HTTP 410 Gone): Endpoint has been retired by abuse.ch.');
      }
      if (status === 429) {
        throw new Error('URLhaus bulk export rate limit exceeded (HTTP 429 Too Many Requests): Please wait 5 minutes before retrying.');
      }
      if (typeof status === 'number' && status >= 500 && status < 600) {
        throw new Error(`URLhaus bulk export upstream server error (HTTP ${status}): abuse.ch service temporarily unavailable.`);
      }
      throw new Error(`URLhaus bulk feed HTTP error: ${status}`);
    }

    const maxBytes = Number(runtimeOptions.maxSizeBytes) > 0
      ? Number(runtimeOptions.maxSizeBytes)
      : MAX_DECOMPRESSION_SIZE;
    let rawList = [];

    // Check if response supports arrayBuffer or stream for safe gzip decompression with size ceiling
    if (response.body || typeof response.arrayBuffer === 'function') {
      if (typeof response.arrayBuffer === 'function' || response.body) {
        if (typeof response.text === 'function' && typeof response.arrayBuffer !== 'function' && !response.body) {
          let { text } = await readResponseTextWithLimit(response, maxBytes, { abortController: controller });
          rawList = this.parseRawExport(text, { maxRows: safeTargetCount });
          text = null;
        } else {
          let buf = await readResponseBufferWithLimit(response, maxBytes, { abortController: controller });
          let text = UrlhausAdapter.safeDecompressGzip(buf);
          buf = null;
          rawList = this.parseRawExport(text, { maxRows: safeTargetCount });
          text = null;
        }
      }
    } else if (typeof response.text === 'function') {
      let { text } = await readResponseTextWithLimit(response, maxBytes, { abortController: controller });
      rawList = this.parseRawExport(text, { maxRows: safeTargetCount });
      text = null;
    } else if (typeof response.json === 'function') {
      let payload = await response.json();
      rawList = Array.isArray(payload) ? payload : (Array.isArray(payload?.urls) ? payload.urls : Object.values(payload));
      payload = null;
    }

    if (!Array.isArray(rawList) || rawList.length === 0) {
      throw new Error('URLhaus bulk feed rejected: No valid records found in feed payload.');
    }

    // Record timestamp of successful export download
    UrlhausAdapter.lastBulkExportAt = Date.now();

    // Clamp strictly to targetCount (maximum 2,500)
    const sliced = rawList.length > safeTargetCount ? rawList.slice(0, safeTargetCount) : rawList;
    rawList = null;
    return this.parse(sliced);
  }

  /**
   * Parses raw URLhaus JSON API output or test payload into candidate threat records.
   * Differentiates risk scores using the rubric and marks indicator scope.
   * NEVER visits destination URLs.
   * 
   * @param {Object|Array} rawData
   * @returns {Array<Record<string, any>>}
   */
  parse(rawData) {
    const list = Array.isArray(rawData)
      ? rawData
      : (Array.isArray(rawData?.urls) ? rawData.urls : []);

    const candidates = [];

    for (const item of list) {
      if (!item || !item.url) continue;

      // Safe URL parsing without network activity (Safeguard 8)
      const parseResult = BaseFeedAdapter.safeParseTargetUrl(item.url);
      if (!parseResult.valid) continue;

      const norm = normalizeThreatKey('URL', item.url);
      if (!norm.primaryKey) continue;

      const tags = Array.isArray(item.tags)
        ? item.tags.map(t => String(t).trim().toLowerCase())
        : (typeof item.tags === 'string' ? item.tags.split(',').map(t => t.trim().toLowerCase()) : []);

      const isOnline = item.url_status === 'online' || item.url_status === undefined;
      const category = this.mapCategory(item.threat, tags);
      
      // Calculate explainable score via rubric rather than universal 5
      const { riskScore, riskLevel } = this.computeRiskScore(category, item.threat, tags, isOnline);
      const isDomainKey = norm.primaryKey.startsWith('domain:');

      candidates.push({
        type: 'URL',
        key: norm.primaryKey,
        riskScore,
        riskLevel,
        category,
        title: `Malicious URL detected by URLhaus (${item.threat || 'Malware'})`,
        description: `Verified malware distribution indicator reported by ${item.reporter || 'URLhaus'}. Status: ${item.url_status || 'active'}.`,
        source: 'urlhaus',
        sourceId: 'urlhaus',
        sourceRef: item.id ? String(item.id) : null,
        verified: true,
        verificationStatus: 'VERIFIED',
        confidence: isOnline ? 0.95 : 0.85,
        status: isOnline ? 'ACTIVE' : 'RESOLVED',
        tags: ['urlhaus', 'malware', ...tags],
        metadata: {
          urlhausId: item.id,
          reporter: item.reporter,
          threat: item.threat,
          rawUrl: item.url,
          alternateKeys: norm.alternateKeys,
          indicatorScope: isDomainKey ? 'DOMAIN' : 'URL',
          targetScope: isDomainKey ? 'domain_wide' : 'specific_url'
        },
        collectedAt: new Date(),
        lastSeen: item.dateadded ? new Date(item.dateadded) : new Date()
      });
    }

    return candidates;
  }
}
