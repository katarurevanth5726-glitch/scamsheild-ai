/**
 * ScamShield AI - URLhaus Feed Adapter (abuse.ch)
 * License: CC0 1.0 Universal (Public Domain) - Commercial use allowed.
 * Feeds verified malware & phishing distribution URLs into threat_records.
 */

import { BaseFeedAdapter } from './base.adapter.mjs';
import { normalizeThreatKey } from '../intelligence.service.mjs';
import { THREAT_CATEGORIES } from '../../db/threat.schema.mjs';

export class UrlhausAdapter extends BaseFeedAdapter {
  constructor(options = {}) {
    super({
      sourceId: 'urlhaus',
      name: 'URLhaus (abuse.ch)',
      feedType: 'API_JSON',
      licenseType: 'CC0-1.0',
      commercialAllowed: true,
      attributionRequired: false,
      attributionText: 'Data provided by URLhaus (abuse.ch under CC0 1.0)',
      requiresApiKey: false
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
   * Parses raw URLhaus JSON API output or test payload into candidate threat records.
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

      const category = this.mapCategory(item.threat, tags);
      const isOnline = item.url_status === 'online' || item.url_status === undefined;

      candidates.push({
        type: 'URL',
        key: norm.primaryKey,
        riskScore: 5,
        riskLevel: 'HIGH_RISK',
        category,
        title: `Malicious URL detected by URLhaus (${item.threat || 'Malware'})`,
        description: `Verified malware/phishing distribution indicator reported by ${item.reporter || 'URLhaus'}. Status: ${item.url_status || 'active'}.`,
        source: 'urlhaus',
        sourceId: 'urlhaus',
        sourceRef: item.id ? String(item.id) : null,
        verified: true,
        verificationStatus: 'VERIFIED',
        confidence: isOnline ? 0.95 : 0.85,
        status: 'ACTIVE',
        tags: ['urlhaus', 'malware', ...tags],
        metadata: {
          urlhausId: item.id,
          reporter: item.reporter,
          threat: item.threat,
          rawUrl: item.url,
          alternateKeys: norm.alternateKeys
        },
        collectedAt: new Date(),
        lastSeen: item.dateadded ? new Date(item.dateadded) : new Date()
      });
    }

    return candidates;
  }
}

