/**
 * ScamShield AI - PhishTank Feed Adapter (Cisco)
 * License: PhishTank Developer Agreement
 * Commercial Policy: Allowed with mandatory attribution: "Data provided by PhishTank".
 */

import { BaseFeedAdapter } from './base.adapter.mjs';
import { normalizeThreatKey } from '../intelligence.service.mjs';
import { THREAT_CATEGORIES } from '../../db/threat.schema.mjs';

export class PhishTankAdapter extends BaseFeedAdapter {
  constructor(options = {}) {
    super({
      sourceId: 'phishtank',
      name: 'PhishTank',
      feedType: 'API_JSON',
      licenseType: 'PhishTank Developer Terms',
      commercialAllowed: true,
      attributionRequired: true,
      attributionText: 'Data provided by PhishTank (https://www.phishtank.com)',
      requiresApiKey: false,
      apiKeyEnvVar: 'PHISHTANK_API_KEY'
    }, options);
  }

  /**
   * Parses raw PhishTank JSON export or API payload into candidate threat records.
   * NEVER visits destination URLs.
   * 
   * @param {Object|Array} rawData
   * @returns {Array<Record<string, any>>}
   */
  parse(rawData) {
    const list = Array.isArray(rawData) ? rawData : [];
    const candidates = [];

    for (const item of list) {
      if (!item || !item.url) continue;

      // Safe URL parsing without network requests (Safeguard 8)
      const parseResult = BaseFeedAdapter.safeParseTargetUrl(item.url);
      if (!parseResult.valid) continue;

      const norm = normalizeThreatKey('URL', item.url);
      if (!norm.primaryKey) continue;

      const isVerified = item.verified === 'yes' || item.verified === true;
      const isOnline = item.online === 'yes' || item.online === true;
      const target = item.target ? String(item.target).trim() : 'Unknown';

      // Category derivation
      let category = THREAT_CATEGORIES.PHISHING_DOMAIN;
      const targetLower = target.toLowerCase();
      if (targetLower.includes('bank') || targetLower.includes('paypal') || targetLower.includes('financial')) {
        category = THREAT_CATEGORIES.ADVANCE_FEE;
      } else if (targetLower.includes('google') || targetLower.includes('microsoft') || targetLower.includes('apple') || targetLower.includes('login')) {
        category = THREAT_CATEGORIES.CREDENTIAL_THEFT;
      }

      candidates.push({
        type: 'URL',
        key: norm.primaryKey,
        riskScore: isVerified ? 5 : 3,
        riskLevel: isVerified ? 'HIGH_RISK' : 'SUSPICIOUS',
        category,
        title: `Phishing domain targeting ${target} (PhishTank #${item.phish_id || 'N/A'})`,
        description: `Verified phishing URL targeting ${target}. Verified by community: ${isVerified ? 'YES' : 'NO'}.`,
        source: 'phishtank',
        sourceId: 'phishtank',
        sourceRef: item.phish_id ? String(item.phish_id) : null,
        verified: isVerified,
        verificationStatus: isVerified ? 'VERIFIED' : 'UNVERIFIED',
        confidence: isVerified ? 0.90 : 0.45,
        status: isOnline ? 'ACTIVE' : 'RESOLVED',
        tags: ['phishtank', 'phishing', target.toLowerCase().replace(/[^a-z0-9]/g, '_')].filter(Boolean),
        metadata: {
          phishId: item.phish_id,
          target,
          rawUrl: item.url,
          alternateKeys: norm.alternateKeys
        },
        collectedAt: new Date(),
        lastSeen: item.verification_time ? new Date(item.verification_time) : new Date()
      });
    }

    return candidates;
  }
}

