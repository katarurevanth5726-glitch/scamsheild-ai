/**
 * ScamShield AI - OpenPhish Feed Adapter & Licensing Guard
 * 
 * Safeguard 6: Enforce OpenPhish commercial licensing restrictions.
 * OpenPhish's free community feed terms explicitly prohibit commercial usage.
 * This adapter enforces a hard gate: Ingestion is strictly blocked unless
 * written permission / paid commercial license key is configured.
 */

import { BaseFeedAdapter, LicensingError } from './base.adapter.mjs';
import { normalizeThreatKey } from '../intelligence.service.mjs';
import { THREAT_CATEGORIES } from '../../db/threat.schema.mjs';

export class OpenPhishAdapter extends BaseFeedAdapter {
  constructor(options = {}) {
    const hasCommercialKey = Boolean(
      options.commercialLicenseKey || process.env.OPENPHISH_COMMERCIAL_LICENSE_KEY
    );

    super({
      sourceId: 'openphish',
      name: 'OpenPhish',
      feedType: 'API_JSON',
      licenseType: 'OpenPhish Community Feed (Non-Commercial Restrictive)',
      commercialAllowed: hasCommercialKey, // Strictly false unless commercial key is supplied
      attributionRequired: true,
      attributionText: 'Phishing intelligence provided by OpenPhish',
      requiresApiKey: true,
      apiKeyEnvVar: 'OPENPHISH_COMMERCIAL_LICENSE_KEY'
    }, options);
  }

  /**
   * Enforces OpenPhish non-commercial gate.
   * Throws LicensingError unless commercial license key is explicitly present.
   * @param {boolean} [isCommercialProduction=true]
   */
  checkLicensing(isCommercialProduction = true) {
    const hasCommercialKey = Boolean(
      this.options.commercialLicenseKey || process.env.OPENPHISH_COMMERCIAL_LICENSE_KEY
    );

    if (isCommercialProduction && !hasCommercialKey) {
      throw new LicensingError(
        'OPENPHISH_COMMERCIAL_LICENSE_RESTRICTION: OpenPhish free community feed strictly prohibits commercial use. Ingestion is blocked unless a valid commercial license key (OPENPHISH_COMMERCIAL_LICENSE_KEY) or written permission is configured.',
        this.sourceId
      );
    }

    return true;
  }

  /**
   * Parses OpenPhish feed entries if and only if licensing check passes.
   * NEVER visits destination URLs (Safeguard 8).
   * 
   * @param {Object|Array} rawData
   * @returns {Array<Record<string, any>>}
   */
  parse(rawData) {
    this.checkLicensing(true);

    const candidates = [];
    const collectItem = (rawItem) => {
      const url = typeof rawItem === 'string' ? rawItem.trim() : rawItem?.url;
      if (!url) return;

      // Safe URL parsing without network requests (Safeguard 8)
      const parseResult = BaseFeedAdapter.safeParseTargetUrl(url);
      if (!parseResult.valid) return;

      const norm = normalizeThreatKey('URL', url);
      if (!norm.primaryKey) return;

      candidates.push({
        type: 'URL',
        key: norm.primaryKey,
        riskScore: 5,
        riskLevel: 'HIGH_RISK',
        category: THREAT_CATEGORIES.PHISHING_DOMAIN,
        title: 'Phishing domain detected by OpenPhish',
        description: `Verified phishing URL identified by OpenPhish threat intelligence.`,
        source: 'openphish',
        sourceId: 'openphish',
        sourceRef: rawItem?.id ? String(rawItem.id) : null,
        verified: true,
        verificationStatus: 'VERIFIED',
        confidence: 0.90,
        status: 'ACTIVE',
        tags: ['openphish', 'phishing'],
        metadata: {
          rawUrl: url,
          alternateKeys: norm.alternateKeys
        },
        collectedAt: new Date(),
        lastSeen: new Date()
      });
    };

    if (Array.isArray(rawData)) {
      for (const item of rawData) {
        collectItem(item);
      }
    } else if (typeof rawData === 'string') {
      let pos = 0;
      const len = rawData.length;
      while (pos < len) {
        const nextNl = rawData.indexOf('\n', pos);
        const end = nextNl === -1 ? len : nextNl;
        const line = rawData.slice(pos, end).trim();
        pos = end + 1;
        if (line) collectItem(line);
      }
    }

    return candidates;
  }
}

