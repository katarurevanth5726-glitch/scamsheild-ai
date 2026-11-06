/**
 * ScamShield AI - CERT-In Advisory Adapter
 * Feeds structured scam patterns and cyber warnings into training_examples.
 * 
 * Safeguard: Subject to reproduction permission verification.
 * Target: training_examples collection (NOT raw threat_records blocklists).
 */

import { BaseFeedAdapter, LicensingError } from './base.adapter.mjs';
import { THREAT_TYPES, THREAT_CATEGORIES } from '../../db/threat.schema.mjs';

export class CertInAdapter extends BaseFeedAdapter {
  constructor(options = {}) {
    super({
      sourceId: 'cert_in',
      name: 'CERT-In Security Advisories',
      feedType: 'ADVISORY_FEED',
      licenseType: 'Government Advisory / Reproduction with Attribution',
      commercialAllowed: true,
      attributionRequired: true,
      attributionText: 'Security advisory data sourced from CERT-In (Indian Computer Emergency Response Team)',
      requiresApiKey: false
    }, options);
  }

  /**
   * Parses CERT-In advisories into structured training examples.
   * Requires reproductionPermission to be verified or explicitly flagged.
   * 
   * @param {Object|Array} rawData
   * @returns {Array<Record<string, any>>}
   */
  parseToTrainingExamples(rawData) {
    const list = Array.isArray(rawData) ? rawData : (Array.isArray(rawData?.advisories) ? rawData.advisories : []);
    const examples = [];

    for (const item of list) {
      if (!item) continue;

      // Legal guardrail: Reproduction permission verification
      const hasPermission = item.reproductionPermission !== undefined
        ? Boolean(item.reproductionPermission)
        : (this.options.reproductionPermissionVerified === true);

      if (!hasPermission) {
        throw new LicensingError(
          `Reproduction permission unverified for CERT-In advisory: "${item.advisoryId || item.title || 'Unknown'}". Storage prohibited without explicit permission.`,
          this.sourceId
        );
      }

      const type = item.type && THREAT_TYPES.includes(item.type) ? item.type : 'MESSAGE';
      const advisoryId = item.advisoryId || `CERTIN-ADV-${Date.now()}`;

      examples.push({
        exampleId: advisoryId,
        type,
        label: 'SCAM',
        isSynthetic: false, // MANDATORY: Real-world government advisory, NOT synthetic
        category: item.category || THREAT_CATEGORIES.IMPERSONATION,
        content: String(item.patternDescription || item.content || item.summary || '').trim(),
        indicators: Array.isArray(item.indicators) ? item.indicators : ['GOVERNMENT_ADVISORY_MATCH'],
        explanation: String(item.guidance || item.explanation || item.summary || 'Official CERT-In cyber threat warning').trim(),
        provenance: `CERT-In Advisory ${advisoryId}: ${item.title || 'Cyber Threat Alert'}`,
        reproductionPermission: true,
        metadata: {
          advisoryId,
          publishedDate: item.publishedDate || null,
          severity: item.severity || 'HIGH',
          referenceUrl: item.referenceUrl || null
        },
        createdAt: new Date(),
        updatedAt: new Date()
      });
    }

    return examples;
  }
}

