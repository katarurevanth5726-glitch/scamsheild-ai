/**
 * ScamShield AI - I4C (Indian Cybercrime Coordination Centre) Adapter
 * 
 * Safeguard 5: Complaint-based citizen identifiers are ALWAYS unverified.
 * Under no circumstances are I4C complaints auto-promoted to verified threats
 * or permitted to trigger independent Level 4/5 blocks.
 * 
 * Supports routing to community_reports and unverified indicator records.
 */

import { BaseFeedAdapter } from './base.adapter.mjs';
import { normalizeThreatKey } from '../intelligence.service.mjs';
import { THREAT_CATEGORIES } from '../../db/threat.schema.mjs';

export class I4cAdapter extends BaseFeedAdapter {
  constructor(options = {}) {
    super({
      sourceId: 'i4c',
      name: 'I4C Citizen Complaints Feed',
      feedType: 'COMMUNITY',
      licenseType: 'Government / Public Sector Complaint Data',
      commercialAllowed: true,
      attributionRequired: true,
      attributionText: 'Citizen complaint reference data from I4C portal (Unverified public submissions)',
      requiresApiKey: false
    }, options);
  }

  /**
   * Parses raw complaint records into community_reports documents.
   * This is the primary ingestion destination for citizen complaints.
   * 
   * @param {Object|Array} rawData
   * @returns {Array<Record<string, any>>}
   */
  parseToCommunityReports(rawData) {
    const list = Array.isArray(rawData) ? rawData : (Array.isArray(rawData?.complaints) ? rawData.complaints : []);
    const reports = [];

    for (const item of list) {
      if (!item) continue;
      const rawContent = item.identifier || item.content || item.vpa || item.url || item.phone || '';
      if (!rawContent) continue;

      const type = item.type || (rawContent.includes('@') ? 'PAYMENT' : (rawContent.startsWith('http') ? 'URL' : 'MESSAGE'));
      const norm = normalizeThreatKey(type, rawContent);
      if (!norm.primaryKey) continue;

      reports.push({
        reportId: item.complaintId || `I4C-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
        type: norm.routedType,
        rawContent: String(rawContent).trim(),
        normalizedKey: norm.primaryKey,
        source: 'i4c_citizen_feed',
        reporterNotes: item.notes || item.description || 'Citizen reported cyber fraud incident',
        status: 'PENDING_REVIEW',
        reportCount: Number.isInteger(item.count) && item.count > 0 ? item.count : 1,
        verified: false, // MANDATORY: Strictly unverified (Safeguard 5)
        metadata: {
          category: item.category || 'CYBER_FRAUD',
          incidentDate: item.incidentDate || null,
          alternateKeys: norm.alternateKeys
        },
        firstReportedAt: item.firstReportedAt ? new Date(item.firstReportedAt) : new Date(),
        lastReportedAt: item.lastReportedAt ? new Date(item.lastReportedAt) : new Date()
      });
    }

    return reports;
  }

  /**
   * Parses raw complaint records into unverified threat_record candidates.
   * STRICT GUARD: verified is ALWAYS false, confidence <= 0.40, status is UNDER_REVIEW.
   * 
   * @param {Object|Array} rawData
   * @returns {Array<Record<string, any>>}
   */
  parse(rawData) {
    const list = Array.isArray(rawData) ? rawData : (Array.isArray(rawData?.complaints) ? rawData.complaints : []);
    const candidates = [];

    for (const item of list) {
      if (!item) continue;
      const rawContent = item.identifier || item.content || item.vpa || item.url || item.phone || '';
      if (!rawContent) continue;

      const type = item.type || (rawContent.includes('@') ? 'PAYMENT' : (rawContent.startsWith('http') ? 'URL' : 'MESSAGE'));
      
      // If URL, safely validate without network requests (Safeguard 8)
      if (type === 'URL') {
        const check = BaseFeedAdapter.safeParseTargetUrl(rawContent);
        if (!check.valid) continue;
      }

      const norm = normalizeThreatKey(type, rawContent);
      if (!norm.primaryKey) continue;

      candidates.push({
        type: norm.routedType,
        key: norm.primaryKey,
        riskScore: 2, // Low-to-suspicious baseline; NEVER 4 or 5
        riskLevel: 'SUSPICIOUS',
        category: item.category || THREAT_CATEGORIES.UPI_FRAUD,
        title: `Unverified Citizen Report (I4C: ${item.category || 'Cyber Fraud'})`,
        description: `Citizen cybercrime complaint registered via I4C. Status: Unverified allegation under review.`,
        source: 'i4c',
        sourceId: 'i4c',
        sourceRef: item.complaintId ? String(item.complaintId) : null,
        verified: false, // MANDATORY: Safeguard 5
        verificationStatus: 'UNVERIFIED',
        confidence: 0.35, // Low confidence reflecting single/few unvetted citizen complaints
        status: 'UNDER_REVIEW',
        tags: ['i4c', 'citizen_report', 'unverified'],
        metadata: {
          complaintId: item.complaintId,
          alternateKeys: norm.alternateKeys,
          isComplaintBased: true
        },
        collectedAt: new Date(),
        lastSeen: new Date()
      });
    }

    return candidates;
  }
}

