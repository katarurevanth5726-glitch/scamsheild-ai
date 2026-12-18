/**
 * ScamShield AI - SMS & Message Service
 * Module 3 Service
 */

import { validateMessage, extractSuspiciousPhrases } from '../validators/message.validator.mjs';
import { computeRubricScore, INDICATOR_CATALOGUE } from '../risk.mjs';
import { validateUrl } from '../validators/url.validator.mjs';

/**
 * Assesses message content for coercion, credential theft, impersonation, etc.
 * @param {string} content
 * @param {string} [sender]
 * @returns {Record<string, any>}
 */
export function assessMessage(content, sender = '') {
  const msgValidation = validateMessage(content, sender);
  if (!msgValidation.valid) {
    throw new Error(msgValidation.error);
  }

  const signalMap = new Map();
  const text = msgValidation.content.toLowerCase();
  const technicalDetails = {
    'Sender Identifier': msgValidation.sender,
    'Character Count': msgValidation.charCount,
    'Word Count': msgValidation.wordCount
  };

  const add = (code, evidence) => {
    const item = INDICATOR_CATALOGUE[code];
    if (!item) return;
    if (!signalMap.has(code)) {
      signalMap.set(code, {
        code,
        title: item.name,
        description: item.description,
        severity: item.defaultSeverity,
        evidence: evidence ? String(evidence).slice(0, 500) : ''
      });
    }
  };

  // 1. Time pressure
  const urgencyMatch = text.match(/\b(urgent|urgently|immediately|last warning|final notice|expire today|within 24 hours|act now)\b/i);
  if (urgencyMatch) {
    add('URGENCY_TIME_PRESSURE', urgencyMatch[0]);
  }

  // 2. Threat of loss, arrest, or disconnection
  if (/\b(blocked|suspended|disconnected|arrest|arrested|legal action|penalty|deactivated)\b/i.test(text) &&
      /\b(pay|click|call|verify|kyc|account|contact|unblock)\b/i.test(text)) {
    const threatSnippet = (msgValidation.content.match(/[^.!?;\n]*\b(blocked|suspended|disconnected|arrest|legal action|penalty|deactivated)\b[^.!?;\n]*/i) || [msgValidation.content])[0].trim();
    add('THREAT_COERCION', threatSnippet.slice(0, 100));
  }

  // 3. Authority impersonation
  if (/\b(police|cbi|rbi|income tax|customs|court|cyber crime|electricity board|power authority)\b/i.test(text) &&
      /\b(officer|inspector|official|department|notice|order|arrest|department)\b/i.test(text)) {
    const impMatch = (msgValidation.content.match(/[^.!?;\n]*\b(police|cbi|rbi|income tax|customs|court|electricity board)\b[^.!?;\n]*/i) || [msgValidation.content])[0].trim();
    add('IMPERSONATION_AUTHORITY', impMatch.slice(0, 100));
  }

  // 4. Remote access tool request
  if (/\b(install|download|open|grant access)\b.{0,50}\b(anydesk|teamviewer|quicksupport|rustdesk|screen share|remote control)\b|\b(anydesk|teamviewer|quicksupport|rustdesk)\b/i.test(text)) {
    const remoteSnippet = (msgValidation.content.match(/[^.!?;\n]*\b(anydesk|teamviewer|quicksupport|rustdesk|remote control)\b[^.!?;\n]*/i) || [msgValidation.content])[0].trim();
    add('REMOTE_ACCESS_REQUEST', remoteSnippet.slice(0, 100));
  }

  // 5. Context-aware sensitive credential disclosure check
  const sentences = msgValidation.content.split(/[.!?;\n]+/).map(s => s.trim()).filter(Boolean);
  for (const sentence of sentences) {
    const sLower = sentence.toLowerCase();
    const isProtective =
      /\b(never|do not|don't|should not|shouldn't|cannot|won't)\b.{0,30}\b(share|send|enter|give|disclose|provide|tell)\b.{0,30}\b(otp|pin|password|cvv)\b/i.test(sLower) ||
      /\b(bank|official|police|support|team)\b.{0,35}\b(never asks?|will never ask)\b/i.test(sLower) ||
      /\bkeep\b.{0,25}\b(otp|pin|password|cvv)\b.{0,20}\b(secret|private|safe)\b/i.test(sLower);

    if (!isProtective) {
      const directDisclosure =
        /\b(share|send|provide|tell|give|forward|reply with|message|dm|sms|disclose)\b.{0,50}\b(otp|pin|password|cvv)\b|\b(otp|pin|password|cvv)\b.{0,50}\b(share|send|provide|tell|give|forward|reply|disclose)\b/i.test(sLower) ||
        /\b(enter|confirm|verify)\b.{0,30}\b(otp|pin|cvv)\b.{0,40}\b(here|link|now|immediately|to unblock|to verify|below)\b/i.test(sLower);

      if (directDisclosure) {
        add('CREDENTIAL_DISCLOSURE_REQUEST', sentence.slice(0, 100));
        break;
      }
    }
  }

  // 6. Advance payment demand
  if (/\b(pay|deposit|transfer|send fee|registration fee)\b.{0,55}\b(refund|receive|prize|job|lottery|reward)\b|\b(refund|prize|job|lottery|reward)\b.{0,55}\b(pay|deposit|fee|transfer)\b/i.test(text)) {
    const advSnippet = (msgValidation.content.match(/[^.!?;\n]*\b(pay|deposit|fee)\b[^.!?;\n]*/i) || [msgValidation.content])[0].trim();
    add('ADVANCE_PAYMENT_DEMAND', advSnippet.slice(0, 100));
  }

  // 7. Prize or lottery claim action
  if (!signalMap.has('ADVANCE_PAYMENT_DEMAND') &&
      /\b(lottery|lucky draw|prize|winner|won)\b/i.test(text) &&
      /\b(claim|click|call|contact|deposit|fee)\b/i.test(text)) {
    const prizeSnippet = (msgValidation.content.match(/[^.!?;\n]*\b(lottery|lucky draw|prize|winner|won)\b[^.!?;\n]*/i) || [msgValidation.content])[0].trim();
    add('PRIZE_CLAIM_ACTION', prizeSnippet.slice(0, 100));
  }

  // 8. Embedded links
  for (const link of msgValidation.content.match(/https?:\/\/[^\s<>]+/g) || []) {
    try {
      const cleanLink = link.replace(/[),.!]+$/, '');
      const urlCheck = validateUrl(cleanLink);
      if (urlCheck.valid) {
        technicalDetails['Embedded Destination'] = urlCheck.details.hostname;
        for (const ind of urlCheck.indicators || []) {
          add(ind, cleanLink);
        }
      }
    } catch {
      add('MALFORMED_LINK', link.slice(0, 80));
    }
  }

  // 9. APK file mentioned
  if (/\.apk\b/i.test(text) && !technicalDetails['Embedded Destination']) {
    add('UNSOLICITED_APK_DOWNLOAD', '.apk');
  }

  const signals = Array.from(signalMap.values());
  const rubric = computeRubricScore(signals);
  const highlightedPhrases = extractSuspiciousPhrases(msgValidation.content);

  return {
    scanType: 'MESSAGE',
    riskScore: rubric.riskScore,
    scoreMax: rubric.scoreMax,
    scoringVersion: rubric.scoringVersion,
    riskLevel: rubric.riskLevel,
    scoreLabel: rubric.scoreLabel,
    scoreReason: rubric.scoreReason,
    signals,
    technicalDetails,
    highlightedPhrases,
    explanation: rubric.riskScore > 0
      ? `Detected communication patterns require independent verification. ${rubric.scoreReason}`
      : 'No configured risk indicators were detected. Sender identity was not independently verified.',
    recommendations: rubric.riskScore >= 2
      ? [
          'Pause immediately. Do not click links or call numbers provided in this message.',
          'No legitimate bank, court, or police official will ever demand your OTP or remote screen control.',
          'Verify the claim independently by calling your provider on their official published hotline.'
        ]
      : [
          'Verify the sender identity independently if this message requests sensitive actions.',
          'Never forward OTP codes received via SMS to any third party.'
        ],
    analysisEngine: 'Local rule assessment',
    assessed: true
  };
}
