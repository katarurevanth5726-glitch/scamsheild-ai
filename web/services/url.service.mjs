/**
 * ScamShield AI - URL & Link Security Service
 * Module 2 Service
 */

import { validateUrl } from '../validators/url.validator.mjs';
import { computeRubricScore, INDICATOR_CATALOGUE } from '../risk.mjs';

/**
 * Evaluates a URL for threat indicators, SSRF risks, and suspicious patterns.
 * @param {string} content
 * @returns {Record<string, any>}
 */
export function assessUrl(content) {
  const urlValidation = validateUrl(content);
  if (!urlValidation.valid) {
    throw new Error(urlValidation.error);
  }

  const { indicators = [], details = {} } = urlValidation;
  const signals = [];

  for (const code of indicators) {
    const item = INDICATOR_CATALOGUE[code];
    if (item) {
      let evidence = details.hostname;
      if (code === 'UNENCRYPTED_HTTP') evidence = details.protocol;
      if (code === 'MISLEADING_URL_CREDENTIALS') evidence = 'Embedded userinfo';
      if (code === 'UNSOLICITED_APK_DOWNLOAD') evidence = '.apk package download';

      signals.push({
        code,
        title: item.name,
        description: item.description,
        severity: item.defaultSeverity,
        evidence: String(evidence).slice(0, 500)
      });
    }
  }

  const rubric = computeRubricScore(signals);

  const technicalDetails = {
    Host: details.hostname,
    Protocol: details.protocol,
    Port: details.port,
    'Subdomain Depth': details.subdomainCount > 0 ? `${details.subdomainCount} levels` : 'None (Root domain)'
  };
  if (details.isShortener) technicalDetails['Link Type'] = 'Shortened Link';
  if (details.isPunycode) technicalDetails['Encoding'] = 'Punycode (IDN)';
  if (details.isIpAddress) technicalDetails['Host Type'] = 'Direct IP Address';

  return {
    scanType: 'URL',
    riskScore: rubric.riskScore,
    scoreMax: rubric.scoreMax,
    scoringVersion: rubric.scoringVersion,
    riskLevel: rubric.riskLevel,
    scoreLabel: rubric.scoreLabel,
    scoreReason: rubric.scoreReason,
    signals,
    technicalDetails,
    explanation: rubric.riskScore > 0
      ? `Detected URL patterns require independent verification. ${rubric.scoreReason}`
      : 'No configured risk indicators were detected. Sender identity, TLS certificates, domain ownership, reputation, and destination were not independently verified.',
    recommendations: rubric.riskScore >= 2
      ? [
          'Pause before entering passwords, PINs, or card numbers on this website.',
          'Verify the genuine domain name against official company documentation.',
          'Never download .apk or executable files from unsolicited links.'
        ]
      : [
          'Verify that the website uses valid HTTPS before sharing sensitive personal data.',
          'A low risk score is not a guarantee of safety.'
        ],
    analysisEngine: 'Local rule assessment',
    assessed: true
  };
}
