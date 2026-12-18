export const types = ['MESSAGE', 'URL', 'IMAGE', 'QR_CODE', 'PAYMENT'];

export const INDICATOR_CATALOGUE = Object.freeze({
  // Category CRITICAL (Level 4/5 trigger)
  KNOWN_SCAM_DATABASE_MATCH: {
    code: 'KNOWN_SCAM_DATABASE_MATCH',
    category: 'CRITICAL',
    defaultSeverity: 'CRITICAL',
    name: 'Verified scam database match',
    description: 'Matches a confirmed fraudulent identifier or phishing record in the ScamShield Intelligence Database.'
  },
  MALICIOUS_NETWORK_RANGE_MATCH: {
    code: 'MALICIOUS_NETWORK_RANGE_MATCH',
    category: 'CRITICAL',
    defaultSeverity: 'CRITICAL',
    name: 'Malicious network range match',
    description: 'Target IP belongs to a cybercrime, hijacked, or bulletproof hosting network CIDR range.'
  },
  MALWARE_PAYLOAD_MATCH: {
    code: 'MALWARE_PAYLOAD_MATCH',
    category: 'CRITICAL',
    defaultSeverity: 'CRITICAL',
    name: 'Malware payload indicator match',
    description: 'Target identifier or file hash matches a known malware distribution payload or C2 endpoint.'
  },
  CREDENTIAL_DISCLOSURE_REQUEST: {
    code: 'CREDENTIAL_DISCLOSURE_REQUEST',
    category: 'CRITICAL',
    defaultSeverity: 'CRITICAL',
    name: 'Sensitive credential request',
    description: 'Direct request to disclose an OTP, PIN, password, or CVV to another party.'
  },
  REMOTE_ACCESS_REQUEST: {
    code: 'REMOTE_ACCESS_REQUEST',
    category: 'CRITICAL',
    defaultSeverity: 'CRITICAL',
    name: 'Remote access or control request',
    description: 'Request to install remote access tools (AnyDesk, TeamViewer, QuickSupport) or grant remote device control.'
  },
  // Category SUSPICIOUS (Meaningful suspicious indicators)
  SUSPICIOUS_DATABASE_REPORT: {
    code: 'SUSPICIOUS_DATABASE_REPORT',
    category: 'SUSPICIOUS',
    defaultSeverity: 'WARNING',
    name: 'Historical scam report on file',
    description: 'Matches an unverified or community-reported threat pattern under active review in the ScamShield Intelligence Database.'
  },
  MISLEADING_URL_CREDENTIALS: {
    code: 'MISLEADING_URL_CREDENTIALS',
    category: 'SUSPICIOUS',
    defaultSeverity: 'WARNING',
    name: 'Misleading URL credentials',
    description: 'Embedded userinfo before @ can disguise the actual destination host.'
  },
  ADVANCE_PAYMENT_DEMAND: {
    code: 'ADVANCE_PAYMENT_DEMAND',
    category: 'SUSPICIOUS',
    defaultSeverity: 'CRITICAL',
    name: 'Advance payment demand',
    description: 'Demand for upfront payment, fee, or deposit to receive a prize, lottery, refund, or job.'
  },
  THREAT_COERCION: {
    code: 'THREAT_COERCION',
    category: 'SUSPICIOUS',
    defaultSeverity: 'WARNING',
    name: 'Threat of loss, arrest, or disconnection',
    description: 'Threat of urgent harm, arrest, account blocking, or service cutoff combined with action demand.'
  },
  IMPERSONATION_AUTHORITY: {
    code: 'IMPERSONATION_AUTHORITY',
    category: 'SUSPICIOUS',
    defaultSeverity: 'WARNING',
    name: 'Authority or institution impersonation',
    description: 'Impersonating police, bank security, tax authority, or utility service.'
  },
  IP_ADDRESS_HOST: {
    code: 'IP_ADDRESS_HOST',
    category: 'SUSPICIOUS',
    defaultSeverity: 'WARNING',
    name: 'Numeric IP address host',
    description: 'A numeric IP address obscures domain ownership and organization identity.'
  },
  SENSITIVE_ACTION_DOMAIN: {
    code: 'SENSITIVE_ACTION_DOMAIN',
    category: 'SUSPICIOUS',
    defaultSeverity: 'WARNING',
    name: 'Sensitive-action wording in domain',
    description: 'Domain combines sensitive words (login, verify, kyc, refund, reward) on an unverified host.'
  },
  UNSOLICITED_APK_DOWNLOAD: {
    code: 'UNSOLICITED_APK_DOWNLOAD',
    category: 'SUSPICIOUS',
    defaultSeverity: 'CRITICAL',
    name: 'Android package (APK) file link',
    description: 'Unsolicited download of an Android application package (.apk) outside official stores.'
  },
  REFUND_SUPPORT_PAYEE: {
    code: 'REFUND_SUPPORT_PAYEE',
    category: 'SUSPICIOUS',
    defaultSeverity: 'WARNING',
    name: 'Refund or support payment handle',
    description: 'Payment address contains refund, support, helpdesk, lottery, or reward keywords.'
  },
  PRIZE_CLAIM_ACTION: {
    code: 'PRIZE_CLAIM_ACTION',
    category: 'SUSPICIOUS',
    defaultSeverity: 'WARNING',
    name: 'Prize or lottery claim action',
    description: 'Unsolicited notification of winnings or prize requiring immediate action or link click.'
  },

  // Category WEAK (Weak warning indicators)
  URGENCY_TIME_PRESSURE: {
    code: 'URGENCY_TIME_PRESSURE',
    category: 'WEAK',
    defaultSeverity: 'WARNING',
    name: 'Urgency and time pressure',
    description: 'Language pushing a fast decision before independent verification.'
  },
  UNENCRYPTED_HTTP: {
    code: 'UNENCRYPTED_HTTP',
    category: 'WEAK',
    defaultSeverity: 'WARNING',
    name: 'Unencrypted URL (HTTP)',
    description: 'HTTP exposes communication in transit; does not alone prove fraud.'
  },
  SHORTENED_URL: {
    code: 'SHORTENED_URL',
    category: 'WEAK',
    defaultSeverity: 'WARNING',
    name: 'Shortened destination link',
    description: 'Shortened URL obscures the final destination host.'
  },
  DEEPLY_NESTED_DOMAIN: {
    code: 'DEEPLY_NESTED_DOMAIN',
    category: 'WEAK',
    defaultSeverity: 'WARNING',
    name: 'Deeply nested domain',
    description: 'Excessive subdomain depth can obscure the true registered domain.'
  },
  ENCODED_PUNYCODE_DOMAIN: {
    code: 'ENCODED_PUNYCODE_DOMAIN',
    category: 'WEAK',
    defaultSeverity: 'WARNING',
    name: 'Encoded internationalized domain',
    description: 'Punycode (xn--) supports internationalized domain names; its presence does not prove lookalike spoofing.'
  },
  MALFORMED_LINK: {
    code: 'MALFORMED_LINK',
    category: 'WEAK',
    defaultSeverity: 'WARNING',
    name: 'Malformed link',
    description: 'Embedded link cannot be parsed as a standard web destination.'
  },

  // Category INFO (Informational notice, does not contribute to warning score)
  PAYMENT_UNVERIFIED_FORMAT: {
    code: 'PAYMENT_UNVERIFIED_FORMAT',
    category: 'INFO',
    defaultSeverity: 'INFO',
    name: 'Payment identity is unverified',
    description: 'A valid payment handle format cannot verify payee identity or legitimacy.'
  }
});

export function computeRubricScore(indicators = []) {
  const uniqueCodes = new Set();
  const matchedIndicators = [];

  for (const ind of indicators) {
    const code = typeof ind === 'string' ? ind : ind?.code;
    if (code && INDICATOR_CATALOGUE[code] && !uniqueCodes.has(code)) {
      uniqueCodes.add(code);
      matchedIndicators.push(INDICATOR_CATALOGUE[code]);
    }
  }

  const critCodes = matchedIndicators.filter(i => i.category === 'CRITICAL').map(i => i.code);
  const suspCodes = matchedIndicators.filter(i => i.category === 'SUSPICIOUS').map(i => i.code);
  const weakCodes = matchedIndicators.filter(i => i.category === 'WEAK').map(i => i.code);

  const hasCrit = critCodes.length > 0;
  const hasUrgency = uniqueCodes.has('URGENCY_TIME_PRESSURE');
  const hasThreat = uniqueCodes.has('THREAT_COERCION');
  const hasImpersonation = uniqueCodes.has('IMPERSONATION_AUTHORITY');
  const hasAdvancePayment = uniqueCodes.has('ADVANCE_PAYMENT_DEMAND');

  const pressureFactors = ['URGENCY_TIME_PRESSURE', 'THREAT_COERCION', 'IMPERSONATION_AUTHORITY'].filter(c => uniqueCodes.has(c));
  const hasSuspiciousWithPressure = suspCodes.some(s => pressureFactors.some(p => p !== s));

  let riskScore = 0;
  let scoreReason = '';

  // Highest matching rule:
  // Level 5: Level-4 indicator plus urgency/threat/impersonation or a second distinct level-4 indicator.
  // Levels 4 and 5 must require CREDENTIAL_DISCLOSURE_REQUEST or REMOTE_ACCESS_REQUEST.
  if (hasCrit && (hasUrgency || hasThreat || hasImpersonation || critCodes.length >= 2)) {
    riskScore = 5;
    const aggravators = [];
    if (hasUrgency) aggravators.push('urgency/time pressure');
    if (hasThreat) aggravators.push('threat of loss or coercion');
    if (hasImpersonation) aggravators.push('authority impersonation');
    if (critCodes.length >= 2) aggravators.push(`secondary critical indicator (${critCodes.join(', ')})`);
    scoreReason = `Level 5 applied: critical credential/control request (${critCodes.join(', ')}) combined with ${aggravators.join(' and ')}.`;
  }
  // Level 4: Credential disclosure or remote-control request.
  else if (hasCrit) {
    riskScore = 4;
    scoreReason = `Level 4 applied: direct request to disclose sensitive credentials or grant remote device control (${critCodes.join(', ')}).`;
  }
  // Level 3: ADVANCE_PAYMENT_DEMAND qualifies; OR a distinct meaningful suspicious indicator plus URGENCY_TIME_PRESSURE, THREAT_COERCION, or IMPERSONATION_AUTHORITY qualifies.
  // Do not count the same indicator as both the suspicious indicator and its aggravating factor.
  // Two unrelated suspicious indicators must not automatically qualify.
  else if (hasAdvancePayment) {
    riskScore = 3;
    scoreReason = 'Level 3 applied: advance-payment demand (ADVANCE_PAYMENT_DEMAND) to receive a prize, refund, or job.';
  } else if (hasSuspiciousWithPressure) {
    riskScore = 3;
    const qualifyingSusp = suspCodes.filter(s => pressureFactors.some(p => p !== s));
    const qualifyingPress = pressureFactors.filter(p => suspCodes.some(s => s !== p));
    scoreReason = `Level 3 applied: distinct suspicious indicator (${qualifyingSusp.join(', ')}) combined with qualifying pressure/coercion (${qualifyingPress.join(', ')}).`;
  }
  // Level 2: Multiple distinct weak indicators or a meaningful suspicious indicator.
  else if (suspCodes.length > 0) {
    riskScore = 2;
    scoreReason = `Level 2 applied: meaningful suspicious indicator detected (${suspCodes.join(', ')}).`;
  } else if (weakCodes.length >= 2) {
    riskScore = 2;
    scoreReason = `Level 2 applied: multiple distinct weak indicators detected (${weakCodes.join(', ')}).`;
  }
  // Level 1: Exactly one weak indicator without a stronger indicator.
  else if (weakCodes.length === 1) {
    riskScore = 1;
    scoreReason = `Level 1 applied: exactly one weak indicator detected (${weakCodes[0]}) without stronger indicators.`;
  }
  // Level 0: No configured warning indicators detected.
  else {
    riskScore = 0;
    scoreReason = 'Level 0 applied: no configured warning indicators detected. This does not independently verify sender identity, TLS certificates, domain ownership, reputation, or destination.';
  }

  const riskLevel = riskScore >= 4 ? 'HIGH_RISK' : riskScore >= 2 ? 'SUSPICIOUS' : 'LOW';

  const labelMap = {
    0: '0/5 - No Warning Indicators',
    1: '1/5 - Single Weak Indicator',
    2: '2/5 - Suspicious / Multiple Weak Indicators',
    3: '3/5 - Suspicious with Coercion / Advance Payment',
    4: '4/5 - Direct Credential or Control Request',
    5: '5/5 - Critical Credential/Control with Aggravation'
  };

  return {
    riskScore,
    scoreMax: 5,
    scoringVersion: 'rubric-v1',
    riskLevel,
    scoreLabel: labelMap[riskScore] || `${riskScore}/5`,
    scoreReason
  };
}

export function assess(type, content) {
  const signalMap = new Map();
  const technicalDetails = {};

  const add = (code, evidence, titleOverride, descriptionOverride, severityOverride) => {
    const item = INDICATOR_CATALOGUE[code];
    if (!item) return;
    if (!signalMap.has(code)) {
      signalMap.set(code, {
        code,
        title: titleOverride || item.name,
        description: descriptionOverride || item.description,
        severity: severityOverride || item.defaultSeverity,
        evidence: evidence ? String(evidence).slice(0, 500) : ''
      });
    }
  };

  const text = (content || '').toLowerCase();

  const urlCheck = raw => {
    let u;
    try {
      u = new URL(/^[a-z]+:\/\//i.test(raw) ? raw : `https://${raw}`);
    } catch {
      throw new Error('Enter a valid website URL.');
    }
    if (!['http:', 'https:'].includes(u.protocol) || !u.hostname.includes('.')) {
      throw new Error('Enter a valid HTTP or HTTPS website URL.');
    }
    technicalDetails.Host = u.hostname;
    technicalDetails.Protocol = u.protocol;

    if (u.protocol === 'http:') {
      add('UNENCRYPTED_HTTP', u.protocol);
    }
    if (/^\d+\.\d+\.\d+\.\d+$/.test(u.hostname)) {
      add('IP_ADDRESS_HOST', u.hostname);
    }
    if (u.username || u.password) {
      add('MISLEADING_URL_CREDENTIALS', `${u.username}${u.password ? ':' + u.password : ''}@`);
    }
    if (u.hostname.includes('xn--')) {
      add('ENCODED_PUNYCODE_DOMAIN', u.hostname);
    }
    if (['bit.ly', 'tinyurl.com', 't.co', 'shorturl.at'].includes(u.hostname)) {
      add('SHORTENED_URL', u.hostname);
    }
    if (/(?:login|verify|kyc|refund|reward)/.test(u.hostname)) {
      add('SENSITIVE_ACTION_DOMAIN', u.hostname);
    }
    if (u.hostname.split('.').length > 4) {
      add('DEEPLY_NESTED_DOMAIN', u.hostname);
    }
    if (/\.apk(?:$|\?)/i.test(raw)) {
      add('UNSOLICITED_APK_DOWNLOAD', '.apk');
    }
  };

  if (type === 'URL' || (type === 'QR_CODE' && /^https?:/i.test(content))) {
    urlCheck(content);
  } else if (type === 'PAYMENT' || (type === 'QR_CODE' && /^upi:/i.test(content))) {
    let pa = content;
    if (/^upi:/i.test(content)) {
      const u = new URL(content);
      if (u.protocol !== 'upi:' || u.hostname !== 'pay') {
        throw new Error('Enter a UPI pay URI or payment address.');
      }
      pa = u.searchParams.get('pa') || '';
      technicalDetails.Payee = u.searchParams.get('pn') || 'Not specified';
      technicalDetails.Amount = u.searchParams.get('am') || 'User entered';
    }
    if (!/^[\w.\-]{2,256}@[a-zA-Z][a-zA-Z0-9.\-]{1,64}$/.test(pa)) {
      throw new Error('Enter a valid UPI address such as merchant@bank, or a upi://pay URI.');
    }
    technicalDetails['UPI address'] = pa;
    if (/(refund|support|helpdesk|lottery|reward|cashback)/i.test(pa.split('@')[0])) {
      add('REFUND_SUPPORT_PAYEE', pa);
    }
    // Informational note
    add('PAYMENT_UNVERIFIED_FORMAT', pa);
  } else {
    // MESSAGE scan
    // 1. Time pressure
    const urgencyMatch = text.match(/\b(urgent|urgently|immediately|last warning|final notice|expire today|within 24 hours|act now)\b/i);
    if (urgencyMatch) {
      add('URGENCY_TIME_PRESSURE', urgencyMatch[0]);
    }

    // 2. Threat of loss, arrest, or disconnection
    if (/\b(blocked|suspended|disconnected|arrest|arrested|legal action|penalty|deactivated)\b/i.test(text) &&
        /\b(pay|click|call|verify|kyc|account|contact|unblock)\b/i.test(text)) {
      const threatSnippet = (content.match(/[^.!?;\n]*\b(blocked|suspended|disconnected|arrest|legal action|penalty|deactivated)\b[^.!?;\n]*/i) || [content])[0].trim();
      add('THREAT_COERCION', threatSnippet.slice(0, 100));
    }

    // 3. Authority impersonation
    if (/\b(police|cbi|rbi|income tax|customs|court|cyber crime|electricity board|power authority)\b/i.test(text) &&
        /\b(officer|inspector|official|department|notice|order|arrest|department)\b/i.test(text)) {
      const impMatch = (content.match(/[^.!?;\n]*\b(police|cbi|rbi|income tax|customs|court|electricity board)\b[^.!?;\n]*/i) || [content])[0].trim();
      add('IMPERSONATION_AUTHORITY', impMatch.slice(0, 100));
    }

    // 4. Remote access tool request
    if (/\b(install|download|open|grant access)\b.{0,50}\b(anydesk|teamviewer|quicksupport|rustdesk|screen share|remote control)\b|\b(anydesk|teamviewer|quicksupport|rustdesk)\b/i.test(text)) {
      const remoteSnippet = (content.match(/[^.!?;\n]*\b(anydesk|teamviewer|quicksupport|rustdesk|remote control)\b[^.!?;\n]*/i) || [content])[0].trim();
      add('REMOTE_ACCESS_REQUEST', remoteSnippet.slice(0, 100));
    }

    // 5. Context-aware sensitive credential disclosure check (sentence-by-sentence)
    const sentences = content.split(/[.!?;\n]+/).map(s => s.trim()).filter(Boolean);
    for (const sentence of sentences) {
      const sLower = sentence.toLowerCase();
      // Educational / protective advice check
      const isProtective =
        /\b(never|do not|don't|should not|shouldn't|cannot|won't)\b.{0,30}\b(share|send|enter|give|disclose|provide|tell)\b.{0,30}\b(otp|pin|password|cvv)\b/i.test(sLower) ||
        /\b(bank|official|police|support|team)\b.{0,35}\b(never asks?|will never ask)\b/i.test(sLower) ||
        /\bkeep\b.{0,25}\b(otp|pin|password|cvv)\b.{0,20}\b(secret|private|safe)\b/i.test(sLower);

      if (!isProtective) {
        // Direct request to disclose credentials to another party
        const directDisclosure =
          /\b(share|send|provide|tell|give|forward|reply with|message|dm|sms|disclose)\b.{0,50}\b(otp|pin|password|cvv)\b|\b(otp|pin|password|cvv)\b.{0,50}\b(share|send|provide|tell|give|forward|reply|disclose)\b/i.test(sLower) ||
          /\b(enter|confirm|verify)\b.{0,30}\b(otp|pin|cvv)\b.{0,40}\b(here|link|now|immediately|to unblock|to verify|below)\b/i.test(sLower);

        if (directDisclosure) {
          add('CREDENTIAL_DISCLOSURE_REQUEST', sentence.slice(0, 100));
          break;
        }
      }
    }

    // 6. Advance payment demand (prize, refund, job fee)
    if (/\b(pay|deposit|transfer|send fee|registration fee)\b.{0,55}\b(refund|receive|prize|job|lottery|reward)\b|\b(refund|prize|job|lottery|reward)\b.{0,55}\b(pay|deposit|fee|transfer)\b/i.test(text)) {
      const advSnippet = (content.match(/[^.!?;\n]*\b(pay|deposit|fee)\b[^.!?;\n]*/i) || [content])[0].trim();
      add('ADVANCE_PAYMENT_DEMAND', advSnippet.slice(0, 100));
    }

    // 7. Prize or lottery claim action (if no advance payment already triggered)
    if (!signalMap.has('ADVANCE_PAYMENT_DEMAND') &&
        /\b(lottery|lucky draw|prize|winner|won)\b/i.test(text) &&
        /\b(claim|click|call|contact|deposit|fee)\b/i.test(text)) {
      const prizeSnippet = (content.match(/[^.!?;\n]*\b(lottery|lucky draw|prize|winner|won)\b[^.!?;\n]*/i) || [content])[0].trim();
      add('PRIZE_CLAIM_ACTION', prizeSnippet.slice(0, 100));
    }

    // 8. Embedded links
    for (const link of content.match(/https?:\/\/[^\s<>]+/g) || []) {
      try {
        urlCheck(link.replace(/[),.!]+$/, ''));
      } catch {
        add('MALFORMED_LINK', link.slice(0, 80));
      }
    }

    // 9. APK file mentioned
    if (/\.apk\b/i.test(text) && !technicalDetails.Host) {
      add('UNSOLICITED_APK_DOWNLOAD', '.apk');
    }
  }

  const signals = Array.from(signalMap.values());
  const rubric = computeRubricScore(signals);

  return {
    scanType: type,
    riskScore: rubric.riskScore,
    scoreMax: rubric.scoreMax,
    scoringVersion: rubric.scoringVersion,
    riskLevel: rubric.riskLevel,
    scoreLabel: rubric.scoreLabel,
    scoreReason: rubric.scoreReason,
    signals,
    technicalDetails,
    explanation: rubric.riskScore > 0
      ? `Detected patterns require independent verification. ${rubric.scoreReason}`
      : 'No configured risk indicators were detected. Sender identity, TLS certificates, domain ownership, reputation, and destination were not independently verified.',
    recommendations: rubric.riskScore >= 2
      ? [
          'Pause before clicking, downloading or paying.',
          'Verify the request using an independently obtained official contact.',
          'Keep OTPs, UPI PINs and passwords private.'
        ]
      : [
          'Verify the sender, TLS certificate, and destination independently.',
          'A low score is not a guarantee of safety.'
        ],
    analysisEngine: 'Local rule assessment',
    assessed: true
  };
}

export function normalizeAI(raw, type, content = '', isImage = false) {
  if (!raw || typeof raw !== 'object' || typeof raw.assessed !== 'boolean') {
    throw new Error('Incomplete AI assessment');
  }

  if (!raw.assessed) {
    return {
      scanType: type,
      assessed: false,
      riskScore: null,
      scoreMax: 5,
      scoringVersion: 'rubric-v1',
      riskLevel: 'UNABLE',
      scoreLabel: 'Unable to Assess',
      scoreReason: String(raw.explanation || 'Insufficient evidence to assess input.').slice(0, 500),
      signals: [],
      technicalDetails: {},
      explanation: String(raw.explanation || 'Insufficient evidence.').slice(0, 4000),
      recommendations: Array.isArray(raw.recommendations) && raw.recommendations.length
        ? raw.recommendations.slice(0, 8).map(String)
        : ['Try a clearer image or provide more context.'],
      analysisEngine: 'Gemini AI'
    };
  }

  const rawList = raw.indicators || raw.signals;
  if (!Array.isArray(rawList)) {
    throw new Error('Invalid AI response: missing indicators array');
  }
  if (typeof raw.explanation !== 'string' || !Array.isArray(raw.recommendations)) {
    throw new Error('Invalid AI response: missing explanation or recommendations');
  }

  const validatedSignals = [];
  const normalizedContent = typeof content === 'string' ? content.toLowerCase() : '';

  for (const item of rawList) {
    if (!item || typeof item !== 'object') {
      throw new Error('Invalid indicator item in AI response');
    }
    const code = item.code;
    if (!code || !INDICATOR_CATALOGUE[code]) {
      throw new Error(`Invalid or unknown indicator code: ${code}`);
    }
    const catalogueDef = INDICATOR_CATALOGUE[code];

    const evidence = typeof item.evidence === 'string' ? item.evidence.trim() : '';
    if (!evidence) {
      throw new Error(`Missing evidence for indicator ${code}`);
    }

    // Quoted evidence proves where the substring occurs in the supplied input, not that its classification is correct.
    if (!isImage && type !== 'IMAGE' && normalizedContent) {
      if (!normalizedContent.includes(evidence.toLowerCase())) {
        throw new Error(`Quoted evidence "${evidence}" does not occur in supplied content`);
      }
    }

    const severity = ['CRITICAL', 'WARNING', 'INFO'].includes(item.severity)
      ? item.severity
      : catalogueDef.defaultSeverity;

    validatedSignals.push({
      code,
      title: String(item.title || catalogueDef.name).slice(0, 200),
      description: String(item.description || catalogueDef.description).slice(0, 1500),
      severity,
      evidence: (isImage || type === 'IMAGE') ? `[AI Vision Evidence]: ${evidence}` : evidence
    });
  }

  const rubric = computeRubricScore(validatedSignals);

  return {
    scanType: type,
    assessed: true,
    riskScore: rubric.riskScore,
    scoreMax: rubric.scoreMax,
    scoringVersion: rubric.scoringVersion,
    riskLevel: rubric.riskLevel,
    scoreLabel: rubric.scoreLabel,
    scoreReason: rubric.scoreReason,
    signals: validatedSignals.slice(0, 12),
    technicalDetails: {},
    explanation: raw.explanation.slice(0, 4000),
    recommendations: raw.recommendations.slice(0, 8).map(String),
    analysisEngine: 'Gemini AI'
  };
}
