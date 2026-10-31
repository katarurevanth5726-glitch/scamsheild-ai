import test from 'node:test';
import assert from 'node:assert/strict';
import {
  assess,
  normalizeAI,
  computeRubricScore,
  INDICATOR_CATALOGUE
} from '../risk.mjs';

test('INDICATOR_CATALOGUE contains stable codes with explicit categories', () => {
  const codes = Object.keys(INDICATOR_CATALOGUE);
  assert.ok(codes.length >= 15);

  const categories = new Set(['CRITICAL', 'SUSPICIOUS', 'WEAK', 'INFO']);
  for (const [code, def] of Object.entries(INDICATOR_CATALOGUE)) {
    assert.equal(def.code, code, `Code mismatch in catalog for ${code}`);
    assert.ok(categories.has(def.category), `Invalid category ${def.category} for ${code}`);
    assert.ok(typeof def.name === 'string' && def.name.length > 0);
    assert.ok(typeof def.description === 'string' && def.description.length > 0);
    assert.ok(['CRITICAL', 'WARNING', 'INFO'].includes(def.defaultSeverity));
  }
});

test('Rule 0: No configured warning indicators detected', () => {
  const res = assess('MESSAGE', 'Good morning! The meeting is scheduled for 10 AM.');
  assert.equal(res.riskScore, 0);
  assert.equal(res.riskLevel, 'LOW');
  assert.equal(res.scoreMax, 5);
  assert.equal(res.scoringVersion, 'rubric-v1');
  assert.equal(res.scoreLabel, '0/5 - No Warning Indicators');
  assert.match(res.scoreReason, /Level 0 applied/);
  assert.match(res.scoreReason, /does not independently verify/i);
  assert.doesNotMatch(res.scoreReason, /guaranteed safe/i);
});

test('Rule 1: Exactly one weak indicator without stronger indicator', () => {
  // Urgency only
  const resUrgent = assess('MESSAGE', 'Please review this document today urgently.');
  assert.equal(resUrgent.riskScore, 1);
  assert.equal(resUrgent.riskLevel, 'LOW');
  assert.equal(resUrgent.scoreLabel, '1/5 - Single Weak Indicator');
  assert.match(resUrgent.scoreReason, /Level 1 applied/);
  assert.match(resUrgent.scoreReason, /URGENCY_TIME_PRESSURE/);

  // Shortened URL only
  const resShort = assess('URL', 'https://bit.ly/3sampleLink');
  assert.equal(resShort.riskScore, 1);
  assert.equal(resShort.riskLevel, 'LOW');
  assert.match(resShort.scoreReason, /SHORTENED_URL/);

  // HTTP URL without other indicators
  const resHttp = assess('URL', 'http://example.com/index.html');
  assert.equal(resHttp.riskScore, 1);
  assert.equal(resHttp.riskLevel, 'LOW');
  assert.match(resHttp.scoreReason, /UNENCRYPTED_HTTP/);
});

test('Rule 2: Multiple distinct weak indicators OR one meaningful suspicious indicator', () => {
  // Multiple distinct weak indicators: HTTP + shortened link
  const resMultipleWeak = assess('URL', 'http://bit.ly/3sampleLink');
  assert.equal(resMultipleWeak.riskScore, 2);
  assert.equal(resMultipleWeak.riskLevel, 'SUSPICIOUS');
  assert.equal(resMultipleWeak.scoreLabel, '2/5 - Suspicious / Multiple Weak Indicators');
  assert.match(resMultipleWeak.scoreReason, /multiple distinct weak indicators/);

  // One meaningful suspicious indicator: numeric IP address host
  const resIp = assess('URL', 'https://192.0.2.1/portal');
  assert.equal(resIp.riskScore, 2);
  assert.equal(resIp.riskLevel, 'SUSPICIOUS');
  assert.match(resIp.scoreReason, /IP_ADDRESS_HOST/);

  // One meaningful suspicious indicator: sensitive-action wording in domain
  const resSensDomain = assess('URL', 'https://secure-kyc-verify-portal.net/index');
  assert.equal(resSensDomain.riskScore, 2);
  assert.equal(resSensDomain.riskLevel, 'SUSPICIOUS');
  assert.match(resSensDomain.scoreReason, /SENSITIVE_ACTION_DOMAIN/);
});

test('Rule 3: Suspicious request with pressure/coercion OR advance payment demand', () => {
  // Advance payment demand
  const resAdv = assess('MESSAGE', 'Congratulations! You won the lottery prize. Pay a fee of 500 deposit to receive your reward.');
  assert.equal(resAdv.riskScore, 3);
  assert.equal(resAdv.riskLevel, 'SUSPICIOUS');
  assert.equal(resAdv.scoreLabel, '3/5 - Suspicious with Coercion / Advance Payment');
  assert.match(resAdv.scoreReason, /ADVANCE_PAYMENT_DEMAND/);

  // Suspicious indicator (sensitive domain) + pressure (urgency)
  const resSensUrgent = assess('MESSAGE', 'Act now! Immediately verify your account at https://bank-login-update.com');
  assert.equal(resSensUrgent.riskScore, 3);
  assert.equal(resSensUrgent.riskLevel, 'SUSPICIOUS');
  assert.match(resSensUrgent.scoreReason, /Level 3 applied/);

  // Suspicious indicator (IP host) + pressure (urgency)
  const resIpUrgent = assess('MESSAGE', 'Urgent notice! Open https://192.0.2.1/notice immediately.');
  assert.equal(resIpUrgent.riskScore, 3);
  assert.equal(resIpUrgent.riskLevel, 'SUSPICIOUS');
});

test('Rule 4: Direct request to disclose sensitive credentials or grant remote control', () => {
  // Direct credential request (without urgency or threat)
  const resCred = assess('MESSAGE', 'Please share your OTP so we can complete system synchronization.');
  assert.equal(resCred.riskScore, 4);
  assert.equal(resCred.riskLevel, 'HIGH_RISK');
  assert.equal(resCred.scoreLabel, '4/5 - Direct Credential or Control Request');
  assert.match(resCred.scoreReason, /CREDENTIAL_DISCLOSURE_REQUEST/);

  // Remote control tool request
  const resRemote = assess('MESSAGE', 'Please install AnyDesk and grant access to resolve your issue.');
  assert.equal(resRemote.riskScore, 4);
  assert.equal(resRemote.riskLevel, 'HIGH_RISK');
  assert.match(resRemote.scoreReason, /REMOTE_ACCESS_REQUEST/);

  // Levels 4 and 5 must require CREDENTIAL_DISCLOSURE_REQUEST or REMOTE_ACCESS_REQUEST.
  // URL containing userinfo does not itself demonstrate a request to disclose credentials and scores 2.
  const resCredUrl = assess('URL', 'https://user:secret@legitbank.com.attacker.com/login');
  assert.equal(resCredUrl.riskScore, 2);
  assert.equal(resCredUrl.riskLevel, 'SUSPICIOUS');
});

test('Rule 5: Level-4 request combined with urgency, threats, impersonation, or secondary critical indicator', () => {
  // Credential disclosure + urgency
  const resUrgentOtp = assess('MESSAGE', 'Urgent! Send your OTP immediately.');
  assert.equal(resUrgentOtp.riskScore, 5);
  assert.equal(resUrgentOtp.riskLevel, 'HIGH_RISK');
  assert.equal(resUrgentOtp.scoreLabel, '5/5 - Critical Credential/Control with Aggravation');
  assert.match(resUrgentOtp.scoreReason, /Level 5 applied/);

  // Credential disclosure + threat of loss/blocking
  const resThreatOtp = assess('MESSAGE', 'Your debit card is blocked. Please provide your CVV and PIN to unblock.');
  assert.equal(resThreatOtp.riskScore, 5);
  assert.equal(resThreatOtp.riskLevel, 'HIGH_RISK');
  assert.match(resThreatOtp.scoreReason, /threat of loss/);

  // Credential disclosure + authority impersonation
  const resImpOtp = assess('MESSAGE', 'This is police cyber crime department inspector. Send your OTP to confirm your identity.');
  assert.equal(resImpOtp.riskScore, 5);
  assert.equal(resImpOtp.riskLevel, 'HIGH_RISK');
  assert.match(resImpOtp.scoreReason, /authority impersonation/);

  // Multiple critical indicators (e.g. Credential disclosure + remote control)
  const rubricMultiCrit = computeRubricScore(['CREDENTIAL_DISCLOSURE_REQUEST', 'REMOTE_ACCESS_REQUEST']);
  assert.equal(rubricMultiCrit.riskScore, 5);
  assert.equal(rubricMultiCrit.riskLevel, 'HIGH_RISK');
  assert.match(rubricMultiCrit.scoreReason, /secondary critical indicator/);
});

test('Deduplication: Repetition of weak or critical indicators does not inflate score', () => {
  // Repeated urgency words in text
  const resMultiUrgent = assess('MESSAGE', 'Urgent! Urgent! Immediately act now! Expire today! Urgent notice!');
  assert.equal(resMultiUrgent.riskScore, 1, 'Multiple urgency words must remain single weak indicator Level 1');

  // Repeated codes passed to scoring function
  const rubricDup = computeRubricScore([
    'URGENCY_TIME_PRESSURE',
    'URGENCY_TIME_PRESSURE',
    'URGENCY_TIME_PRESSURE'
  ]);
  assert.equal(rubricDup.riskScore, 1);

  const rubricDupCrit = computeRubricScore([
    'CREDENTIAL_DISCLOSURE_REQUEST',
    'CREDENTIAL_DISCLOSURE_REQUEST'
  ]);
  assert.equal(rubricDupCrit.riskScore, 4);
});

test('Educational advice and negation in context', () => {
  // Protective statement alone
  const pureAdvice = assess('MESSAGE', 'Remember: Never share your OTP, PIN, or password with anyone.');
  assert.equal(pureAdvice.riskScore, 0);

  const bankNotice = assess('MESSAGE', 'Bank officials will never ask for your confidential OTP or password.');
  assert.equal(bankNotice.riskScore, 0);

  // Legitimate credential entry instructions
  const legitLogin = assess('MESSAGE', 'To log into your account, enter your password on the official website.');
  assert.equal(legitLogin.riskScore, 0);

  // Mixed text: educational sentence followed by separate malicious request
  const mixed = assess('MESSAGE', 'Security Tip: Never share your OTP with strangers. Please send your OTP now to unlock account.');
  assert.ok(mixed.riskScore >= 4, 'Protective sentence must not suppress malicious credential request');
  assert.equal(mixed.riskLevel, 'HIGH_RISK');
});

test('AI validation rejects invalid codes, missing evidence, and unquoted text', () => {
  // Missing indicators array
  assert.throws(
    () => normalizeAI({ assessed: true }, 'MESSAGE'),
    /missing indicators array/
  );

  // Unknown indicator code
  assert.throws(
    () => normalizeAI({
      assessed: true,
      indicators: [{ code: 'NON_EXISTENT_INDICATOR_999', evidence: 'xyz' }],
      explanation: 'Test',
      recommendations: []
    }, 'MESSAGE'),
    /Invalid or unknown indicator code/
  );

  // Missing evidence
  assert.throws(
    () => normalizeAI({
      assessed: true,
      indicators: [{ code: 'URGENCY_TIME_PRESSURE', evidence: '' }],
      explanation: 'Test',
      recommendations: []
    }, 'MESSAGE'),
    /Missing evidence/
  );

  // Quoted text evidence not present in supplied content
  assert.throws(
    () => normalizeAI({
      assessed: true,
      indicators: [{ code: 'URGENCY_TIME_PRESSURE', evidence: 'completely fabricated text that does not exist' }],
      explanation: 'Test',
      recommendations: []
    }, 'MESSAGE', 'Hello friend, how are you?'),
    /does not occur in supplied content/
  );
});

test('AI validation for images tags vision evidence appropriately', () => {
  const result = normalizeAI({
    assessed: true,
    indicators: [{
      code: 'THREAT_COERCION',
      evidence: 'Account suspended within 24 hours',
      severity: 'WARNING'
    }],
    explanation: 'Image contains a threatening suspension letter.',
    recommendations: ['Check independently.']
  }, 'IMAGE', '', true);

  assert.equal(result.riskScore, 2);
  assert.equal(result.riskLevel, 'SUSPICIOUS');
  assert.match(result.signals[0].evidence, /\[AI Vision Evidence\]/);
});

test('UNABLE response returns consistent rubric metadata', () => {
  const unable = normalizeAI({
    assessed: false,
    explanation: 'Image is too blurry to extract text.'
  }, 'IMAGE');

  assert.equal(unable.assessed, false);
  assert.equal(unable.riskScore, null);
  assert.equal(unable.riskLevel, 'UNABLE');
  assert.equal(unable.scoreMax, 5);
  assert.equal(unable.scoringVersion, 'rubric-v1');
  assert.equal(unable.scoreLabel, 'Unable to Assess');
  assert.ok(typeof unable.scoreReason === 'string' && unable.scoreReason.length > 0);
});

test('History summary calculation isolates rubric-v1 scans from legacy scans', () => {
  const historyData = [
    // Current rubric-v1 scans
    { riskScore: 0, scoringVersion: 'rubric-v1', assessed: true },
    { riskScore: 1, scoringVersion: 'rubric-v1', assessed: true },
    { riskScore: 2, scoringVersion: 'rubric-v1', assessed: true },
    { riskScore: 5, scoringVersion: 'rubric-v1', assessed: true },
    // Legacy scans (0-100 system)
    { riskScore: 85, assessed: true },
    { riskScore: 30, assessed: true },
    // Unassessed scans
    { riskScore: null, assessed: false, scoringVersion: 'rubric-v1' },
    { riskScore: null, assessed: false }
  ];

  const currentAssessed = historyData.filter(x => x.scoringVersion === 'rubric-v1' && x.assessed !== false && typeof x.riskScore === 'number');
  const levelCounts = [0, 1, 2, 3, 4, 5].map(lvl => currentAssessed.filter(x => x.riskScore === lvl).length);
  const legacyScans = historyData.filter(x => x.scoringVersion !== 'rubric-v1' && typeof x.riskScore === 'number' && x.riskScore !== null);
  const unassessed = historyData.filter(x => x.assessed === false || x.riskScore === null);

  assert.equal(currentAssessed.length, 4);
  assert.deepEqual(levelCounts, [1, 1, 1, 0, 0, 1]); // L0:1, L1:1, L2:1, L3:0, L4:0, L5:1
  assert.equal(legacyScans.length, 2);
  assert.equal(unassessed.length, 2);
});

test('Rubric regression cases for corrected scoring rules and wording', () => {
  // 1. https://trusted.example@other.example/ → 2
  const reg1 = assess('URL', 'https://trusted.example@other.example/');
  assert.equal(reg1.riskScore, 2);
  assert.equal(reg1.riskLevel, 'SUSPICIOUS');
  assert.equal(reg1.scoreLabel, '2/5 - Suspicious / Multiple Weak Indicators');
  assert.match(reg1.scoreReason, /MISLEADING_URL_CREDENTIALS/);

  // 2. The same URL plus urgency in a MESSAGE → 3
  const reg2 = assess('MESSAGE', 'Urgent! Verify your account immediately at https://trusted.example@other.example/');
  assert.equal(reg2.riskScore, 3);
  assert.equal(reg2.riskLevel, 'SUSPICIOUS');
  assert.equal(reg2.scoreLabel, '3/5 - Suspicious with Coercion / Advance Payment');
  assert.match(reg2.scoreReason, /Level 3 applied/);
  assert.match(reg2.scoreReason, /MISLEADING_URL_CREDENTIALS/);
  assert.match(reg2.scoreReason, /URGENCY_TIME_PRESSURE/);

  // 3. Two unrelated suspicious indicators without qualifying pressure/deception → 2
  const reg3a = computeRubricScore(['MISLEADING_URL_CREDENTIALS', 'IP_ADDRESS_HOST']);
  assert.equal(reg3a.riskScore, 2);
  assert.equal(reg3a.riskLevel, 'SUSPICIOUS');
  assert.match(reg3a.scoreReason, /Level 2 applied/);

  const reg3b = assess('URL', 'https://trusted.example@192.0.2.1/portal');
  assert.equal(reg3b.riskScore, 2);
  assert.equal(reg3b.riskLevel, 'SUSPICIOUS');

  // Suspicious indicator + weak indicator without urgency/threat/impersonation must not qualify for Level 3
  const reg3c = assess('URL', 'http://192.0.2.1/portal');
  assert.equal(reg3c.riskScore, 2);
  assert.equal(reg3c.riskLevel, 'SUSPICIOUS');

  // Single suspicious indicator (threat alone) must not count as both suspicious and its aggravating factor
  const reg3d = computeRubricScore(['THREAT_COERCION']);
  assert.equal(reg3d.riskScore, 2);
  assert.equal(reg3d.riskLevel, 'SUSPICIOUS');

  // 4. Direct OTP disclosure → 4
  const reg4 = assess('MESSAGE', 'Please share your OTP so we can complete system synchronization.');
  assert.equal(reg4.riskScore, 4);
  assert.equal(reg4.riskLevel, 'HIGH_RISK');
  assert.equal(reg4.scoreLabel, '4/5 - Direct Credential or Control Request');
  assert.match(reg4.scoreReason, /CREDENTIAL_DISCLOSURE_REQUEST/);

  // 5. OTP disclosure plus urgency → 5
  const reg5 = assess('MESSAGE', 'Urgent! Send your OTP immediately.');
  assert.equal(reg5.riskScore, 5);
  assert.equal(reg5.riskLevel, 'HIGH_RISK');
  assert.equal(reg5.scoreLabel, '5/5 - Critical Credential/Control with Aggravation');
  assert.match(reg5.scoreReason, /Level 5 applied/);

  // 6. Ordinary internationalized-domain wording must not claim confirmed spoofing
  const reg6 = assess('URL', 'https://xn--e1afmkfd.example/');
  assert.equal(reg6.riskScore, 1);
  assert.equal(reg6.riskLevel, 'LOW');
  const punySignal = reg6.signals.find(s => s.code === 'ENCODED_PUNYCODE_DOMAIN');
  assert.ok(punySignal);
  assert.match(punySignal.description, /Punycode \(xn--\) supports internationalized domain names/i);
  assert.match(punySignal.description, /does not prove lookalike spoofing/i);
  assert.doesNotMatch(punySignal.description, /confirmed spoofing|is a spoof/i);
});
