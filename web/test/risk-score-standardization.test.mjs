import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { assess, computeRubricScore, normalizeAI } from '../risk.mjs';
import { sanitizeThreatRecord } from '../db/threat.schema.mjs';
import { assessUrl } from '../services/url.service.mjs';
import { assessUpiPayment } from '../services/upi.service.mjs';
import { assessMessage } from '../services/message.service.mjs';
import { assessImage } from '../services/image.service.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.join(__dirname, '..');

test('BUG-01: index.html interpretation guide aligns headings with standardized 0–5 threat rubric', () => {
  const html = fs.readFileSync(path.join(rootDir, 'public', 'index.html'), 'utf8');
  assert.doesNotMatch(html, /Score 0–19|Score 20–59|Score 60–100/);
  assert.match(html, /Low Risk \(Level 0–1\)/);
  assert.match(html, /Suspicious \(Level 2–3\)/);
  assert.match(html, /High Risk to Critical Threat \(Level 4–5\)/);
});

test('BUG-01: sanitizeThreatRecord preserves explicit 0 riskScore and clamps within 0–5', () => {
  const safeRecord = sanitizeThreatRecord({
    type: 'URL',
    key: 'https://benign.example.org',
    riskScore: 0,
    category: 'GENERAL',
    title: 'False positive cleared',
    description: 'Confirmed benign'
  });
  assert.equal(safeRecord.riskScore, 0);
  assert.equal(safeRecord.riskLevel, 'LOW');

  const clampedHigh = sanitizeThreatRecord({
    type: 'URL',
    key: 'https://bad.example.org',
    riskScore: 99,
    category: 'PHISHING_DOMAIN',
    title: 'Clamped threat',
    description: 'Should cap at 5'
  });
  assert.equal(clampedHigh.riskScore, 5);
  assert.equal(clampedHigh.riskLevel, 'HIGH_RISK');
});

test('BUG-01: all active local/service scanners emit standardized rubric-v1 0–5 metadata', () => {
  const outputs = [
    assess('URL', 'https://example.com'),
    assessUrl('https://192.0.2.1/login'),
    assessUpiPayment('merchant@icici'),
    assessMessage('Send OTP now urgently'),
    assessImage('data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=')
  ];

  for (const out of outputs) {
    assert.equal(out.scoringVersion, 'rubric-v1');
    assert.equal(out.scoreMax, 5);
    if (out.assessed === false) {
      assert.equal(out.riskScore, null);
      assert.equal(out.riskLevel, 'UNABLE');
    } else {
      assert.ok(Number.isInteger(out.riskScore) && out.riskScore >= 0 && out.riskScore <= 5);
      assert.ok(['LOW', 'SUSPICIOUS', 'HIGH_RISK'].includes(out.riskLevel));
    }
  }

  const ai = normalizeAI(
    {
      assessed: true,
      indicators: [{ code: 'URGENCY_TIME_PRESSURE', evidence: 'urgent' }],
      explanation: 'Urgency only',
      recommendations: ['Pause before acting.']
    },
    'MESSAGE',
    'Please respond, urgent'
  );
  assert.equal(ai.scoringVersion, 'rubric-v1');
  assert.equal(ai.scoreMax, 5);
  assert.equal(ai.riskScore, 1);
  assert.equal(computeRubricScore([]).scoreMax, 5);
});

test('BUG-01: formatRiskScoreDisplay handles 0–5, Unable, Demo, and legacy history cleanly', () => {
  const appJs = fs.readFileSync(path.join(rootDir, 'public', 'app.js'), 'utf8');
  const match = appJs.match(/function formatRiskScoreDisplay[\s\S]*?\n\}/);
  assert.ok(match, 'formatRiskScoreDisplay helper must exist in public/app.js');
  const formatRiskScoreDisplay = new Function(`${match[0]}; return formatRiskScoreDisplay;`)();

  assert.equal(formatRiskScoreDisplay({ riskScore: 0, scoreMax: 5, scoringVersion: 'rubric-v1', assessed: true }), '0/5');
  assert.equal(formatRiskScoreDisplay({ riskScore: 4, scoreMax: 5, assessed: true }, ' (Demo)'), '4/5 (Demo)');
  assert.equal(formatRiskScoreDisplay({ riskScore: null, assessed: false, scoringVersion: 'rubric-v1' }), 'Unable');
  assert.equal(formatRiskScoreDisplay({ riskScore: 85, assessed: true }), 'Legacy 85/100');
});

test('BUG-01: TS client/server demo samples and Gemini scoring schema use standardized 0–5 scale', () => {
  const demoSamplesTs = fs.readFileSync(path.join(rootDir, 'client', 'src', 'data', 'demoSamples.ts'), 'utf8');
  const matches = [...demoSamplesTs.matchAll(/riskScore:\s*(\d+)/g)].map(m => Number(m[1]));
  assert.ok(matches.length >= 7);
  for (const score of matches) {
    assert.ok(score >= 0 && score <= 5, `Demo sample riskScore ${score} must be within 0–5`);
  }

  const geminiTs = fs.readFileSync(path.join(rootDir, 'server', 'src', 'gemini.ts'), 'utf8');
  assert.match(geminiTs, /between 0 .* and 5/i);
  assert.match(geminiTs, /scoringVersion:\s*'rubric-v1'/);
  assert.match(geminiTs, /scoreMax:\s*5/);

  const resultCardTsx = fs.readFileSync(path.join(rootDir, 'client', 'src', 'components', 'result', 'ResultCard.tsx'), 'utf8');
  assert.doesNotMatch(resultCardTsx, /Threat Gauge: \$\{result\.riskScore\}\/100/);
  assert.match(resultCardTsx, /scoringVersion === 'rubric-v1'/);
});
