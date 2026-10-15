import test from 'node:test';
import assert from 'node:assert/strict';
import { assess, normalizeAI, computeRubricScore, INDICATOR_CATALOGUE } from '../risk.mjs';

process.env.NODE_ENV = 'test';
const { server } = await import('../server.mjs');
await new Promise(r => server.listen(0, '127.0.0.1', r));
const base = `http://127.0.0.1:${server.address().port}`;
test.after(() => server.close());

const scan = async body => {
  const r = await fetch(base + '/api/analyze', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body)
  });
  return { status: r.status, data: await r.json() };
};

test('ordinary conversation receives zero observed signals', () => {
  const res = assess('MESSAGE', 'Hi, shall we meet at college tomorrow?');
  assert.equal(res.riskScore, 0);
  assert.equal(res.riskLevel, 'LOW');
  assert.equal(res.scoreMax, 5);
  assert.equal(res.scoringVersion, 'rubric-v1');
  assert.match(res.scoreReason, /Level 0 applied/);
});

test('OTP safety advice does not trigger credential theft', () => {
  const res = assess('MESSAGE', 'Never share your OTP or password.');
  assert.equal(res.riskScore, 0);
  assert.equal(res.riskLevel, 'LOW');
  assert.match(res.scoreReason, /Level 0 applied/);
});

test('coercive OTP request scores high', () => {
  const res = assess('MESSAGE', 'Urgent! Your account is blocked. Send your OTP immediately.');
  assert.equal(res.riskLevel, 'HIGH_RISK');
  assert.equal(res.riskScore, 5);
  assert.equal(res.scoreMax, 5);
  assert.equal(res.scoringVersion, 'rubric-v1');
  assert.match(res.scoreReason, /Level 5 applied/);
});

test('URL credentials and IP host raise concern', () => {
  const res = assess('URL', 'http://bank.com@192.0.2.1/verify');
  assert.equal(res.riskScore, 2);
  assert.equal(res.riskLevel, 'SUSPICIOUS');
  assert.equal(res.scoreMax, 5);
  assert.equal(res.scoringVersion, 'rubric-v1');
});

test('valid UPI and preset amount alone do not prove fraud', () => {
  const res = assess('PAYMENT', 'upi://pay?pa=merchant@bank&am=500');
  assert.equal(res.riskScore, 0);
  assert.equal(res.riskLevel, 'LOW');
});

test('malformed URL and UPI are rejected', () => {
  assert.throws(() => assess('URL', 'just words'));
  assert.throws(() => assess('PAYMENT', 'bad payment'));
});

test('AI validation rejects missing indicators and derives labels from indicators', () => {
  assert.throws(() => normalizeAI({ assessed: true }, 'MESSAGE'));
  assert.throws(() => normalizeAI({ assessed: true, indicators: [{ code: 'INVALID_CODE', evidence: 'x' }], explanation: 'E', recommendations: [] }, 'MESSAGE'));
  const ok = normalizeAI({
    assessed: true,
    indicators: [{ code: 'CREDENTIAL_DISCLOSURE_REQUEST', evidence: 'OTP' }],
    explanation: 'Evidence',
    recommendations: []
  }, 'MESSAGE', 'send OTP');
  assert.equal(ok.riskLevel, 'HIGH_RISK');
  assert.equal(ok.riskScore, 4);
  assert.equal(ok.scoreMax, 5);
  assert.equal(ok.scoringVersion, 'rubric-v1');
});

test('API handles clean and dangerous requests', async () => {
  const clean = await scan({ type: 'MESSAGE', content: 'Hello friend' });
  assert.equal(clean.data.riskScore, 0);
  assert.equal(clean.data.scoreMax, 5);
  assert.equal(clean.data.scoringVersion, 'rubric-v1');

  const danger = await scan({ type: 'MESSAGE', content: 'Urgent send your OTP immediately' });
  assert.equal(danger.data.riskLevel, 'HIGH_RISK');
  assert.equal(danger.data.riskScore, 5);
  assert.equal(danger.data.scoreMax, 5);
  assert.equal(danger.data.scoringVersion, 'rubric-v1');
});

test('API does not fabricate image assessment', async () => {
  const image = 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+j7N8AAAAASUVORK5CYII=';
  const r = await scan({ type: 'IMAGE', image });
  assert.equal(r.data.riskScore, null);
  assert.equal(r.data.scoreMax, 5);
  assert.equal(r.data.scoringVersion, 'rubric-v1');
  assert.equal(r.data.riskLevel, 'UNABLE');
  assert.equal(r.data.scoreLabel, 'Unable to Assess');
});

test('invalid and oversized input rejected', async () => {
  assert.equal((await scan({ type: 'MESSAGE', content: '' })).status, 400);
  assert.equal((await scan({ type: 'UNKNOWN', content: 'x' })).status, 400);
  assert.equal((await scan({ type: 'MESSAGE', content: 'x'.repeat(15001) })).status, 400);
});

test('API processes camera-captured JPEG image format correctly', async () => {
  const jpeg = 'data:image/jpeg;base64,/9j/4AAQSkZJRgABAQEASABIAAD/2wBDAP//////////////////////////////////////////////////////////////////////////////////////wgALCAABAAEBAREA/8QAFBABAAAAAAAAAAAAAAAAAAAAAP/aAAgBAQABPxA=';
  const r = await scan({ type: 'IMAGE', image: jpeg });
  assert.equal(r.status, 200);
  assert.equal(r.data.riskScore, null);
  assert.equal(r.data.scoreMax, 5);
  assert.equal(r.data.scoringVersion, 'rubric-v1');
  assert.equal(r.data.riskLevel, 'UNABLE');
});

test('static files serve camera photo capture and gallery UI elements', async () => {
  const r = await fetch(base + '/');
  assert.equal(r.status, 200);
  const html = await r.text();
  assert.match(html, /btn-take-photo/);
  assert.match(html, /btn-open-gallery/);
  assert.match(html, /camera-video/);
  assert.match(html, /btn-camera-capture/);
  assert.match(html, /btn-retake/);
  assert.match(html, /remove-image/);
  assert.equal((await fetch(base + '/.env')).status, 404);
  assert.equal((await fetch(base + '/api/missing')).status, 404);
});

test('static files serve dark blue redesign elements: welcome screen, bottom tabs, safety hub', async () => {
  const r = await fetch(base + '/');
  assert.equal(r.status, 200);
  const html = await r.text();
  assert.match(html, /welcome-shield-ring/);
  assert.match(html, /btn-welcome-start/);
  assert.match(html, /btn-welcome-demo/);
  assert.match(html, /data-page="home"/);
  assert.match(html, /data-page="scan"/);
  assert.match(html, /data-page="safety"/);
  assert.match(html, /data-page="history"/);
  assert.match(html, /data-page="profile"/);
  assert.match(html, /The 4 Golden Defense Rules/);
  assert.match(html, /stat-total/);
});

test('static files serve History screen elements: search, dual filters, and report cards', async () => {
  const r = await fetch(base + '/');
  assert.equal(r.status, 200);
  const html = await r.text();
  assert.match(html, /history-search/);
  assert.match(html, /history-count-badge/);
  assert.match(html, /history-type-chips/);
  assert.match(html, /history-risk-chips/);
  assert.match(html, /data-filter-type="URL"/);
  assert.match(html, /data-filter-risk="HIGH_RISK"/);
  assert.match(html, /btn-clear-search/);
  assert.match(html, /id="clear"/);
});

test('static files serve Profile and Settings elements: avatar, security summary, 8 settings rows, about section', async () => {
  const r = await fetch(base + '/');
  assert.equal(r.status, 200);
  const html = await r.text();
  assert.match(html, /profile-avatar-initials/);
  assert.match(html, /profile-display-name/);
  assert.match(html, /profile-email-badge/);
  assert.match(html, /sec-avg-score/);
  assert.match(html, /sec-total-scans/);
  assert.match(html, /data-settings-target="edit-profile"/);
  assert.match(html, /data-settings-target="language"/);
  assert.match(html, /data-settings-target="privacy"/);
  assert.match(html, /data-settings-target="appearance"/);
  assert.match(html, /data-settings-target="notifications"/);
  assert.match(html, /data-settings-target="permissions"/);
  assert.match(html, /data-settings-target="voice"/);
  assert.match(html, /data-settings-target="reset-profile"/);
  assert.match(html, /settings-modal/);
  assert.match(html, /profile-app-footer/);
});

test('service worker serves version 5 shell cache', async () => {
  const r = await fetch(base + '/sw.js');
  assert.equal(r.status, 200);
  const js = await r.text();
  assert.match(js, /scamshield-shell-v5/);
});

test('untrusted proxy headers cannot bypass origin check or hijack host', async () => {
  const r = await fetch(base + '/api/analyze', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Origin': 'http://attacker.example.com',
      'X-Forwarded-Host': 'attacker.example.com',
      'X-Forwarded-For': '198.51.100.1'
    },
    body: JSON.stringify({ type: 'MESSAGE', content: 'test' })
  });
  assert.equal(r.status, 403);
  const data = await r.json();
  assert.equal(data.error, 'Cross-origin requests are not allowed.');
});
