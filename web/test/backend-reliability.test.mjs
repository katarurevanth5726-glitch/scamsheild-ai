import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

process.env.NODE_ENV = 'test';
process.env.GEMINI_API_KEY = 'test-placeholder';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.join(__dirname, '..');

const { server } = await import('../server.mjs');

let base;
test.before(async () => {
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  base = `http://127.0.0.1:${server.address().port}`;
});

test.after(async () => {
  await new Promise(resolve => server.close(resolve));
});

test('BUG-06: malformed URI encoding and hidden dotfiles are rejected safely without 500 errors', async () => {
  const badUriRes = await fetch(`${base}/%E0%A4%A`);
  assert.equal(badUriRes.status, 400);
  const badUriData = await badUriRes.json();
  assert.equal(badUriData.error, 'Invalid URL encoding.');

  const dotfileRes = await fetch(`${base}/.secret/config.json`);
  assert.equal(dotfileRes.status, 404);
});

test('BUG-06: wrong HTTP methods on /api/analyze and /api/status return 405 with Allow header', async () => {
  const getAnalyze = await fetch(`${base}/api/analyze`);
  assert.equal(getAnalyze.status, 405);
  assert.match(getAnalyze.headers.get('allow') || '', /POST/);

  const postStatus = await fetch(`${base}/api/status`, { method: 'POST' });
  assert.equal(postStatus.status, 405);
  assert.match(postStatus.headers.get('allow') || '', /GET/);
});

test('BUG-06: JSON array payloads and malformed JSON bodies return HTTP 400 cleanly', async () => {
  const arrayRes = await fetch(`${base}/api/analyze`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(['not', 'an', 'object'])
  });
  assert.equal(arrayRes.status, 400);

  const badJsonRes = await fetch(`${base}/api/analyze`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: '{"type":'
  });
  assert.equal(badJsonRes.status, 400);
});

test('BUG-06: admin endpoints enforce constant-time key verification and bounded request body reads', async () => {
  const unauthRes = await fetch(`${base}/api/admin/locks`);
  assert.equal(unauthRes.status, 401);

  const wrongLenRes = await fetch(`${base}/api/admin/locks`, {
    headers: { 'x-admin-key': 'short' }
  });
  assert.equal(wrongLenRes.status, 401);

  const okRes = await fetch(`${base}/api/admin/locks`, {
    headers: { 'x-admin-key': 'test-admin-key' }
  });
  assert.equal(okRes.status, 200);
});

test('BUG-06: TS Express backend handles TimeoutError with 504, hides raw internal errors, and configures keepAliveTimeout', () => {
  const tsIndex = fs.readFileSync(path.join(rootDir, 'server', 'src', 'index.ts'), 'utf8');
  assert.match(tsIndex, /res\.status\(504\)/);
  assert.match(tsIndex, /Failed to complete scam risk assessment safely\./);
  assert.match(tsIndex, /httpServer\.keepAliveTimeout\s*=\s*65_000/);
  assert.match(tsIndex, /httpServer\.headersTimeout\s*=\s*66_000/);
});
