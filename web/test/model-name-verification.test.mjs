import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

process.env.NODE_ENV = 'test';
process.env.GEMINI_API_KEY = 'test-placeholder';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.join(__dirname, '..');

const nativeFetch = globalThis.fetch;
let geminiMode = 'ok';
globalThis.fetch = async (url, opts) => {
  if (String(url).startsWith('https://generativelanguage.googleapis.com/')) {
    if (geminiMode === '404') {
      return new Response('{"error":{"message":"Model not found"}}', { status: 404 });
    }
    return Response.json({
      candidates: [{
        content: {
          parts: [{
            text: JSON.stringify({
              assessed: true,
              indicators: [],
              explanation: 'No configured risk indicators.',
              recommendations: ['Verify independently.']
            })
          }]
        }
      }]
    });
  }
  return nativeFetch(url, opts);
};

const { server, sanitizeModel, sanitizeFallbackModel, isValidGeminiModelName } = await import('../server.mjs');

let base;
test.before(async () => {
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  base = `http://127.0.0.1:${server.address().port}`;
});

test.after(async () => {
  globalThis.fetch = nativeFetch;
  await new Promise(resolve => server.close(resolve));
});

test('BUG-04: sanitizeModel & sanitizeFallbackModel reject deprecated, malformed, and path-unsafe model names', () => {
  const invalidInputs = [
    '',
    '   ',
    null,
    undefined,
    'gemini-',
    'gemini-pro',
    'gemini-1.5-flash',
    'gemini-1.5-pro',
    'gemini-2.0-flash',
    'gemini-2.5-flash',
    'gemini-3.8-flash/extra',
    'gemini-3.8-flash?alt=sse',
    'gpt-4o'
  ];

  for (const raw of invalidInputs) {
    assert.equal(sanitizeModel(raw), 'gemini-3.8-flash', `Primary sanitizeModel failed for ${String(raw)}`);
    assert.equal(sanitizeFallbackModel(raw), 'gemini-3.5-flash-lite', `Fallback sanitizeFallbackModel failed for ${String(raw)}`);
  }

  for (const valid of ['gemini-3.8-flash', 'gemini-3.7-flash', 'gemini-3.8-pro', 'gemini-3.5-flash-lite']) {
    assert.equal(isValidGeminiModelName(valid), true);
    assert.equal(sanitizeModel(valid), valid);
  }
});

test('BUG-04: /api/status exposes validated modelVerification metadata and classifies HTTP 404 as model_availability', async () => {
  geminiMode = 'ok';
  const statusRes = await nativeFetch(`${base}/api/status`);
  const status = await statusRes.json();
  assert.equal(status.model, 'gemini-3.8-flash');
  assert.equal(status.fallbackModel, 'gemini-3.5-flash-lite');
  assert.deepEqual(status.modelVerification, {
    primary: 'gemini-3.8-flash',
    fallback: 'gemini-3.5-flash-lite',
    validated: true
  });

  geminiMode = '404';
  const analyzeRes = await nativeFetch(`${base}/api/analyze`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ type: 'MESSAGE', content: 'Hello test', useAI: true })
  });
  assert.equal(analyzeRes.status, 200);

  const after404 = await (await nativeFetch(`${base}/api/status`)).json();
  assert.equal(after404.aiStatus, 'degraded');
  assert.equal(after404.aiErrorCause, 'model_availability');
});

test('BUG-04: render.yaml, .env.example, TS gemini.ts, and app.js stay aligned on validated Gemini 3.8 / 3.5-lite models', () => {
  const renderYaml = fs.readFileSync(path.join(rootDir, 'render.yaml'), 'utf8');
  const envExample = fs.readFileSync(path.join(rootDir, '.env.example'), 'utf8');
  const geminiTs = fs.readFileSync(path.join(rootDir, 'server', 'src', 'gemini.ts'), 'utf8');
  const appJs = fs.readFileSync(path.join(rootDir, 'public', 'app.js'), 'utf8');

  assert.match(renderYaml, /value:\s*gemini-3\.8-flash/);
  assert.match(renderYaml, /value:\s*gemini-3\.5-flash-lite/);
  assert.match(envExample, /GEMINI_MODEL=gemini-3\.8-flash/);
  assert.match(envExample, /GEMINI_FALLBACK_MODEL=gemini-3\.5-flash-lite/);
  assert.match(geminiTs, /return\s+'gemini-3\.8-flash'/);
  assert.match(appJs, /gemini-3\.8-flash/);
  assert.match(appJs, /model_availability/);
});
