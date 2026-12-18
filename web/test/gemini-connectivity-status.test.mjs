import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

process.env.NODE_ENV = 'test';
process.env.GEMINI_API_KEY = 'test-placeholder';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.join(__dirname, '..');

const nativeFetch = globalThis.fetch;
let fakeGeminiMode = 'ok';
globalThis.fetch = async (url, opts) => {
  if (String(url).startsWith('https://generativelanguage.googleapis.com/')) {
    if (fakeGeminiMode === '401') {
      return new Response('{"error":{"message":"API key invalid"}}', { status: 401 });
    }
    return Response.json({
      candidates: [{
        content: {
          parts: [{
            text: JSON.stringify({
              assessed: true,
              indicators: [],
              explanation: 'No configured risk indicators detected.',
              recommendations: ['Verify independently.']
            })
          }]
        }
      }]
    });
  }
  return nativeFetch(url, opts);
};

const { server, isValidApiKey } = await import('../server.mjs');

let base;
test.before(async () => {
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  base = `http://127.0.0.1:${server.address().port}`;
});

test.after(async () => {
  globalThis.fetch = nativeFetch;
  await new Promise(resolve => server.close(resolve));
});

test('BUG-02: isValidApiKey rejects empty strings, whitespace, and .env.example placeholder tokens', () => {
  assert.equal(isValidApiKey(''), false);
  assert.equal(isValidApiKey('   '), false);
  assert.equal(isValidApiKey('MY_GEMINI_API_KEY'), false);
  assert.equal(isValidApiKey('YOUR_GEMINI_API_KEY'), false);
  assert.equal(isValidApiKey('your_api_key_here'), false);
  assert.equal(isValidApiKey('REPLACE_ME'), false);
  assert.equal(isValidApiKey(null), false);
  assert.equal(isValidApiKey('AIzaSyExampleKey123456'), true);
});

test('BUG-02: /api/status and /api/health expose unified connectivity status and track degraded vs ready runtime state', async () => {
  fakeGeminiMode = 'ok';
  const okStatusRes = await nativeFetch(`${base}/api/status`);
  assert.equal(okStatusRes.status, 200);
  const okStatus = await okStatusRes.json();
  assert.equal(okStatus.status, 'ok');
  assert.equal(okStatus.backendOnline, true);
  assert.equal(okStatus.aiConfigured, true);
  assert.equal(okStatus.geminiConfigured, true);
  assert.equal(okStatus.localScanningAvailable, true);
  assert.ok(typeof okStatus.model === 'string' && okStatus.model.length > 0);

  const healthRes = await nativeFetch(`${base}/api/health`);
  assert.equal(healthRes.status, 200);
  const health = await healthRes.json();
  assert.equal(health.geminiConfigured, okStatus.aiConfigured);
  assert.equal(health.model, okStatus.model);

  // Trigger a Gemini authentication failure -> runtime status becomes degraded
  fakeGeminiMode = '401';
  const failAnalyzeRes = await nativeFetch(`${base}/api/analyze`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ type: 'MESSAGE', content: 'Hello team', useAI: true })
  });
  assert.equal(failAnalyzeRes.status, 200);

  const degradedRes = await nativeFetch(`${base}/api/status`);
  const degraded = await degradedRes.json();
  assert.equal(degraded.aiStatus, 'degraded');
  assert.equal(degraded.aiErrorCause, 'authentication');

  // Subsequent successful call restores ready status
  fakeGeminiMode = 'ok';
  await nativeFetch(`${base}/api/analyze`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ type: 'MESSAGE', content: 'Hello team', useAI: true })
  });
  const recoveredRes = await nativeFetch(`${base}/api/status`);
  const recovered = await recoveredRes.json();
  assert.equal(recovered.aiStatus, 'ready');
  assert.equal(recovered.aiErrorCause, null);
});

test('BUG-02: frontend resolveApiBase uses same-origin for deployed web hosts and updates all status elements on failure', async () => {
  const appJs = fs.readFileSync(path.join(rootDir, 'public', 'app.js'), 'utf8');
  const resolveMatch = appJs.match(/function resolveApiBase\(\) \{[\s\S]*?\n\}/);
  assert.ok(resolveMatch);

  const makeCtx = (loc) => {
    const ctx = {
      PRODUCTION_API_BASE: 'https://scamsheild-ai-jhga.onrender.com',
      window: { location: loc }
    };
    vm.createContext(ctx);
    vm.runInContext(resolveMatch[0], ctx);
    return ctx.resolveApiBase();
  };

  assert.equal(makeCtx({ protocol: 'https:', origin: 'https://custom.scamshield.example' }), 'https://custom.scamshield.example');
  assert.equal(makeCtx({ protocol: 'http:', origin: 'http://127.0.0.1:3000' }), 'http://127.0.0.1:3000');
  assert.equal(makeCtx({ protocol: 'file:', origin: 'null' }), 'https://scamsheild-ai-jhga.onrender.com');

  const html = fs.readFileSync(path.join(rootDir, 'public', 'index.html'), 'utf8');
  assert.match(html, /id="ai-status" class="status-pill status-local"/);

  // Verify updateConnectivityStatus updates tool-gemini-status even on fetch error
  const elements = new Map();
  for (const id of ['status-net-val', 'status-srv-val', 'status-ai-val', 'status-loc-val', 'ai-status', 'ai-status-text', 'tool-gemini-status', 'connectivity-popover', 'connectivity-bar']) {
    elements.set(id, {
      id,
      textContent: '',
      className: '',
      hidden: true,
      style: {},
      attrs: {},
      setAttribute(k, v) { this.attrs[k] = String(v); },
      contains() { return false; }
    });
  }
  const fnMatch = appJs.match(/let connectivityCheckSeq = 0;[\s\S]*?\nfunction dismissSplash\(\)/);
  assert.ok(fnMatch);
  const bodyCode = fnMatch[0].replace(/\nfunction dismissSplash\(\)$/, '');
  const uiCtx = {
    $: id => elements.get(id) || null,
    navigator: { onLine: true },
    window: { addEventListener() {} },
    document: { addEventListener() {} },
    AbortSignal: { timeout: () => undefined },
    fetchApi: async () => { throw new Error('Connection refused'); }
  };
  vm.createContext(uiCtx);
  vm.runInContext(bodyCode, uiCtx);
  await uiCtx.updateConnectivityStatus();

  assert.match(elements.get('status-srv-val').textContent, /Unreachable/i);
  assert.equal(elements.get('status-ai-val').textContent, 'Unavailable');
  assert.equal(elements.get('tool-gemini-status').textContent, '● Unavailable');
  assert.equal(elements.get('tool-gemini-status').className, 'tool-state');
});
