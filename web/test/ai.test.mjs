import test from 'node:test';
import assert from 'node:assert/strict';

process.env.NODE_ENV = 'test';
process.env.GEMINI_API_KEY = 'test-placeholder';

const nativeFetch = globalThis.fetch;
let mode = 'ok', captured, capturedUrl, capturedUrls = [], geminiCallCount = 0;
const loggedDiagnostics = [];
const originalConsoleError = console.error;

console.error = (...args) => {
  loggedDiagnostics.push(...args);
};

globalThis.fetch = async (url, options) => {
  if (String(url).startsWith('https://generativelanguage.googleapis.com/')) {
    geminiCallCount++;
    capturedUrl = String(url);
    capturedUrls.push(String(url));
    captured = JSON.parse(options.body);
    if (mode === '503_then_success') {
      if (geminiCallCount === 1) return new Response('{"error":{"message":"Resource exhausted"}}', { status: 503 });
    }
    if (mode === '429_then_success') {
      if (geminiCallCount === 1) return new Response('{"error":{"message":"Rate limited"}}', { status: 429 });
    }
    if (mode === 'timeout_then_success') {
      if (geminiCallCount === 1) throw new DOMException('The operation was aborted', 'TimeoutError');
    }
    if (mode === 'failure' || mode === 'two_503') return new Response('{"error":{"message":"Resource exhausted"}}', { status: 503 });
    if (mode === 'http_500') return new Response('{"error":{"message":"Internal server error"}}', { status: 500 });
    if (mode === 'http_429' || mode === 'two_429') return new Response('{"error":{"message":"Rate limited"}}', { status: 429 });
    if (mode === 'http_401') return new Response('{"error":{"message":"API key not valid"}}', { status: 401 });
    if (mode === 'http_403') return new Response('{"error":{"message":"Permission denied"}}', { status: 403 });
    if (mode === 'http_404') return new Response('{"error":{"message":"models/gemini-not-found is not found"}}', { status: 404 });
    if (mode === 'http_400') return new Response('{"error":{"message":"Invalid argument"}}', { status: 400 });
    if (mode === 'timeout' || mode === 'two_timeouts') throw new DOMException('The operation was aborted', 'TimeoutError');
    if (mode === 'network_error') throw new TypeError('fetch failed');
    if (mode === 'malformed') return Response.json({ candidates: [{ content: { parts: [{ text: 'not JSON' }] } }] });
    if (mode === 'malformed_payload') return new Response('corrupted non-json stream', { status: 200, headers: { 'Content-Type': 'application/json' } });
    if (mode === 'invalid_schema') return Response.json({ candidates: [{ content: { parts: [{ text: JSON.stringify({ assessed: true, indicators: 'invalid' }) }] } }] });
    if (mode === 'thought_and_json') {
      return Response.json({
        candidates: [{
          content: {
            parts: [
              { thought: true, text: 'Gemini 3.8 internal reasoning traces...' },
              { text: JSON.stringify({
                  assessed: true,
                  indicators: [{
                    code: 'CREDENTIAL_DISCLOSURE_REQUEST',
                    evidence: 'OTP',
                    title: 'OTP request',
                    description: 'Requests a private code.',
                    severity: 'CRITICAL'
                  }],
                  explanation: 'Sensitive credential request observed after reasoning.',
                  recommendations: ['Verify independently.']
                })
              }
            ]
          }
        }]
      });
    }
    return Response.json({
      candidates: [{
        content: {
          parts: [{
            text: JSON.stringify({
              assessed: true,
              indicators: [{
                code: 'CREDENTIAL_DISCLOSURE_REQUEST',
                evidence: 'OTP',
                title: 'OTP request',
                description: 'Requests a private code.',
                severity: 'CRITICAL'
              }],
              explanation: 'Sensitive credential request observed.',
              recommendations: ['Verify independently.']
            })
          }]
        }
      }]
    });
  }
  return nativeFetch(url, options);
};

const { server, logGeminiDiagnostic, buckets, sanitizeModel, sanitizeFallbackModel, getGeminiFailureCause } = await import('../server.mjs');
await new Promise(r => server.listen(0, '127.0.0.1', r));
const base = `http://127.0.0.1:${server.address().port}`;

test.after(() => {
  server.close();
  globalThis.fetch = nativeFetch;
  console.error = originalConsoleError;
});

async function scan(body) {
  buckets.clear();
  capturedUrls.length = 0;
  const r = await nativeFetch(base + '/api/analyze', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body)
  });
  assert.equal(r.status, 200);
  return r.json();
}

test('Gemini request uses structured JSON output and chosen language', async () => {
  mode = 'ok';
  const r = await scan({ type: 'MESSAGE', content: 'send OTP', useAI: true, language: 'Telugu' });
  assert.equal(r.analysisEngine, 'Gemini AI');
  assert.equal(r.riskLevel, 'HIGH_RISK');
  assert.equal(captured.generationConfig.responseMimeType, 'application/json');
  assert.match(captured.systemInstruction.parts[0].text, /Telugu/);
});

test('AI outage falls back visibly for text', async () => {
  mode = 'failure';
  const r = await scan({ type: 'MESSAGE', content: 'Hi friend', useAI: true });
  assert.equal(r.riskScore, 0);
  assert.equal(r.analysisEngine, 'Local rule assessment');
  assert.match(r.notice, /unavailable/);
});

test('malformed AI output cannot fabricate a score', async () => {
  mode = 'malformed';
  const r = await scan({ type: 'MESSAGE', content: 'Hi friend', useAI: true });
  assert.match(r.notice, /unavailable/);
});

test('image AI outage returns unable instead of text fallback', async () => {
  mode = 'failure';
  const r = await scan({
    type: 'IMAGE',
    useAI: true,
    image: 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+j7N8AAAAASUVORK5CYII='
  });
  assert.equal(r.riskScore, null);
  assert.equal(r.riskLevel, 'UNABLE');
  assert.ok(captured.contents[0].parts[1].inlineData);
});

test('camera captured JPEG image successfully analyzed with Gemini AI', async () => {
  mode = 'ok';
  const jpeg = 'data:image/jpeg;base64,/9j/4AAQSkZJRgABAQEASABIAAD/2wBDAP//////////////////////////////////////////////////////////////////////////////////////wgALCAABAAEBAREA/8QAFBABAAAAAAAAAAAAAAAAAAAAAP/aAAgBAQABPxA=';
  const r = await scan({ type: 'IMAGE', useAI: true, image: jpeg });
  assert.equal(r.riskLevel, 'HIGH_RISK');
  assert.equal(r.analysisEngine, 'Gemini AI');
  assert.equal(captured.contents[0].parts[1].inlineData.mimeType, 'image/jpeg');
});

test('diagnostic distinguishes provider HTTP errors with status and model', async () => {
  loggedDiagnostics.length = 0;
  mode = 'failure';
  const r = await scan({ type: 'MESSAGE', content: 'urgent OTP check', useAI: true });
  assert.equal(r.analysisEngine, 'Local rule assessment');
  assert.match(r.notice, /unavailable/);

  const diag = loggedDiagnostics.find(d => d.category === 'PROVIDER_HTTP_ERROR');
  assert.ok(diag, 'PROVIDER_HTTP_ERROR diagnostic should be logged');
  assert.equal(diag.category, 'PROVIDER_HTTP_ERROR');
  assert.equal(diag.status, 503);
  assert.equal(diag.model, 'gemini-3.5-flash-lite');
  assert.deepEqual(Object.keys(diag).sort(), ['category', 'model', 'status']);
});

test('diagnostic distinguishes timeout and network failure without status', async () => {
  loggedDiagnostics.length = 0;
  mode = 'timeout';
  const rTimeout = await scan({ type: 'MESSAGE', content: 'timeout test', useAI: true });
  assert.equal(rTimeout.analysisEngine, 'Local rule assessment');
  assert.match(rTimeout.notice, /unavailable/);

  const timeoutDiag = loggedDiagnostics.find(d => d.category === 'REQUEST_DEADLINE_EXCEEDED');
  assert.ok(timeoutDiag, 'REQUEST_DEADLINE_EXCEEDED diagnostic should be logged for timeout');
  assert.equal(timeoutDiag.category, 'REQUEST_DEADLINE_EXCEEDED');
  assert.equal(timeoutDiag.status, undefined);
  assert.equal(timeoutDiag.model, 'gemini-3.5-flash-lite');
  assert.deepEqual(Object.keys(timeoutDiag).sort(), ['category', 'model']);

  loggedDiagnostics.length = 0;
  mode = 'network_error';
  const rNet = await scan({ type: 'MESSAGE', content: 'network failure test', useAI: true });
  assert.equal(rNet.analysisEngine, 'Local rule assessment');

  const netDiag = loggedDiagnostics.find(d => d.category === 'TIMEOUT_NETWORK_FAILURE');
  assert.ok(netDiag, 'TIMEOUT_NETWORK_FAILURE diagnostic should be logged for network error');
  assert.equal(netDiag.status, undefined);
  assert.equal(netDiag.model, 'gemini-3.5-flash-lite');
});

test('diagnostic distinguishes invalid JSON', async () => {
  loggedDiagnostics.length = 0;
  mode = 'malformed';
  const r = await scan({ type: 'MESSAGE', content: 'bad json string test', useAI: true });
  assert.match(r.notice, /unavailable/);

  const diag = loggedDiagnostics.find(d => d.category === 'INVALID_JSON');
  assert.ok(diag, 'INVALID_JSON diagnostic should be logged for malformed AI response');
  assert.equal(diag.category, 'INVALID_JSON');
  assert.equal(diag.status, 200);
  assert.equal(diag.model, 'gemini-3.8-flash');
  assert.deepEqual(Object.keys(diag).sort(), ['category', 'model', 'status']);

  loggedDiagnostics.length = 0;
  mode = 'malformed_payload';
  await scan({ type: 'MESSAGE', content: 'bad stream test', useAI: true });
  const streamDiag = loggedDiagnostics.find(d => d.category === 'INVALID_JSON');
  assert.ok(streamDiag, 'INVALID_JSON diagnostic should be logged for non-json HTTP response body');
});

test('diagnostic distinguishes failed assessment validation', async () => {
  loggedDiagnostics.length = 0;
  mode = 'invalid_schema';
  const r = await scan({ type: 'MESSAGE', content: 'schema failure test', useAI: true });
  assert.match(r.notice, /unavailable/);

  const diag = loggedDiagnostics.find(d => d.category === 'FAILED_ASSESSMENT_VALIDATION');
  assert.ok(diag, 'FAILED_ASSESSMENT_VALIDATION diagnostic should be logged when schema validation fails');
  assert.equal(diag.category, 'FAILED_ASSESSMENT_VALIDATION');
  assert.equal(diag.status, 200);
  assert.equal(diag.model, 'gemini-3.8-flash');
  assert.deepEqual(Object.keys(diag).sort(), ['category', 'model', 'status']);
});

test('diagnostic does not leak API keys, headers, bodies, scan content, or image data', async () => {
  loggedDiagnostics.length = 0;
  mode = 'failure';
  const secretContent = 'SECRET_USER_TOKEN_ABCD_999';
  const png = 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+j7N8AAAAASUVORK5CYII=';

  await scan({ type: 'IMAGE', useAI: true, image: png, content: secretContent });

  assert.ok(loggedDiagnostics.length > 0);
  for (const entry of loggedDiagnostics) {
    const serialized = JSON.stringify(entry);
    assert.doesNotMatch(serialized, /test-placeholder/, 'Must not log API key');
    assert.doesNotMatch(serialized, /SECRET_USER_TOKEN/, 'Must not log scan content');
    assert.doesNotMatch(serialized, /iVBORw0KGgo/, 'Must not log image data');
    assert.doesNotMatch(serialized, /Resource exhausted/, 'Must not log provider response body');
    assert.doesNotMatch(serialized, /x-goog-api-key/, 'Must not log headers');
    // Ensure entry contains only permitted keys
    for (const key of Object.keys(entry)) {
      assert.ok(['category', 'status', 'model'].includes(key), `Unexpected log field: ${key}`);
    }
  }
});

test('AI consent: no Gemini request or diagnostic when useAI is false', async () => {
  geminiCallCount = 0;
  loggedDiagnostics.length = 0;
  captured = null;
  const r = await scan({ type: 'MESSAGE', content: 'Check this link', useAI: false });
  assert.equal(r.analysisEngine, 'Local rule assessment');
  assert.equal(captured, null, 'Gemini API must not be called when useAI is false');
  assert.equal(geminiCallCount, 0, 'geminiCallCount must be 0 when useAI is false');
  assert.equal(loggedDiagnostics.length, 0, 'No diagnostics should be logged when useAI is false');
});

test('primary model success: calls gemini-3.8-flash on attempt 1 without triggering fallback', async () => {
  geminiCallCount = 0;
  loggedDiagnostics.length = 0;
  mode = 'ok';
  const r = await scan({ type: 'MESSAGE', content: 'send OTP urgently', useAI: true });
  assert.equal(geminiCallCount, 1, 'Primary success must make exactly 1 Gemini call');
  assert.equal(r.analysisEngine, 'Gemini AI');
  assert.equal(r.model, 'gemini-3.8-flash', 'Must record primary model in response');
  assert.ok(capturedUrls[0].includes('models/gemini-3.8-flash:generateContent'), 'Attempt 1 must call gemini-3.8-flash');
  assert.equal(r.riskLevel, 'HIGH_RISK');
  assert.equal(r.riskScore, 4);
  assert.equal(loggedDiagnostics.length, 0);
});

test('mocked test: 503 followed by fallback success calls gemini-3.5-flash-lite on attempt 2', async () => {
  geminiCallCount = 0;
  loggedDiagnostics.length = 0;
  mode = '503_then_success';
  const r = await scan({ type: 'MESSAGE', content: 'send OTP urgently', useAI: true });
  assert.equal(geminiCallCount, 2, 'Must make exactly 2 Gemini calls: primary 503 and fallback retry');
  assert.ok(capturedUrls[0].includes('models/gemini-3.8-flash:generateContent'), 'Attempt 1 must call primary gemini-3.8-flash');
  assert.ok(capturedUrls[1].includes('models/gemini-3.5-flash-lite:generateContent'), 'Attempt 2 must call fallback gemini-3.5-flash-lite');
  assert.equal(r.analysisEngine, 'Gemini AI');
  assert.equal(r.model, 'gemini-3.5-flash-lite', 'Must record fallback model in response');
  assert.equal(r.riskLevel, 'HIGH_RISK');
  assert.equal(r.riskScore, 4);
  assert.equal(r.scoreMax, 5);
  assert.equal(r.scoringVersion, 'rubric-v1');
  assert.equal(r.notice, undefined, 'Notice should not indicate failure when fallback succeeded');
  assert.equal(loggedDiagnostics.length, 0, 'No failure diagnostics should be logged when retry succeeds');
});

test('mocked test: transient timeout followed by fallback success calls gemini-3.5-flash-lite on attempt 2', async () => {
  geminiCallCount = 0;
  loggedDiagnostics.length = 0;
  mode = 'timeout_then_success';
  const r = await scan({ type: 'MESSAGE', content: 'send OTP urgently', useAI: true });
  assert.equal(geminiCallCount, 2, 'Must make exactly 2 Gemini calls: primary timeout and fallback retry');
  assert.ok(capturedUrls[0].includes('models/gemini-3.8-flash:generateContent'), 'Attempt 1 must call primary gemini-3.8-flash');
  assert.ok(capturedUrls[1].includes('models/gemini-3.5-flash-lite:generateContent'), 'Attempt 2 must call fallback gemini-3.5-flash-lite');
  assert.equal(r.analysisEngine, 'Gemini AI');
  assert.equal(r.model, 'gemini-3.5-flash-lite', 'Must record fallback model in response');
  assert.equal(r.riskLevel, 'HIGH_RISK');
  assert.equal(r.riskScore, 4);
  assert.equal(r.notice, undefined);
  assert.equal(loggedDiagnostics.length, 0);
});

test('mocked test: two 503 responses make two attempts then fall back for text (fallback failure logged with fallback model)', async () => {
  geminiCallCount = 0;
  loggedDiagnostics.length = 0;
  mode = 'two_503';
  const r = await scan({ type: 'MESSAGE', content: 'send OTP urgently', useAI: true });
  assert.equal(geminiCallCount, 2, 'Must make exactly 2 Gemini calls (primary 503 and fallback 503)');
  assert.ok(capturedUrls[0].includes('models/gemini-3.8-flash:generateContent'), 'Attempt 1 must call primary gemini-3.8-flash');
  assert.ok(capturedUrls[1].includes('models/gemini-3.5-flash-lite:generateContent'), 'Attempt 2 must call fallback gemini-3.5-flash-lite');
  assert.equal(r.analysisEngine, 'Local rule assessment');
  assert.match(r.notice, /unavailable/);
  const diag = loggedDiagnostics.find(d => d.category === 'PROVIDER_HTTP_ERROR');
  assert.ok(diag, 'PROVIDER_HTTP_ERROR diagnostic should be logged after retrying');
  assert.equal(diag.status, 503);
  assert.equal(diag.model, 'gemini-3.5-flash-lite', 'Diagnostic should record the fallback model that failed attempt 2');
});

test('mocked test: two 503 responses make two attempts then return UNABLE with riskScore null for image', async () => {
  geminiCallCount = 0;
  loggedDiagnostics.length = 0;
  mode = 'two_503';
  const r = await scan({
    type: 'IMAGE',
    useAI: true,
    image: 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+j7N8AAAAASUVORK5CYII='
  });
  assert.equal(geminiCallCount, 2, 'Must make exactly 2 Gemini calls before image fallback');
  assert.ok(capturedUrls[0].includes('models/gemini-3.8-flash:generateContent'), 'Attempt 1 must call primary gemini-3.8-flash');
  assert.ok(capturedUrls[1].includes('models/gemini-3.5-flash-lite:generateContent'), 'Attempt 2 must call fallback gemini-3.5-flash-lite');
  assert.equal(r.riskScore, null);
  assert.equal(r.riskLevel, 'UNABLE');
  assert.equal(r.analysisEngine, 'Unavailable');
  const diag = loggedDiagnostics.find(d => d.category === 'PROVIDER_HTTP_ERROR');
  assert.ok(diag);
  assert.equal(diag.status, 503);
  assert.equal(diag.model, 'gemini-3.5-flash-lite');
});

test('mocked test: 429 rate limit retries primary model cautiously (does not switch to fallback model)', async () => {
  geminiCallCount = 0;
  loggedDiagnostics.length = 0;
  mode = '429_then_success';
  const r = await scan({ type: 'MESSAGE', content: 'send OTP urgently', useAI: true });
  assert.equal(geminiCallCount, 2, 'Must make exactly 2 Gemini calls: initial 429 attempt and successful retry');
  assert.ok(capturedUrls[0].includes('models/gemini-3.8-flash:generateContent'), 'Attempt 1 must call primary gemini-3.8-flash');
  assert.ok(capturedUrls[1].includes('models/gemini-3.8-flash:generateContent'), 'Attempt 2 must NOT switch model on 429 quota exhaustion');
  assert.equal(r.analysisEngine, 'Gemini AI');
  assert.equal(r.model, 'gemini-3.8-flash');
  assert.equal(r.riskLevel, 'HIGH_RISK');
  assert.equal(r.riskScore, 4);
  assert.equal(r.notice, undefined);
  assert.equal(loggedDiagnostics.length, 0);
});

test('mocked test: two 429 responses make two attempts with primary model then fall back', async () => {
  geminiCallCount = 0;
  loggedDiagnostics.length = 0;
  mode = 'two_429';
  const r = await scan({ type: 'MESSAGE', content: 'send OTP urgently', useAI: true });
  assert.equal(geminiCallCount, 2, 'Must make exactly 2 Gemini calls before 429 fallback');
  assert.ok(capturedUrls[0].includes('models/gemini-3.8-flash:generateContent'), 'Attempt 1 calls primary gemini-3.8-flash');
  assert.ok(capturedUrls[1].includes('models/gemini-3.8-flash:generateContent'), 'Attempt 2 calls primary gemini-3.8-flash (cautious 429 preservation)');
  assert.equal(r.analysisEngine, 'Local rule assessment');
  assert.match(r.notice, /unavailable/);
  const diag = loggedDiagnostics.find(d => d.category === 'PROVIDER_HTTP_ERROR');
  assert.ok(diag, 'PROVIDER_HTTP_ERROR diagnostic should be logged after retrying');
  assert.equal(diag.status, 429);
  assert.equal(diag.model, 'gemini-3.8-flash', 'Diagnostic records primary model for 429');
});

test('mocked test: two timeouts make two attempts (primary then fallback) then fall back for text and image', async () => {
  // Text timeout fallback
  geminiCallCount = 0;
  loggedDiagnostics.length = 0;
  mode = 'two_timeouts';
  const rText = await scan({ type: 'MESSAGE', content: 'send OTP urgently', useAI: true });
  assert.equal(geminiCallCount, 2, 'Must make exactly 2 Gemini calls before timeout fallback');
  assert.ok(capturedUrls[0].includes('models/gemini-3.8-flash:generateContent'), 'Attempt 1 must call primary gemini-3.8-flash');
  assert.ok(capturedUrls[1].includes('models/gemini-3.5-flash-lite:generateContent'), 'Attempt 2 must call fallback gemini-3.5-flash-lite');
  assert.equal(rText.analysisEngine, 'Local rule assessment');
  assert.match(rText.notice, /unavailable/);
  const textDiag = loggedDiagnostics.find(d => d.category === 'REQUEST_DEADLINE_EXCEEDED');
  assert.ok(textDiag);
  assert.equal(textDiag.model, 'gemini-3.5-flash-lite');

  // Image timeout fallback: must never fabricate a risk score
  geminiCallCount = 0;
  loggedDiagnostics.length = 0;
  mode = 'two_timeouts';
  const rImage = await scan({
    type: 'IMAGE',
    useAI: true,
    image: 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+j7N8AAAAASUVORK5CYII='
  });
  assert.equal(geminiCallCount, 2, 'Must make exactly 2 Gemini calls before image timeout fallback');
  assert.ok(capturedUrls[0].includes('models/gemini-3.8-flash:generateContent'), 'Attempt 1 calls primary');
  assert.ok(capturedUrls[1].includes('models/gemini-3.5-flash-lite:generateContent'), 'Attempt 2 calls fallback');
  assert.equal(rImage.riskScore, null, 'Must never fabricate riskScore on timeout');
  assert.equal(rImage.riskLevel, 'UNABLE', 'Must return UNABLE on timeout');
  assert.equal(rImage.analysisEngine, 'Unavailable');
  const imageDiag = loggedDiagnostics.find(d => d.category === 'REQUEST_DEADLINE_EXCEEDED');
  assert.ok(imageDiag);
  assert.equal(imageDiag.model, 'gemini-3.5-flash-lite');
});

test('mocked test: permanent errors make only one attempt (HTTP 500, 400, 401, 403, 404, invalid JSON, validation failure)', async () => {
  // HTTP 500
  geminiCallCount = 0;
  loggedDiagnostics.length = 0;
  mode = 'http_500';
  const r500 = await scan({ type: 'MESSAGE', content: 'test 500 error', useAI: true });
  assert.equal(geminiCallCount, 1, 'HTTP 500 must make only 1 attempt');
  assert.equal(r500.analysisEngine, 'Local rule assessment');
  assert.match(r500.notice, /unavailable/);
  const diag500 = loggedDiagnostics.find(d => d.category === 'PROVIDER_HTTP_ERROR');
  assert.ok(diag500);
  assert.equal(diag500.status, 500);

  // HTTP 400 (Bad request / invalid payload)
  geminiCallCount = 0;
  loggedDiagnostics.length = 0;
  mode = 'http_400';
  const r400 = await scan({ type: 'MESSAGE', content: 'test 400 error', useAI: true });
  assert.equal(geminiCallCount, 1, 'HTTP 400 must make only 1 attempt');
  const diag400 = loggedDiagnostics.find(d => d.category === 'PROVIDER_HTTP_ERROR');
  assert.ok(diag400);
  assert.equal(diag400.status, 400);

  // HTTP 401 (Unauthorized / invalid key)
  geminiCallCount = 0;
  loggedDiagnostics.length = 0;
  mode = 'http_401';
  const r401 = await scan({ type: 'MESSAGE', content: 'test 401 error', useAI: true });
  assert.equal(geminiCallCount, 1, 'HTTP 401 must make only 1 attempt');
  const diag401 = loggedDiagnostics.find(d => d.category === 'PROVIDER_HTTP_ERROR');
  assert.ok(diag401);
  assert.equal(diag401.status, 401);

  // HTTP 403 (Forbidden)
  geminiCallCount = 0;
  loggedDiagnostics.length = 0;
  mode = 'http_403';
  const r403 = await scan({ type: 'MESSAGE', content: 'test 403 error', useAI: true });
  assert.equal(geminiCallCount, 1, 'HTTP 403 must make only 1 attempt');
  const diag403 = loggedDiagnostics.find(d => d.category === 'PROVIDER_HTTP_ERROR');
  assert.ok(diag403);
  assert.equal(diag403.status, 403);

  // HTTP 404 (Model not found)
  geminiCallCount = 0;
  loggedDiagnostics.length = 0;
  mode = 'http_404';
  const r404 = await scan({ type: 'MESSAGE', content: 'test 404 error', useAI: true });
  assert.equal(geminiCallCount, 1, 'HTTP 404 must make only 1 attempt');
  const diag404 = loggedDiagnostics.find(d => d.category === 'PROVIDER_HTTP_ERROR');
  assert.ok(diag404);
  assert.equal(diag404.status, 404);

  // Invalid JSON response
  geminiCallCount = 0;
  loggedDiagnostics.length = 0;
  mode = 'malformed';
  const rMalformed = await scan({ type: 'MESSAGE', content: 'test malformed json', useAI: true });
  assert.equal(geminiCallCount, 1, 'Invalid JSON must make only 1 attempt');
  assert.match(rMalformed.notice, /unavailable/);
  const diagMalformed = loggedDiagnostics.find(d => d.category === 'INVALID_JSON');
  assert.ok(diagMalformed);

  // Assessment validation failure
  geminiCallCount = 0;
  loggedDiagnostics.length = 0;
  mode = 'invalid_schema';
  const rSchema = await scan({ type: 'MESSAGE', content: 'test invalid schema', useAI: true });
  assert.equal(geminiCallCount, 1, 'Validation failure must make only 1 attempt');
  assert.match(rSchema.notice, /unavailable/);
  const diagSchema = loggedDiagnostics.find(d => d.category === 'FAILED_ASSESSMENT_VALIDATION');
  assert.ok(diagSchema);
});

test('strict retry limit: one user request NEVER triggers more than 2 Gemini requests under any failure scenario', async () => {
  // 1. Continuous timeouts
  geminiCallCount = 0;
  mode = 'two_timeouts';
  await scan({ type: 'MESSAGE', content: 'timeout test message', useAI: true });
  assert.equal(geminiCallCount, 2, 'Timeouts must never trigger more than 2 Gemini requests');

  // 2. Continuous 503 service unavailable
  geminiCallCount = 0;
  mode = 'two_503';
  await scan({ type: 'MESSAGE', content: '503 test message', useAI: true });
  assert.equal(geminiCallCount, 2, '503 status must never trigger more than 2 Gemini requests');

  // 3. Continuous 429 quota exhaustion
  geminiCallCount = 0;
  mode = 'two_429';
  await scan({ type: 'MESSAGE', content: '429 test message', useAI: true });
  assert.equal(geminiCallCount, 2, '429 status must never trigger more than 2 Gemini requests');

  // 4. Continuous network socket failure
  geminiCallCount = 0;
  mode = 'network_error';
  await scan({ type: 'MESSAGE', content: 'socket drop test message', useAI: true });
  assert.equal(geminiCallCount, 2, 'Network errors must never trigger more than 2 Gemini requests');

  // 5. Image scan under failure: must never exceed 2 requests and never fabricate score
  geminiCallCount = 0;
  mode = 'two_timeouts';
  const imgRes = await scan({
    type: 'IMAGE',
    useAI: true,
    image: 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+j7N8AAAAASUVORK5CYII='
  });
  assert.equal(geminiCallCount, 2, 'Image scan must never trigger more than 2 Gemini requests');
  assert.equal(imgRes.riskScore, null, 'Never fabricates a risk score on failure');
  assert.equal(imgRes.riskLevel, 'UNABLE', 'Must return UNABLE for image fallback');
  assert.equal(imgRes.analysisEngine, 'Unavailable');
});

test('mocked test: AI disabled making zero requests', async () => {
  // Text scan with useAI: false
  geminiCallCount = 0;
  captured = null;
  loggedDiagnostics.length = 0;
  const rText = await scan({ type: 'MESSAGE', content: 'Check link', useAI: false });
  assert.equal(geminiCallCount, 0, 'Gemini API must not be called when useAI is false');
  assert.equal(captured, null);
  assert.equal(rText.analysisEngine, 'Local rule assessment');
  assert.equal(loggedDiagnostics.length, 0, 'Zero diagnostics when useAI is false');

  // Image scan with useAI: false
  geminiCallCount = 0;
  captured = null;
  loggedDiagnostics.length = 0;
  const rImg = await scan({
    type: 'IMAGE',
    useAI: false,
    image: 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+j7N8AAAAASUVORK5CYII='
  });
  assert.equal(geminiCallCount, 0, 'Gemini API must not be called for image when useAI is false');
  assert.equal(captured, null);
  assert.equal(rImg.riskScore, null);
  assert.equal(rImg.riskLevel, 'UNABLE');
  assert.equal(rImg.analysisEngine, 'Unavailable');
  assert.equal(loggedDiagnostics.length, 0, 'Zero diagnostics when useAI is false');
});

test('valid PNG image successfully analyzed with Gemini AI', async () => {
  mode = 'ok';
  captured = null;
  const png = 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+j7N8AAAAASUVORK5CYII=';
  const r = await scan({ type: 'IMAGE', useAI: true, image: png });
  assert.equal(r.riskLevel, 'HIGH_RISK');
  assert.equal(r.analysisEngine, 'Gemini AI');
  assert.equal(r.scoreMax, 5);
  assert.equal(captured.contents[0].parts[1].inlineData.mimeType, 'image/png');
});

test('valid QR-containing image analyzed with Gemini AI', async () => {
  mode = 'ok';
  captured = null;
  const png = 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+j7N8AAAAASUVORK5CYII=';
  const r = await scan({ type: 'QR_CODE', useAI: true, image: png, content: 'upi://pay?pa=refund-support-desk@okhdfcbank' });
  assert.equal(r.analysisEngine, 'Gemini AI');
  assert.equal(captured.contents[0].parts[1].inlineData.mimeType, 'image/png');
});

test('gemini-3.8-flash model selection: sanitizeModel validates and defaults to gemini-3.8-flash', () => {
  assert.equal(sanitizeModel('gemini-3.8-flash'), 'gemini-3.8-flash');
  assert.equal(sanitizeModel(''), 'gemini-3.8-flash');
  assert.equal(sanitizeModel(null), 'gemini-3.8-flash');
  assert.equal(sanitizeModel('invalid-model-name'), 'gemini-3.8-flash');
  assert.equal(sanitizeModel('gemini-2.5-flash'), 'gemini-3.8-flash');
  assert.equal(sanitizeModel('gemini-3.7-flash'), 'gemini-3.7-flash');
  assert.equal(sanitizeModel('gemini-3.8-pro'), 'gemini-3.8-pro');
});

test('gemini-3.5-flash-lite fallback model selection: sanitizeFallbackModel validates and defaults to gemini-3.5-flash-lite', () => {
  assert.equal(sanitizeFallbackModel('gemini-3.5-flash-lite'), 'gemini-3.5-flash-lite');
  assert.equal(sanitizeFallbackModel(''), 'gemini-3.5-flash-lite');
  assert.equal(sanitizeFallbackModel(null), 'gemini-3.5-flash-lite');
  assert.equal(sanitizeFallbackModel('invalid-fallback-model'), 'gemini-3.5-flash-lite');
  assert.equal(sanitizeFallbackModel('gemini-2.5-flash'), 'gemini-3.5-flash-lite');
  assert.equal(sanitizeFallbackModel('  gemini-3.5-flash-lite  '), 'gemini-3.5-flash-lite');
  assert.equal(sanitizeFallbackModel('gemini-3.8-flash'), 'gemini-3.8-flash');
});

test('endpoint compatibility: request endpoint targets models/gemini-3.8-flash:generateContent', async () => {
  mode = 'ok';
  capturedUrl = null;
  await scan({ type: 'MESSAGE', content: 'test endpoint', useAI: true });
  assert.ok(capturedUrl?.includes('models/gemini-3.8-flash:generateContent'), 'Must call gemini-3.8-flash endpoint');
});

test('structured output validation: generationConfig requests application/json and excludes legacy temperature', async () => {
  mode = 'ok';
  captured = null;
  await scan({ type: 'MESSAGE', content: 'check structured output', useAI: true });
  assert.equal(captured.generationConfig.responseMimeType, 'application/json');
  assert.equal(captured.generationConfig.temperature, undefined, 'Legacy temperature parameter must be omitted for Gemini 3.8');
});

test('structured output validation: filters thinking/thought blocks emitted by Gemini 3.8', async () => {
  mode = 'thought_and_json';
  const r = await scan({ type: 'MESSAGE', content: 'send OTP', useAI: true });
  assert.equal(r.analysisEngine, 'Gemini AI');
  assert.equal(r.riskLevel, 'HIGH_RISK');
  assert.equal(r.riskScore, 4);
});

test('provider failure: authentication (HTTP 401/403) classified as authentication', async () => {
  loggedDiagnostics.length = 0;
  mode = 'http_401';
  const r = await scan({
    type: 'IMAGE',
    useAI: true,
    image: 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+j7N8AAAAASUVORK5CYII='
  });
  assert.equal(r.riskLevel, 'UNABLE');
  assert.equal(r.riskScore, null);
  assert.equal(r.analysisEngine, 'Unavailable');
  const diag = loggedDiagnostics.find(d => d.status === 401);
  assert.ok(diag, 'Diagnostic entry for 401 should exist');
  assert.equal(getGeminiFailureCause(diag), 'authentication');

  loggedDiagnostics.length = 0;
  mode = 'http_403';
  await scan({ type: 'MESSAGE', content: 'check link', useAI: true });
  const diag403 = loggedDiagnostics.find(d => d.status === 403);
  assert.ok(diag403, 'Diagnostic entry for 403 should exist');
  assert.equal(getGeminiFailureCause(diag403), 'authentication');
});

test('provider failure: model availability (HTTP 404) classified as model_availability', async () => {
  loggedDiagnostics.length = 0;
  mode = 'http_404';
  const r = await scan({
    type: 'IMAGE',
    useAI: true,
    image: 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+j7N8AAAAASUVORK5CYII='
  });
  assert.equal(r.riskLevel, 'UNABLE');
  assert.equal(r.riskScore, null);
  const diag = loggedDiagnostics.find(d => d.status === 404);
  assert.ok(diag, 'Diagnostic entry for 404 should exist');
  assert.equal(getGeminiFailureCause(diag), 'model_availability');
});

test('provider failure: quota limits (HTTP 429) classified as quota_limit', async () => {
  loggedDiagnostics.length = 0;
  mode = 'http_429';
  const r = await scan({
    type: 'IMAGE',
    useAI: true,
    image: 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+j7N8AAAAASUVORK5CYII='
  });
  assert.equal(r.riskLevel, 'UNABLE');
  assert.equal(r.riskScore, null);
  const diag = loggedDiagnostics.find(d => d.status === 429);
  assert.ok(diag, 'Diagnostic entry for 429 should exist');
  assert.equal(getGeminiFailureCause(diag), 'quota_limit');
});

test('provider failure: invalid payload (HTTP 400) classified as invalid_payload', async () => {
  loggedDiagnostics.length = 0;
  mode = 'http_400';
  const r = await scan({
    type: 'IMAGE',
    useAI: true,
    image: 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+j7N8AAAAASUVORK5CYII='
  });
  assert.equal(r.riskLevel, 'UNABLE');
  assert.equal(r.riskScore, null);
  const diag = loggedDiagnostics.find(d => d.status === 400);
  assert.ok(diag, 'Diagnostic entry for 400 should exist');
  assert.equal(getGeminiFailureCause(diag), 'invalid_payload');
});

test('provider failure: network timeout classified as network_timeout', async () => {
  loggedDiagnostics.length = 0;
  mode = 'timeout';
  const r = await scan({
    type: 'IMAGE',
    useAI: true,
    image: 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+j7N8AAAAASUVORK5CYII='
  });
  assert.equal(r.riskLevel, 'UNABLE');
  assert.equal(r.riskScore, null);
  const diag = loggedDiagnostics.find(d => d.category === 'TIMEOUT_NETWORK_FAILURE' || d.category === 'REQUEST_DEADLINE_EXCEEDED');
  assert.ok(diag, 'Diagnostic entry for timeout should exist');
  assert.equal(getGeminiFailureCause(diag), 'network_timeout');
});

