import test from 'node:test';
import assert from 'node:assert/strict';

process.env.NODE_ENV = 'test';
process.env.GEMINI_API_KEY = 'test-placeholder';

const nativeFetch = globalThis.fetch;
let mode = 'ok', captured;
const loggedDiagnostics = [];
const originalConsoleError = console.error;

console.error = (...args) => {
  loggedDiagnostics.push(...args);
};

globalThis.fetch = async (url, options) => {
  if (String(url).startsWith('https://generativelanguage.googleapis.com/')) {
    captured = JSON.parse(options.body);
    if (mode === 'failure') return new Response('{"error":{"message":"Resource exhausted"}}', { status: 503 });
    if (mode === 'timeout') throw new DOMException('The operation was aborted', 'TimeoutError');
    if (mode === 'network_error') throw new TypeError('fetch failed');
    if (mode === 'malformed') return Response.json({ candidates: [{ content: { parts: [{ text: 'not JSON' }] } }] });
    if (mode === 'malformed_payload') return new Response('corrupted non-json stream', { status: 200, headers: { 'Content-Type': 'application/json' } });
    if (mode === 'invalid_schema') return Response.json({ candidates: [{ content: { parts: [{ text: JSON.stringify({ assessed: true, riskScore: 'bad-score' }) }] } }] });
    return Response.json({
      candidates: [{
        content: {
          parts: [{
            text: JSON.stringify({
              assessed: true,
              riskScore: 85,
              explanation: 'Sensitive credential request observed.',
              signals: [{ title: 'OTP request', description: 'Requests a private code.', severity: 'CRITICAL' }],
              recommendations: ['Verify independently.']
            })
          }]
        }
      }]
    });
  }
  return nativeFetch(url, options);
};

const { server, logGeminiDiagnostic } = await import('../server.mjs');
await new Promise(r => server.listen(0, '127.0.0.1', r));
const base = `http://127.0.0.1:${server.address().port}`;

test.after(() => {
  server.close();
  globalThis.fetch = nativeFetch;
  console.error = originalConsoleError;
});

async function scan(body) {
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
  assert.equal(diag.model, 'gemini-2.5-flash');
  assert.deepEqual(Object.keys(diag).sort(), ['category', 'model', 'status']);
});

test('diagnostic distinguishes timeout and network failure without status', async () => {
  loggedDiagnostics.length = 0;
  mode = 'timeout';
  const rTimeout = await scan({ type: 'MESSAGE', content: 'timeout test', useAI: true });
  assert.equal(rTimeout.analysisEngine, 'Local rule assessment');
  assert.match(rTimeout.notice, /unavailable/);

  const timeoutDiag = loggedDiagnostics.find(d => d.category === 'TIMEOUT_NETWORK_FAILURE');
  assert.ok(timeoutDiag, 'TIMEOUT_NETWORK_FAILURE diagnostic should be logged for timeout');
  assert.equal(timeoutDiag.category, 'TIMEOUT_NETWORK_FAILURE');
  assert.equal(timeoutDiag.status, undefined);
  assert.equal(timeoutDiag.model, 'gemini-2.5-flash');
  assert.deepEqual(Object.keys(timeoutDiag).sort(), ['category', 'model']);

  loggedDiagnostics.length = 0;
  mode = 'network_error';
  const rNet = await scan({ type: 'MESSAGE', content: 'network failure test', useAI: true });
  assert.equal(rNet.analysisEngine, 'Local rule assessment');

  const netDiag = loggedDiagnostics.find(d => d.category === 'TIMEOUT_NETWORK_FAILURE');
  assert.ok(netDiag, 'TIMEOUT_NETWORK_FAILURE diagnostic should be logged for network error');
  assert.equal(netDiag.status, undefined);
  assert.equal(netDiag.model, 'gemini-2.5-flash');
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
  assert.equal(diag.model, 'gemini-2.5-flash');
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
  assert.equal(diag.model, 'gemini-2.5-flash');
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
  loggedDiagnostics.length = 0;
  captured = null;
  const r = await scan({ type: 'MESSAGE', content: 'Check this link', useAI: false });
  assert.equal(r.analysisEngine, 'Local rule assessment');
  assert.equal(captured, null, 'Gemini API must not be called when useAI is false');
  assert.equal(loggedDiagnostics.length, 0, 'No diagnostics should be logged when useAI is false');
});
