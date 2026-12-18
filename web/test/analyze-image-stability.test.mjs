/**
 * ScamShield AI - /api/analyze Image Stability & 502 Prevention Regression Tests
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';

process.env.NODE_ENV = 'test';
process.env.GEMINI_API_KEY = 'test-placeholder';

const nativeFetch = globalThis.fetch;
let geminiMode = 'ok';
let geminiAttempts = 0;
let cancelledStreams = 0;

globalThis.fetch = async (url, options) => {
  if (String(url).startsWith('https://generativelanguage.googleapis.com/')) {
    geminiAttempts++;
    if (geminiMode === '503_then_ok' && geminiAttempts === 1) {
      const stream = new ReadableStream({
        start(controller) {
          controller.enqueue(new TextEncoder().encode('{"error":"overloaded"}'));
        },
        cancel() {
          cancelledStreams++;
        }
      });
      return new Response(stream, { status: 503 });
    }
    return Response.json({
      candidates: [{
        content: {
          parts: [{
            text: JSON.stringify({
              assessed: true,
              indicators: [{
                code: 'IMPERSONATION_AUTHORITY',
                evidence: 'Bank KYC alert',
                title: 'Authority impersonation',
                description: 'Impersonates a bank alert.',
                severity: 'WARNING'
              }],
              explanation: 'Screenshot contains a suspicious impersonation notice.',
              recommendations: ['Verify with your bank directly.']
            })
          }]
        }
      }]
    });
  }
  return nativeFetch(url, options);
};

const { server, buckets } = await import('../server.mjs');
await new Promise(r => server.listen(0, '127.0.0.1', r));
const port = server.address().port;
const base = `http://127.0.0.1:${port}`;

test.after(() => {
  server.close();
  globalThis.fetch = nativeFetch;
});

function createValidPngDataUri(extraBytes = 64) {
  // Valid PNG signature + IHDR-like padding bytes
  const buf = Buffer.alloc(16 + extraBytes, 0);
  Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]).copy(buf, 0);
  return `data:image/png;base64,${buf.toString('base64')}`;
}

test('Server timeout safety: keepAliveTimeout and headersTimeout exceed Render proxy idle timeout', () => {
  assert.ok(server.keepAliveTimeout >= 60_000, `Expected keepAliveTimeout >= 60000ms, got ${server.keepAliveTimeout}`);
  assert.ok(server.headersTimeout > server.keepAliveTimeout, 'headersTimeout must exceed keepAliveTimeout');
});

test('/api/analyze handles multi-megabyte valid PNG image with Gemini AI cleanly', async () => {
  buckets.clear();
  geminiMode = 'ok';
  geminiAttempts = 0;

  // ~1.5 MB PNG (~2 MB base64 JSON payload)
  const largePng = createValidPngDataUri(1_500_000);
  const res = await nativeFetch(`${base}/api/analyze`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      type: 'IMAGE',
      scanType: 'IMAGE',
      content: '',
      image: largePng,
      useAI: true,
      language: 'English'
    })
  });

  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.scanType, 'IMAGE');
  assert.equal(body.assessed, true);
  assert.equal(body.analysisEngine, 'Gemini AI');
  assert.equal(body.inputPreview, 'Uploaded image');
  assert.equal(geminiAttempts, 1);
});

test('/api/analyze handles PAYMENT receipt image with Gemini AI cleanly', async () => {
  buckets.clear();
  geminiMode = 'ok';
  geminiAttempts = 0;

  const receiptPng = createValidPngDataUri(256);
  const res = await nativeFetch(`${base}/api/analyze`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      type: 'PAYMENT',
      content: 'Payment receipt image upload',
      image: receiptPng,
      useAI: true
    })
  });

  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.scanType, 'PAYMENT');
  assert.equal(body.assessed, true);
  assert.equal(body.analysisEngine, 'Gemini AI');
});

test('/api/analyze cancels retryable Gemini 503 response body stream before fallback retry', async () => {
  buckets.clear();
  geminiMode = '503_then_ok';
  geminiAttempts = 0;
  cancelledStreams = 0;

  const png = createValidPngDataUri(128);
  const res = await nativeFetch(`${base}/api/analyze`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ type: 'IMAGE', image: png, useAI: true })
  });

  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.assessed, true);
  assert.equal(geminiAttempts, 2);
  assert.equal(cancelledStreams, 1, 'Failed attempt response stream must be cancelled before retry');
});

test('/api/analyze rejects >10MB JSON body with 413 cleanly and rejects >5MB decoded image with 400', async () => {
  buckets.clear();

  // Case 1: >10 MB request body -> 413
  const hugeBody = JSON.stringify({
    type: 'IMAGE',
    image: 'data:image/png;base64,' + 'A'.repeat(10_200_000)
  });
  const res413 = await nativeFetch(`${base}/api/analyze`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: hugeBody
  });
  assert.equal(res413.status, 413);
  const json413 = await res413.json();
  assert.match(json413.error, /too large/i);

  // Case 2: >5 MB decoded image inside <10 MB JSON -> 400
  const over5MbPng = createValidPngDataUri(5_100_000);
  const res400 = await nativeFetch(`${base}/api/analyze`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ type: 'IMAGE', image: over5MbPng, useAI: false })
  });
  assert.equal(res400.status, 400);
  const json400 = await res400.json();
  assert.match(json400.error, /5 MB/);
});

test('/api/analyze survives abrupt mid-upload client abort without crashing subsequent requests', async () => {
  buckets.clear();

  // Send partial chunked request and destroy socket abruptly mid-body
  await new Promise((resolve) => {
    const req = http.request({
      hostname: '127.0.0.1',
      port,
      path: '/api/analyze',
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Transfer-Encoding': 'chunked'
      }
    });
    req.on('error', () => resolve());
    req.write('{"type":"IMAGE","image":"data:image/png;base64,iVBOR');
    setTimeout(() => {
      req.destroy();
      resolve();
    }, 20);
  });

  // Server must remain healthy and serve the next image request
  const statusRes = await nativeFetch(`${base}/api/status`);
  assert.equal(statusRes.status, 200);

  geminiMode = 'ok';
  const res = await nativeFetch(`${base}/api/analyze`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      type: 'IMAGE',
      image: createValidPngDataUri(64),
      useAI: true
    })
  });
  assert.equal(res.status, 200);
});
