import test from 'node:test';
import assert from 'node:assert/strict';

process.env.NODE_ENV = 'test';
const { server } = await import('../server.mjs');
await new Promise(r => server.listen(0, '127.0.0.1', r));
const base = `http://127.0.0.1:${server.address().port}`;
test.after(() => server.close());

test('GET /sitemap.xml returns HTTP 200 with Content-Type application/xml', async () => {
  const r = await fetch(base + '/sitemap.xml');
  assert.equal(r.status, 200);
  const contentType = r.headers.get('content-type') || '';
  assert.ok(contentType.includes('application/xml'), `Expected application/xml but got ${contentType}`);

  const xmlText = await r.text();
  assert.match(xmlText, /^<\?xml\s+version=["']1\.0["']\s+encoding=["']UTF-8["']\?>/i);
  assert.match(xmlText, /<urlset\s+xmlns=["']http:\/\/www\.sitemaps\.org\/schemas\/sitemap\/0\.9["']>/);
  assert.match(xmlText, /<loc>https:\/\/scamsheild-ai-jhga\.onrender\.com\/<\/loc>/);
  assert.match(xmlText, /<lastmod>\d{4}-\d{2}-\d{2}<\/lastmod>/);
  assert.match(xmlText, /<\/urlset>/);
});

test('Sitemap contains valid XML and all listed URLs are real accessible pages', async () => {
  const r = await fetch(base + '/sitemap.xml');
  const xml = await r.text();

  // Basic XML validation regex checks
  const locMatches = [...xml.matchAll(/<loc>([^<]+)<\/loc>/g)].map(m => m[1]);
  assert.ok(locMatches.length > 0, 'Sitemap must contain at least one <loc> entry');

  for (const urlStr of locMatches) {
    assert.ok(urlStr.startsWith('https://scamsheild-ai-jhga.onrender.com'), `URL must start with production base: ${urlStr}`);
    assert.ok(!urlStr.includes('#'), `Sitemap URLs cannot contain hash fragments: ${urlStr}`);
    assert.ok(!urlStr.includes('?'), `Sitemap URLs cannot contain tracking parameters: ${urlStr}`);
    assert.ok(!urlStr.includes('/api/'), `Sitemap cannot include API routes: ${urlStr}`);

    // Map production URL to local test server path
    const parsed = new URL(urlStr);
    const targetPath = parsed.pathname;
    const pageRes = await fetch(base + targetPath);
    assert.equal(pageRes.status, 200, `Listed URL ${targetPath} must return 200 OK`);
    const html = await pageRes.text();
    assert.ok(html.includes('ScamShield AI'), `Page content at ${targetPath} must be valid HTML`);
  }
});

test('GET /robots.txt returns HTTP 200 with Content-Type text/plain and correct directives', async () => {
  const r = await fetch(base + '/robots.txt');
  assert.equal(r.status, 200);
  const contentType = r.headers.get('content-type') || '';
  assert.ok(contentType.includes('text/plain'), `Expected text/plain but got ${contentType}`);

  const text = await r.text();
  assert.match(text, /User-agent:\s*\*/i);
  assert.match(text, /Allow:\s*\//i);
  assert.match(text, /Sitemap:\s*https:\/\/scamsheild-ai-jhga\.onrender\.com\/sitemap\.xml/i);

  // Ensure CSS, JS, and images are not blocked
  assert.ok(!text.includes('Disallow: /*.css'), 'Must not block CSS files');
  assert.ok(!text.includes('Disallow: /*.js'), 'Must not block JS files');
  assert.ok(!text.includes('Disallow: /assets/'), 'Must not block assets directory');
});

test('Google Search Console verification HTML file returns HTTP 200', async () => {
  const r = await fetch(base + '/google5aafa56fd5d31176.html');
  assert.equal(r.status, 200);
  const text = await r.text();
  assert.equal(text.trim(), 'google-site-verification: google5aafa56fd5d31176.html');
});

test('Existing API endpoints (/api/status and /api/analyze) continue to function', async () => {
  const statusRes = await fetch(base + '/api/status');
  assert.equal(statusRes.status, 200);
  const statusData = await statusRes.json();
  assert.equal(statusData.backendOnline, true);
  assert.equal(statusData.localScanningAvailable, true);

  const analyzeRes = await fetch(base + '/api/analyze', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ type: 'MESSAGE', content: 'Normal friendly greeting' })
  });
  assert.equal(analyzeRes.status, 200);
  const analyzeData = await analyzeRes.json();
  assert.equal(analyzeData.riskScore, 0);
  assert.equal(analyzeData.riskLevel, 'LOW');
});
