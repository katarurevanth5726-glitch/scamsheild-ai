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

test('Single sitemap architecture: /sitemap.xml is authoritative and redundant sitemap index is omitted', async () => {
  const r = await fetch(base + '/sitemap_index.xml');
  assert.equal(r.status, 404, 'Redundant sitemap index should not exist for a single sitemap site');
});

test('Sitemap contains valid XML and all listed URLs are real accessible pages', async () => {
  const r = await fetch(base + '/sitemap.xml');
  const xml = await r.text();

  // Basic XML validation regex checks
  const locMatches = [...xml.matchAll(/<loc>([^<]+)<\/loc>/g)].map(m => m[1]);
  assert.equal(locMatches.length, 12, 'Sitemap must contain exactly 12 canonical URLs');

  const expectedPaths = [
    '/',
    '/phishing-url-checker',
    '/upi-fraud-checker',
    '/sms-scam-detector',
    '/qr-code-scam-checker',
    '/scam-screenshot-checker',
    '/blog',
    '/blog/identify-upi-scams-india',
    '/blog/identify-fake-websites-phishing-links',
    '/blog/identify-sms-whatsapp-scams',
    '/blog/qr-code-payment-scam-safety',
    '/blog/online-job-internship-scam-awareness'
  ];

  for (const expectedPath of expectedPaths) {
    const fullUrl = `https://scamsheild-ai-jhga.onrender.com${expectedPath}`;
    assert.ok(locMatches.includes(fullUrl), `Sitemap must contain ${fullUrl}`);
  }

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

test('Homepage SEO metadata, headings, and JSON-LD structured data', async () => {
  const r = await fetch(base + '/');
  assert.equal(r.status, 200);
  const html = await r.text();

  // Exactly one H1 tag
  const h1Matches = [...html.matchAll(/<h1[^>]*>([\s\S]*?)<\/h1>/gi)];
  assert.equal(h1Matches.length, 1, `Expected exactly 1 H1 tag on homepage, found ${h1Matches.length}`);
  assert.match(h1Matches[0][1], /Detect Online Scams Before They Harm You with ScamShield AI/i);

  // Title & Meta Description
  assert.match(html, /<title>\s*ScamShield AI – AI Scam Detector &amp; Online Fraud Protection\s*<\/title>/i);
  assert.match(html, /<meta\s+name=["']description["']\s+content=["']Detect suspicious UPI payment requests, phishing links, scam messages, screenshots and malicious QR codes with ScamShield AI\. Check potential online threats before you act\.["']/i);

  // Canonical & Sitemap
  assert.match(html, /<link\s+rel=["']canonical["']\s+href=["']https:\/\/scamsheild-ai-jhga\.onrender\.com\/["']/i);
  assert.match(html, /<link\s+rel=["']sitemap["'][^>]*href=["']\/sitemap\.xml["']/i);

  // Open Graph & Twitter Cards
  assert.match(html, /<meta\s+property=["']og:title["']/i);
  assert.match(html, /<meta\s+property=["']og:description["']/i);
  assert.match(html, /<meta\s+property=["']og:image["']/i);
  assert.match(html, /<meta\s+name=["']twitter:card["']\s+content=["']summary_large_image["']/i);

  // JSON-LD Structured Data
  const jsonLdMatch = html.match(/<script\s+type=["']application\/ld\+json["']>([\s\S]*?)<\/script>/i);
  assert.ok(jsonLdMatch, 'Page must contain JSON-LD structured data');
  const schema = JSON.parse(jsonLdMatch[1]);
  assert.equal(schema['@context'], 'https://schema.org');
  assert.ok(Array.isArray(schema['@graph']), '@graph array must be present');

  const types = schema['@graph'].map(item => item['@type']);
  assert.ok(types.includes('WebSite'), 'Must include WebSite schema');
  assert.ok(types.includes('Organization'), 'Must include Organization schema');
  assert.ok(types.includes('SoftwareApplication'), 'Must include SoftwareApplication schema');
  assert.ok(types.includes('FAQPage'), 'Must include FAQPage schema');

  // Verify all 7 FAQs in JSON-LD match visible FAQ content
  const faqSchema = schema['@graph'].find(item => item['@type'] === 'FAQPage');
  assert.equal(faqSchema.mainEntity.length, 7, 'FAQPage must contain exactly 7 questions');
  for (const q of faqSchema.mainEntity) {
    assert.ok(html.includes(q.name), `Visible HTML must include question: "${q.name}"`);
  }

  // Verify 5 specialized feature cards and working CTAs
  assert.match(html, /id="features-section"/);
  assert.match(html, /UPI &amp; Suspicious Payment Checker/i);
  assert.match(html, /Phishing Link &amp; Domain Analyzer/i);
  assert.match(html, /SMS &amp; Message Scam Detection/i);
  assert.match(html, /Screenshot &amp; Image Analyzer/i);
  assert.match(html, /QR Code Scam Detection/i);
  assert.match(html, /data-target-type="PAYMENT"/);
  assert.match(html, /data-target-type="URL"/);
  assert.match(html, /data-target-type="MESSAGE"/);
  assert.match(html, /data-target-type="IMAGE"/);
  assert.match(html, /data-target-type="QR_CODE"/);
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

test('Five SEO landing pages exist, return 200 OK, and have unique metadata and working CTAs', async () => {
  const landingPages = [
    {
      route: '/phishing-url-checker',
      expectedScannerHash: '/#scan/URL',
      expectedTitlePart: 'Phishing URL Checker',
      expectedCanonical: 'https://scamsheild-ai-jhga.onrender.com/phishing-url-checker',
      h1Regex: /Phishing URL Checker/i
    },
    {
      route: '/upi-fraud-checker',
      expectedScannerHash: '/#scan/PAYMENT',
      expectedTitlePart: 'UPI Fraud Checker',
      expectedCanonical: 'https://scamsheild-ai-jhga.onrender.com/upi-fraud-checker',
      h1Regex: /UPI Fraud Checker/i
    },
    {
      route: '/sms-scam-detector',
      expectedScannerHash: '/#scan/MESSAGE',
      expectedTitlePart: 'SMS Scam Detector',
      expectedCanonical: 'https://scamsheild-ai-jhga.onrender.com/sms-scam-detector',
      h1Regex: /SMS Scam Detector/i
    },
    {
      route: '/qr-code-scam-checker',
      expectedScannerHash: '/#scan/QR_CODE',
      expectedTitlePart: 'QR Code Scam Checker',
      expectedCanonical: 'https://scamsheild-ai-jhga.onrender.com/qr-code-scam-checker',
      h1Regex: /QR Code Scam Checker/i
    },
    {
      route: '/scam-screenshot-checker',
      expectedScannerHash: '/#scan/IMAGE',
      expectedTitlePart: 'Scam Screenshot Analyzer',
      expectedCanonical: 'https://scamsheild-ai-jhga.onrender.com/scam-screenshot-checker',
      h1Regex: /Scam Screenshot Analyzer/i
    }
  ];

  const titles = new Set();
  const descriptions = new Set();
  const canonicals = new Set();

  for (const page of landingPages) {
    // 1. Direct navigation returns HTTP 200
    const res = await fetch(base + page.route);
    assert.equal(res.status, 200, `${page.route} direct navigation must return 200`);
    const contentType = res.headers.get('content-type') || '';
    assert.ok(contentType.includes('text/html'), `${page.route} must return text/html`);

    const html = await res.text();

    // 2. Exactly one H1 tag matching expected topic
    const h1Matches = [...html.matchAll(/<h1[^>]*>([\s\S]*?)<\/h1>/gi)];
    assert.equal(h1Matches.length, 1, `${page.route} must have exactly 1 H1`);
    assert.match(h1Matches[0][1], page.h1Regex, `${page.route} H1 must match expected topic`);

    // 3. Title is unique and descriptive
    const titleMatch = html.match(/<title>([^<]+)<\/title>/i);
    assert.ok(titleMatch, `${page.route} must have a title`);
    assert.ok(titleMatch[1].includes(page.expectedTitlePart), `${page.route} title must mention ${page.expectedTitlePart}`);
    assert.ok(!titles.has(titleMatch[1]), `Title must be unique across pages: "${titleMatch[1]}"`);
    titles.add(titleMatch[1]);

    // 4. Meta description is unique
    const descMatch = html.match(/<meta\s+name=["']description["']\s+content=["']([^"']+)["']/i);
    assert.ok(descMatch, `${page.route} must have a meta description`);
    assert.ok(!descriptions.has(descMatch[1]), `Meta description must be unique across pages: "${descMatch[1]}"`);
    descriptions.add(descMatch[1]);

    // 5. Self-referencing canonical URL
    const canonicalMatch = html.match(/<link\s+rel=["']canonical["']\s+href=["']([^"']+)["']/i);
    assert.ok(canonicalMatch, `${page.route} must have canonical tag`);
    assert.equal(canonicalMatch[1], page.expectedCanonical, `Canonical must match ${page.expectedCanonical}`);
    canonicals.add(canonicalMatch[1]);

    // 6. Working CTA opens the actual live scanner
    assert.ok(html.includes(page.expectedScannerHash), `${page.route} must contain CTA linking to ${page.expectedScannerHash}`);

    // 7. Breadcrumb navigation
    assert.match(html, /class=["']breadcrumbs["']/i, `${page.route} must include breadcrumbs`);

    // 8. JSON-LD structured data (BreadcrumbList & FAQPage)
    const jsonLdMatch = html.match(/<script\s+type=["']application\/ld\+json["']>([\s\S]*?)<\/script>/i);
    assert.ok(jsonLdMatch, `${page.route} must contain JSON-LD structured data`);
    const schema = JSON.parse(jsonLdMatch[1]);
    assert.equal(schema['@context'], 'https://schema.org');
    const types = schema['@graph'].map(item => item['@type']);
    assert.ok(types.includes('BreadcrumbList'), `${page.route} schema must include BreadcrumbList`);
    assert.ok(types.includes('FAQPage'), `${page.route} schema must include FAQPage`);
    assert.ok(types.includes('WebPage'), `${page.route} schema must include WebPage`);
    assert.ok(types.includes('SoftwareApplication'), `${page.route} schema must include SoftwareApplication`);
    assert.ok(types.includes('Organization'), `${page.route} schema must include Organization`);
    assert.ok(types.includes('WebSite'), `${page.route} schema must include WebSite`);

    // 9. Internal crosslinks
    for (const other of landingPages) {
      if (other.route !== page.route) {
        assert.ok(html.includes(other.route), `${page.route} must crosslink to ${other.route}`);
      }
    }
    assert.ok(html.includes('href="/"') || html.includes('href="/#'), `${page.route} must link back to Home`);

    // 10. Simulate page refresh / subsequent request
    const refreshRes = await fetch(base + page.route);
    assert.equal(refreshRes.status, 200, `${page.route} refresh must return 200`);
  }

  assert.equal(titles.size, 5, 'Must have 5 unique titles');
  assert.equal(descriptions.size, 5, 'Must have 5 unique meta descriptions');
  assert.equal(canonicals.size, 5, 'Must have 5 unique canonical URLs');
});

test('Blog Index (/blog) returns HTTP 200, valid metadata, structured data, and links to all articles', async () => {
  const res = await fetch(base + '/blog');
  assert.equal(res.status, 200, '/blog must return 200');
  const contentType = res.headers.get('content-type') || '';
  assert.ok(contentType.includes('text/html'), '/blog must return text/html');

  const html = await res.text();

  // Exactly one H1 tag
  const h1Matches = [...html.matchAll(/<h1[^>]*>([\s\S]*?)<\/h1>/gi)];
  assert.equal(h1Matches.length, 1, 'Expected exactly 1 H1 on /blog');
  assert.match(h1Matches[0][1], /ScamShield AI Scam Awareness &amp; Defense Blog/i);

  // Title, description & canonical
  assert.match(html, /<title>Cybersecurity &amp; Scam Awareness Blog \| ScamShield AI<\/title>/i);
  assert.match(html, /<meta\s+name=["']description["']/i);
  assert.match(html, /<link\s+rel=["']canonical["']\s+href=["']https:\/\/scamsheild-ai-jhga\.onrender\.com\/blog["']/i);

  // All 5 articles linked
  const articlePaths = [
    '/blog/identify-upi-scams-india',
    '/blog/identify-fake-websites-phishing-links',
    '/blog/identify-sms-whatsapp-scams',
    '/blog/qr-code-payment-scam-safety',
    '/blog/online-job-internship-scam-awareness'
  ];

  for (const articlePath of articlePaths) {
    assert.ok(html.includes(`href="${articlePath}"`), `/blog must link to ${articlePath}`);
  }

  // Structured Data (BreadcrumbList & Blog)
  const jsonLdMatch = html.match(/<script\s+type=["']application\/ld\+json["']>([\s\S]*?)<\/script>/i);
  assert.ok(jsonLdMatch, '/blog must contain JSON-LD structured data');
  const schema = JSON.parse(jsonLdMatch[1]);
  assert.equal(schema['@context'], 'https://schema.org');
  const types = schema['@graph'].map(item => item['@type']);
  assert.ok(types.includes('BreadcrumbList'), '/blog schema must include BreadcrumbList');
  assert.ok(types.includes('Blog'), '/blog schema must include Blog');
});

test('Five Blog Articles: HTTP 200, unique metadata, single H1, valid canonical, CTAs, and schema', async () => {
  const blogArticles = [
    {
      route: '/blog/identify-upi-scams-india',
      expectedCtaSubstring: '/#scan/PAYMENT',
      expectedTitlePart: 'How to Identify UPI Scams in India',
      expectedCanonical: 'https://scamsheild-ai-jhga.onrender.com/blog/identify-upi-scams-india',
      h1Regex: /How to Identify UPI Scams in India/i
    },
    {
      route: '/blog/identify-fake-websites-phishing-links',
      expectedCtaSubstring: '/#scan/URL',
      expectedTitlePart: 'How to Identify Fake Websites and Phishing Links',
      expectedCanonical: 'https://scamsheild-ai-jhga.onrender.com/blog/identify-fake-websites-phishing-links',
      h1Regex: /How to Identify Fake Websites and Phishing Links/i
    },
    {
      route: '/blog/identify-sms-whatsapp-scams',
      expectedCtaSubstring: '/#scan/MESSAGE',
      expectedTitlePart: 'How to Identify SMS and WhatsApp Scams',
      expectedCanonical: 'https://scamsheild-ai-jhga.onrender.com/blog/identify-sms-whatsapp-scams',
      h1Regex: /How to Identify SMS and WhatsApp Scams/i
    },
    {
      route: '/blog/qr-code-payment-scam-safety',
      expectedCtaSubstring: '/#scan/QR_CODE',
      expectedTitlePart: 'How to Stay Safe from QR Code Payment Scams',
      expectedCanonical: 'https://scamsheild-ai-jhga.onrender.com/blog/qr-code-payment-scam-safety',
      h1Regex: /How to Stay Safe from QR Code Payment Scams/i
    },
    {
      route: '/blog/online-job-internship-scam-awareness',
      expectedCtaSubstring: '/#scan/MESSAGE',
      expectedTitlePart: 'Online Job and Internship Scam Awareness Guide',
      expectedCanonical: 'https://scamsheild-ai-jhga.onrender.com/blog/online-job-internship-scam-awareness',
      h1Regex: /Online Job and Internship Scam Awareness Guide/i
    }
  ];

  const titles = new Set();
  const descriptions = new Set();
  const canonicals = new Set();

  for (const article of blogArticles) {
    const res = await fetch(base + article.route);
    assert.equal(res.status, 200, `${article.route} direct navigation must return 200`);
    const contentType = res.headers.get('content-type') || '';
    assert.ok(contentType.includes('text/html'), `${article.route} must return text/html`);

    const html = await res.text();

    // 1. Single H1
    const h1Matches = [...html.matchAll(/<h1[^>]*>([\s\S]*?)<\/h1>/gi)];
    assert.equal(h1Matches.length, 1, `${article.route} must have exactly 1 H1`);
    assert.match(h1Matches[0][1], article.h1Regex, `${article.route} H1 must match expected topic`);

    // 2. Unique Title
    const titleMatch = html.match(/<title>([^<]+)<\/title>/i);
    assert.ok(titleMatch, `${article.route} must have a title`);
    assert.ok(titleMatch[1].includes(article.expectedTitlePart), `${article.route} title must contain "${article.expectedTitlePart}"`);
    assert.ok(!titles.has(titleMatch[1]), `Article title must be unique: "${titleMatch[1]}"`);
    titles.add(titleMatch[1]);

    // 3. Unique Description
    const descMatch = html.match(/<meta\s+name=["']description["']\s+content=["']([^"']+)["']/i);
    assert.ok(descMatch, `${article.route} must have a meta description`);
    assert.ok(!descriptions.has(descMatch[1]), `Article meta description must be unique: "${descMatch[1]}"`);
    descriptions.add(descMatch[1]);

    // 4. Self-referencing canonical
    const canonicalMatch = html.match(/<link\s+rel=["']canonical["']\s+href=["']([^"']+)["']/i);
    assert.ok(canonicalMatch, `${article.route} must have a canonical tag`);
    assert.equal(canonicalMatch[1], article.expectedCanonical, `Canonical must match ${article.expectedCanonical}`);
    canonicals.add(canonicalMatch[1]);

    // 5. Working CTA linking to existing scanner
    assert.ok(html.includes(article.expectedCtaSubstring), `${article.route} must contain CTA linking to ${article.expectedCtaSubstring}`);

    // 6. JSON-LD structured data (BreadcrumbList, BlogPosting, FAQPage)
    const jsonLdMatch = html.match(/<script\s+type=["']application\/ld\+json["']>([\s\S]*?)<\/script>/i);
    assert.ok(jsonLdMatch, `${article.route} must contain JSON-LD structured data`);
    const schema = JSON.parse(jsonLdMatch[1]);
    assert.equal(schema['@context'], 'https://schema.org');
    const types = schema['@graph'].map(item => item['@type']);
    assert.ok(types.includes('BreadcrumbList'), `${article.route} schema must include BreadcrumbList`);
    assert.ok(types.includes('BlogPosting'), `${article.route} schema must include BlogPosting`);
    assert.ok(types.includes('FAQPage'), `${article.route} schema must include FAQPage`);

    // 7. Crosslinks and navigation
    assert.ok(html.includes('href="/blog"'), `${article.route} must link to blog index`);
    assert.ok(html.includes('href="/"'), `${article.route} must link to home`);
  }

  assert.equal(titles.size, 5, 'Must have 5 unique article titles');
  assert.equal(descriptions.size, 5, 'Must have 5 unique article meta descriptions');
  assert.equal(canonicals.size, 5, 'Must have 5 unique article canonical URLs');
});

test('Phase 7: Header site navigation (.site-nav) exists on all 12 public pages with key links', async () => {
  const publicRoutes = [
    '/',
    '/phishing-url-checker',
    '/upi-fraud-checker',
    '/sms-scam-detector',
    '/qr-code-scam-checker',
    '/scam-screenshot-checker',
    '/blog',
    '/blog/identify-upi-scams-india',
    '/blog/identify-fake-websites-phishing-links',
    '/blog/identify-sms-whatsapp-scams',
    '/blog/qr-code-payment-scam-safety',
    '/blog/online-job-internship-scam-awareness'
  ];

  for (const route of publicRoutes) {
    const res = await fetch(base + route);
    assert.equal(res.status, 200, `${route} must return 200`);
    const html = await res.text();

    assert.ok(html.includes('class="site-nav"'), `${route} must contain .site-nav`);
    assert.ok(html.includes('aria-label="Main Navigation"'), `${route} must have accessible Main Navigation aria-label`);
    assert.ok(html.includes('Blog &amp; Guides') || html.includes('Blog'), `${route} nav must link to Blog`);
    assert.ok(html.includes('Scanners'), `${route} nav must link to Scanners`);
    assert.ok(html.includes('Home'), `${route} nav must link to Home`);
    assert.ok(html.includes('Safety Hub'), `${route} nav must link to Safety Hub`);
    assert.ok(html.includes('About'), `${route} nav must link to About`);
  }
});

test('Phase 7: Comprehensive footer navigation (.site-footer) exists on all pages with 4-column directory', async () => {
  const publicRoutes = [
    '/',
    '/phishing-url-checker',
    '/upi-fraud-checker',
    '/sms-scam-detector',
    '/qr-code-scam-checker',
    '/scam-screenshot-checker',
    '/blog',
    '/blog/identify-upi-scams-india',
    '/blog/identify-fake-websites-phishing-links',
    '/blog/identify-sms-whatsapp-scams',
    '/blog/qr-code-payment-scam-safety',
    '/blog/online-job-internship-scam-awareness'
  ];

  const requiredFooterLinks = [
    '/phishing-url-checker',
    '/upi-fraud-checker',
    '/sms-scam-detector',
    '/qr-code-scam-checker',
    '/scam-screenshot-checker',
    '/blog',
    '/blog/identify-upi-scams-india',
    '/blog/identify-fake-websites-phishing-links',
    '/blog/identify-sms-whatsapp-scams',
    '/blog/qr-code-payment-scam-safety',
    '/blog/online-job-internship-scam-awareness'
  ];

  for (const route of publicRoutes) {
    const res = await fetch(base + route);
    const html = await res.text();

    assert.ok(html.includes('class="site-footer"'), `${route} must contain .site-footer`);
    assert.ok(html.includes('Security Scanners'), `${route} footer must contain Security Scanners section`);
    assert.ok(html.includes('Awareness Guides'), `${route} footer must contain Awareness Guides section`);
    assert.ok(html.includes('Resources &amp; Support'), `${route} footer must contain Resources section`);
    assert.ok(html.includes('&copy; 2026 ScamShield AI'), `${route} footer must contain copyright notice`);

    for (const link of requiredFooterLinks) {
      assert.ok(html.includes(`href="${link}"`), `${route} footer must link to ${link}`);
    }
  }
});

test('Phase 7: Contextual internal linking between guides and relevant scanners', async () => {
  // UPI Scam Guide -> UPI Fraud Checker
  const upiGuideRes = await fetch(base + '/blog/identify-upi-scams-india');
  const upiGuideHtml = await upiGuideRes.text();
  assert.ok(upiGuideHtml.includes('href="/upi-fraud-checker"'), 'UPI Guide must link to UPI Fraud Checker');
  assert.ok(upiGuideHtml.includes('href="/scam-screenshot-checker"'), 'UPI Guide must link to Screenshot Analyzer');

  // Phishing Guide -> Phishing URL Checker
  const phishingGuideRes = await fetch(base + '/blog/identify-fake-websites-phishing-links');
  const phishingGuideHtml = await phishingGuideRes.text();
  assert.ok(phishingGuideHtml.includes('href="/phishing-url-checker"'), 'Phishing Guide must link to Phishing URL Checker');

  // SMS Guide -> SMS Scam Detector
  const smsGuideRes = await fetch(base + '/blog/identify-sms-whatsapp-scams');
  const smsGuideHtml = await smsGuideRes.text();
  assert.ok(smsGuideHtml.includes('href="/sms-scam-detector"'), 'SMS Guide must link to SMS Scam Detector');

  // QR Guide -> QR Code Scam Checker
  const qrGuideRes = await fetch(base + '/blog/qr-code-payment-scam-safety');
  const qrGuideHtml = await qrGuideRes.text();
  assert.ok(qrGuideHtml.includes('href="/qr-code-scam-checker"'), 'QR Guide must link to QR Code Scam Checker');

  // Job Scam Guide -> Scam Screenshot Checker & SMS Scam Detector
  const jobGuideRes = await fetch(base + '/blog/online-job-internship-scam-awareness');
  const jobGuideHtml = await jobGuideRes.text();
  assert.ok(jobGuideHtml.includes('href="/scam-screenshot-checker"'), 'Job Scam Guide must link to Screenshot Analyzer');
  assert.ok(jobGuideHtml.includes('href="/sms-scam-detector"'), 'Job Scam Guide must link to SMS Scam Detector');
});

test('Phase 7: Complete Broken-Link and Route Audit across all 12 public pages (zero 404s)', async () => {
  const publicRoutes = [
    '/',
    '/phishing-url-checker',
    '/upi-fraud-checker',
    '/sms-scam-detector',
    '/qr-code-scam-checker',
    '/scam-screenshot-checker',
    '/blog',
    '/blog/identify-upi-scams-india',
    '/blog/identify-fake-websites-phishing-links',
    '/blog/identify-sms-whatsapp-scams',
    '/blog/qr-code-payment-scam-safety',
    '/blog/online-job-internship-scam-awareness'
  ];

  const testedInternalPaths = new Set();

  for (const pageRoute of publicRoutes) {
    const res = await fetch(base + pageRoute);
    assert.equal(res.status, 200, `${pageRoute} must return 200`);
    const html = await res.text();

    // Extract all hrefs
    const hrefMatches = [...html.matchAll(/href=["']([^"']+)["']/gi)].map(m => m[1]);

    for (const href of hrefMatches) {
      // Ignore anchors on the same page, tel, mailto, and external links
      if (href.startsWith('tel:') || href.startsWith('mailto:') || href.startsWith('http://') || href.startsWith('https://')) {
        continue;
      }

      // Clean href to path component
      let testPath = href;
      if (testPath.includes('#')) {
        testPath = testPath.split('#')[0];
      }
      if (!testPath) {
        // Pure hash anchor like #home, #scan on current page
        continue;
      }

      if (!testedInternalPaths.has(testPath)) {
        testedInternalPaths.add(testPath);
        const linkRes = await fetch(base + testPath);
        assert.equal(linkRes.status, 200, `Internal link ${href} (tested as ${testPath}) found on ${pageRoute} must resolve with 200 OK`);
      }
    }
  }

  // Ensure all 12 canonical routes were tested as reachable
  for (const pageRoute of publicRoutes) {
    assert.ok(testedInternalPaths.has(pageRoute), `Route ${pageRoute} must be reachable via internal links`);
  }
});

test('Phase 8: HTTP Cache-Control and ETag headers on static assets', async () => {
  // HTML must have no-cache for instant fresh updates
  const htmlRes = await fetch(base + '/');
  assert.equal(htmlRes.status, 200);
  const htmlCache = htmlRes.headers.get('cache-control') || '';
  assert.ok(htmlCache.includes('no-cache'), 'HTML should have no-cache header');
  assert.ok(htmlRes.headers.get('etag'), 'HTML should have an ETag header');

  // sw.js must have no-cache
  const swRes = await fetch(base + '/sw.js');
  assert.equal(swRes.status, 200);
  const swCache = swRes.headers.get('cache-control') || '';
  assert.ok(swCache.includes('no-cache'), 'sw.js should have no-cache header');

  // CSS and JS assets must have max-age=3600
  const cssRes = await fetch(base + '/style.css');
  assert.equal(cssRes.status, 200);
  const cssCache = cssRes.headers.get('cache-control') || '';
  assert.ok(cssCache.includes('max-age=3600'), 'CSS should have 1 hour caching');
  assert.ok(cssCache.includes('stale-while-revalidate'), 'CSS should have stale-while-revalidate');

  // Static images must have max-age=86400
  const imgRes = await fetch(base + '/assets/branding/logo-symbol-transparent-64.png');
  assert.equal(imgRes.status, 200);
  const imgCache = imgRes.headers.get('cache-control') || '';
  assert.ok(imgCache.includes('max-age=86400'), 'Images should have 24 hour caching');
});

test('Phase 8: ETag and HTTP 304 conditional validation', async () => {
  const firstRes = await fetch(base + '/style.css');
  assert.equal(firstRes.status, 200);
  const etag = firstRes.headers.get('etag');
  assert.ok(etag, 'ETag header must be returned');

  // Subsequent request with matching If-None-Match must return 304 Not Modified
  const conditionalRes = await fetch(base + '/style.css', {
    headers: { 'If-None-Match': etag }
  });
  assert.equal(conditionalRes.status, 304, 'Server must respond with HTTP 304 when ETag matches');
});

test('Phase 8: Gzip compression on compressible text and style assets', async () => {
  const gzRes = await fetch(base + '/style.css', {
    headers: { 'Accept-Encoding': 'gzip' }
  });
  assert.equal(gzRes.status, 200);
  const contentEncoding = gzRes.headers.get('content-encoding') || '';
  assert.equal(contentEncoding, 'gzip', 'Server must compress CSS when client accepts gzip');
  const text = await gzRes.text();
  assert.ok(text.includes('Cyberpunk'), 'Decompressed response body should be intact');
});

test('Phase 8: Preload and CLS safeguards across public pages', async () => {
  const publicRoutes = [
    '/',
    '/phishing-url-checker',
    '/upi-fraud-checker',
    '/sms-scam-detector',
    '/qr-code-scam-checker',
    '/scam-screenshot-checker',
    '/blog'
  ];

  for (const route of publicRoutes) {
    const res = await fetch(base + route);
    const html = await res.text();
    assert.ok(
      html.includes('<link rel="preload" href="/style.css" as="style">'),
      `${route} must contain style.css preload link`
    );

    // Verify all static <img> elements have width and height
    const imgMatches = [...html.matchAll(/<img[^>]*>/gi)].map(m => m[0]);
    for (const imgTag of imgMatches) {
      if (imgTag.includes('id="upi-receipt-preview"') || imgTag.includes('id="preview"') || imgTag.includes('id="profile-avatar-img"')) {
        continue; // Dynamic placeholder images
      }
      assert.ok(imgTag.includes('width='), `Image in ${route} missing width: ${imgTag}`);
      assert.ok(imgTag.includes('height='), `Image in ${route} missing height: ${imgTag}`);
    }
  }
});

test('Phase 8: Mobile responsiveness safeguards in style.css', async () => {
  const res = await fetch(base + '/style.css');
  const css = await res.text();

  // iOS Safari auto-zoom prevention
  assert.ok(css.includes('font-size: 16px !important;'), 'style.css must enforce 16px font size on mobile inputs');

  // Reduced motion support
  assert.ok(css.includes('prefers-reduced-motion: reduce'), 'style.css must support prefers-reduced-motion');

  // Small mobile breakpoint (380px)
  assert.ok(css.includes('(max-width: 380px)'), 'style.css must include <= 380px breakpoint for narrow mobiles');

  // Aspect ratio preservation
  assert.ok(css.includes('aspect-ratio: 5 / 4;'), 'style.css must set aspect-ratio for branding logos');
});
