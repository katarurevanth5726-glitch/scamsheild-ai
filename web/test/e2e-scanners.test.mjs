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
const appSource = fs.readFileSync(path.join(rootDir, 'public', 'app.js'), 'utf8');

const nativeFetch = globalThis.fetch;
globalThis.fetch = async (url, opts) => {
  if (String(url).startsWith('https://generativelanguage.googleapis.com/')) {
    return Response.json({
      candidates: [{
        content: {
          parts: [{
            text: JSON.stringify({
              assessed: true,
              indicators: [{
                code: 'THREAT_COERCION',
                evidence: 'Account suspended',
                severity: 'WARNING',
                title: 'Threat of account suspension',
                description: 'Screenshot threatens imminent account suspension.'
              }],
              explanation: 'Fake bank suspension screenshot detected.',
              recommendations: ['Verify only through your bank official app.']
            })
          }]
        }
      }]
    });
  }
  return nativeFetch(url, opts);
};

const { server } = await import('../server.mjs');

let base;
test.before(async () => {
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  base = `http://127.0.0.1:${server.address().port}`;
});

test.after(async () => {
  globalThis.fetch = nativeFetch;
  await new Promise(resolve => server.close(resolve));
});

function createFrontendRuntime(serverBase) {
  const byId = new Map();
  const makeNode = (id, attrs = {}) => {
    const classes = new Set();
    const listeners = new Map();
    const childList = [];
    const node = {
      id,
      hidden: false,
      open: false,
      disabled: false,
      checked: id === 'ai' || id === 'save-history',
      value: '',
      textContent: '',
      style: {},
      dataset: { ...(attrs.dataset || {}) },
      attrs: { ...(attrs.raw || {}) },
      children: childList,
      get className() {
        return [...classes].join(' ');
      },
      set className(val) {
        classes.clear();
        String(val || '').split(/\s+/).filter(Boolean).forEach(t => classes.add(t));
      },
      classList: {
        add(c) { classes.add(c); },
        remove(c) { classes.delete(c); },
        toggle(c, f) {
          if (f === undefined) { if (classes.has(c)) { classes.delete(c); return false; } classes.add(c); return true; }
          if (f) classes.add(c); else classes.delete(c);
          return Boolean(f);
        },
        contains(c) { return classes.has(c); }
      },
      setAttribute(k, v) { this.attrs[k] = String(v); },
      getAttribute(k) { return this.attrs[k] ?? null; },
      removeAttribute(k) { delete this.attrs[k]; },
      append(...items) {
        for (const item of items) {
          if (typeof item === 'string') {
            const sp = makeNode('text');
            sp.textContent = item;
            childList.push(sp);
          } else if (item) {
            childList.push(item);
          }
        }
      },
      appendChild(item) { childList.push(item); return item; },
      replaceChildren(...items) {
        childList.length = 0;
        node.append(...items);
      },
      querySelector(sel) {
        for (const ch of childList) {
          if (sel === 'span' && ch.tagName === 'SPAN') return ch;
          if (sel.startsWith('.') && ch.classList?.contains(sel.slice(1))) return ch;
          const nested = ch.querySelector?.(sel);
          if (nested) return nested;
        }
        return null;
      },
      querySelectorAll() { return []; },
      addEventListener(evt, fn) {
        if (!listeners.has(evt)) listeners.set(evt, []);
        listeners.get(evt).push(fn);
      },
      async dispatchEvent(evt) {
        const e = typeof evt === 'string' ? { type: evt, preventDefault() {} } : { preventDefault() {}, ...evt };
        for (const fn of (listeners.get(e.type) || [])) {
          await fn(e);
        }
      },
      focus() {},
      scrollIntoView() {}
    };
    return node;
  };
  const getOrCreate = (id) => {
    if (!byId.has(id)) byId.set(id, makeNode(id));
    return byId.get(id);
  };

  // Pre-build #analyze with span child matching index.html
  const analyzeBtn = getOrCreate('analyze');
  const analyzeSpan = makeNode('analyze-label');
  analyzeSpan.tagName = 'SPAN';
  analyzeSpan.textContent = 'Check for scam indicators';
  analyzeBtn.appendChild(analyzeSpan);

  const storage = new Map();
  const win = {
    location: { protocol: 'http:', hostname: '127.0.0.1', origin: serverBase, hash: '#home' },
    matchMedia: () => ({ matches: false, addEventListener() {} }),
    addEventListener() {},
    scrollTo() {}
  };
  const doc = {
    body: makeNode('body'),
    documentElement: makeNode('html'),
    getElementById(id) { return getOrCreate(id); },
    createElement(tag) {
      const n = makeNode(`el-${tag}`);
      n.tagName = tag.toUpperCase();
      return n;
    },
    createElementNS(_ns, tag) {
      const n = makeNode(`svg-${tag}`);
      n.tagName = tag.toUpperCase();
      return n;
    },
    querySelectorAll(sel) {
      if (sel === '.page') return ['welcome', 'home', 'scan', 'safety', 'history', 'profile'].map(getOrCreate);
      return [];
    },
    querySelector() { return null; },
    addEventListener() {}
  };

  const ctx = {
    window: win,
    document: doc,
    location: win.location,
    history: { replaceState() {}, pushState() {} },
    navigator: { onLine: true },
    localStorage: {
      getItem: k => (storage.has(k) ? storage.get(k) : null),
      setItem: (k, v) => storage.set(k, String(v)),
      removeItem: k => storage.delete(k)
    },
    Event: function Event(t) { this.type = t; },
    AbortSignal: { timeout: ms => AbortSignal.timeout(ms) },
    fetch: (url, opts) => nativeFetch(url, opts),
    console,
    setTimeout,
    clearTimeout,
    URL,
    URLSearchParams,
    globalThis: null
  };
  ctx.globalThis = ctx;
  ctx.self = win;

  vm.createContext(ctx);
  vm.runInContext(appSource, ctx, { filename: 'public/app.js' });
  return { ctx, getOrCreate, analyzeSpan };
}

test('BUG-05 E2E: URL, MESSAGE, PAYMENT, QR_CODE, and IMAGE scanners complete full frontend -> backend -> result rendering flow', async () => {
  const { ctx, getOrCreate, analyzeSpan } = createFrontendRuntime(base);

  // 1. URL (including schemeless public IPv4 alignment)
  ctx.openScanner('URL', false);
  getOrCreate('ai').checked = false;
  getOrCreate('url-main-input').value = '192.0.2.1/login';
  await getOrCreate('scanform').dispatchEvent('submit');
  assert.equal(getOrCreate('error').textContent, '');
  assert.equal(getOrCreate('result').hidden, false);
  assert.equal(getOrCreate('result').querySelector('.score-pill').textContent, '2/5');
  assert.equal(analyzeSpan.textContent, 'Check for scam indicators');

  // 2. MESSAGE (critical OTP + urgency -> Level 5)
  ctx.openScanner('MESSAGE', false);
  getOrCreate('ai').checked = false;
  getOrCreate('msg-chat-input').value = 'Urgent! Share your 6-digit OTP immediately or account blocked.';
  await getOrCreate('scanform').dispatchEvent('submit');
  assert.equal(getOrCreate('error').textContent, '');
  assert.equal(getOrCreate('result').querySelector('.score-pill').textContent, '5/5');

  // 3. PAYMENT (UPI VPA + URI)
  ctx.openScanner('PAYMENT', false);
  getOrCreate('ai').checked = false;
  ctx.switchUpiMode('VPA');
  getOrCreate('upi-vpa-input').value = 'refund.support@icici';
  await getOrCreate('scanform').dispatchEvent('submit');
  assert.equal(getOrCreate('error').textContent, '');
  assert.equal(getOrCreate('result').querySelector('.score-pill').textContent, '2/5');

  // 4. QR_CODE (decoded UPI URI -> assessed without image upload)
  ctx.openScanner('QR_CODE', false);
  getOrCreate('ai').checked = false;
  getOrCreate('content').value = 'upi://pay?pa=refund-help@ybl&pn=HelpDesk&am=5000&cu=INR';
  await getOrCreate('scanform').dispatchEvent('submit');
  assert.equal(getOrCreate('error').textContent, '');
  assert.equal(getOrCreate('result').querySelector('.score-pill').textContent, '2/5');

  // 5. IMAGE (valid PNG screenshot with AI enabled -> mocked Gemini AI -> rendered result with model metadata)
  ctx.openScanner('IMAGE', false);
  getOrCreate('ai').checked = true;
  ctx.setImage(
    'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=',
    'gallery'
  );
  await getOrCreate('scanform').dispatchEvent('submit');
  assert.equal(getOrCreate('error').textContent, '');
  assert.equal(getOrCreate('result').querySelector('.score-pill').textContent, '2/5');
  assert.match(getOrCreate('result').querySelector('.engine-tag').textContent, /gemini-3\.8-flash/);
});

test('BUG-05 E2E: invalid inputs show clear frontend validation errors without hitting backend', async () => {
  const { ctx, getOrCreate } = createFrontendRuntime(base);

  ctx.openScanner('URL', false);
  getOrCreate('url-main-input').value = 'javascript:alert(1)';
  await getOrCreate('scanform').dispatchEvent('submit');
  assert.match(getOrCreate('error').textContent, /valid HTTP or HTTPS website URL/i);

  ctx.openScanner('PAYMENT', false);
  ctx.switchUpiMode('VPA');
  getOrCreate('upi-vpa-input').value = 'not-a-upi-handle';
  await getOrCreate('scanform').dispatchEvent('submit');
  assert.match(getOrCreate('error').textContent, /valid UPI address/i);

  ctx.openScanner('IMAGE', false);
  await getOrCreate('scanform').dispatchEvent('submit');
  assert.match(getOrCreate('error').textContent, /Upload an image or take a photo/i);
});
