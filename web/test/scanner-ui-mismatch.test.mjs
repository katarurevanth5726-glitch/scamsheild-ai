import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.join(__dirname, '..');
const appSource = fs.readFileSync(path.join(rootDir, 'public', 'app.js'), 'utf8');

function createHarness() {
  const byId = new Map();
  const makeNode = (id, attrs = {}) => {
    const classes = new Set();
    const childList = [];
    const node = {
      id,
      hidden: false,
      open: false,
      value: '',
      textContent: '',
      style: {},
      dataset: { ...(attrs.dataset || {}) },
      attrs: { ...(attrs.raw || {}) },
      children: childList,
      classList: {
        add(c) { classes.add(c); },
        remove(c) { classes.delete(c); },
        toggle(c, force) {
          if (force === undefined) {
            if (classes.has(c)) { classes.delete(c); return false; }
            classes.add(c); return true;
          }
          if (force) classes.add(c);
          else classes.delete(c);
          return Boolean(force);
        },
        contains(c) { return classes.has(c); }
      },
      setAttribute(k, v) { this.attrs[k] = String(v); },
      getAttribute(k) { return this.attrs[k] ?? null; },
      removeAttribute(k) { delete this.attrs[k]; },
      append(...items) { childList.push(...items); },
      appendChild(item) { childList.push(item); return item; },
      replaceChildren(...items) { childList.splice(0, childList.length, ...items); },
      querySelector(sel) {
        if (id === 'upload-area' && sel === '.upload-label-group') {
          return getOrCreate('upload-label-group-mock');
        }
        return null;
      },
      querySelectorAll() { return []; },
      addEventListener() {},
      dispatchEvent() {},
      focus() {}
    };
    return node;
  };
  const getOrCreate = (id, attrs) => {
    if (!byId.has(id)) byId.set(id, makeNode(id, attrs));
    return byId.get(id);
  };

  const navTabs = [
    makeNode('tab-home', { dataset: { page: 'home' } }),
    makeNode('tab-scan', { dataset: { page: 'scan' } }),
    makeNode('tab-safety', { dataset: { page: 'safety' } })
  ];
  const siteNavLinks = [
    makeNode('site-home', { raw: { href: '#home' } }),
    makeNode('site-scan', { raw: { href: '#scan' } }),
    makeNode('site-safety', { raw: { href: '#safety' } })
  ];
  const pages = ['welcome', 'home', 'scan', 'safety', 'history', 'profile'].map(p => getOrCreate(p));
  const upiBtns = [
    makeNode('btn-upi-vpa', { dataset: { upiMode: 'VPA' } }),
    makeNode('btn-upi-uri', { dataset: { upiMode: 'URI' } }),
    makeNode('btn-upi-receipt', { dataset: { upiMode: 'RECEIPT' } })
  ];

  const storage = new Map();
  const win = {
    location: { protocol: 'http:', hostname: 'localhost', origin: 'http://localhost:3000', hash: '#home' },
    matchMedia: () => ({ matches: false, addEventListener() {} }),
    addEventListener() {},
    scrollTo() {}
  };
  const doc = {
    body: makeNode('body'),
    documentElement: makeNode('html'),
    getElementById(id) { return getOrCreate(id); },
    createElement(tag) { return makeNode(`el-${tag}`); },
    createElementNS(_ns, tag) { return makeNode(`svg-${tag}`); },
    querySelectorAll(selector) {
      if (selector === '.page') return pages;
      if (selector === '.nav-tab') return navTabs;
      if (selector === '.site-nav-link') return siteNavLinks;
      if (selector === '.upi-seg-btn') return upiBtns;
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
    navigator: {},
    localStorage: {
      getItem: k => (storage.has(k) ? storage.get(k) : null),
      setItem: (k, v) => storage.set(k, String(v)),
      removeItem: k => storage.delete(k)
    },
    Event: function Event(t) { this.type = t; },
    AbortSignal: { timeout: () => undefined },
    fetch: async () => ({ ok: true, status: 200, json: async () => ({ aiConfigured: false, backendOnline: true }) }),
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

  return { ctx, doc, getOrCreate, navTabs, siteNavLinks };
}

test('BUG-03: each scanner module shows only its own input container and eliminates duplicate text/image upload sections', () => {
  const { ctx, getOrCreate } = createHarness();
  const modules = {
    PAYMENT: 'module-upi-container',
    URL: 'module-url-container',
    MESSAGE: 'module-message-container',
    IMAGE: 'module-image-container',
    QR_CODE: 'module-qr-container'
  };

  for (const [scannerType, activeContainerId] of Object.entries(modules)) {
    ctx.openScanner(scannerType, false);
    for (const [otherType, containerId] of Object.entries(modules)) {
      assert.equal(
        getOrCreate(containerId).hidden,
        otherType !== scannerType,
        `${containerId} hidden state mismatch when ${scannerType} is active`
      );
    }

    const expectedQrPasteHidden = scannerType !== 'QR_CODE';
    assert.equal(
      getOrCreate('qr-paste-section').hidden,
      expectedQrPasteHidden,
      `#qr-paste-section should be ${expectedQrPasteHidden ? 'hidden' : 'visible'} in ${scannerType} mode`
    );
  }

  // IMAGE mode hides duplicate image-source-options while keeping module-image-container dropzone visible
  ctx.openScanner('IMAGE', false);
  assert.equal(getOrCreate('upload-area').hidden, false);
  assert.equal(getOrCreate('image-source-options').hidden, true);
  assert.equal(getOrCreate('upload-label-group-mock').hidden, true);
  assert.equal(getOrCreate('image-main-dropzone').hidden, false);

  // Loading an image in IMAGE mode swaps dropzone for preview cleanly, and clearImage restores dropzone without duplicates
  ctx.setImage('data:image/png;base64,AAA', 'gallery');
  assert.equal(getOrCreate('preview-container').hidden, false);
  assert.equal(getOrCreate('image-main-dropzone').hidden, true);
  ctx.clearImage();
  assert.equal(getOrCreate('preview-container').hidden, true);
  assert.equal(getOrCreate('image-main-dropzone').hidden, false);
  assert.equal(getOrCreate('image-source-options').hidden, true);
});

test('BUG-03: desktop site-nav-link and bottom nav-tab stay synchronized across page(), openScanner(), and closeScannerView()', () => {
  const { ctx, navTabs, siteNavLinks } = createHarness();

  ctx.page('home', false);
  assert.equal(siteNavLinks[0].classList.contains('active'), true);
  assert.equal(siteNavLinks[1].classList.contains('active'), false);

  // Navigating directly from Home -> Scanner detail view must highlight Scanners in top nav AND bottom nav
  ctx.openScanner('URL', false);
  assert.equal(navTabs[1].classList.contains('active'), true);
  assert.equal(siteNavLinks[0].classList.contains('active'), false);
  assert.equal(siteNavLinks[1].classList.contains('active'), true);

  ctx.closeScannerView();
  assert.equal(siteNavLinks[1].classList.contains('active'), true);
});

test('BUG-03: switchUpiMode clears stale errors and syncs content per mode', () => {
  const { ctx, getOrCreate } = createHarness();
  ctx.openScanner('PAYMENT', false);
  getOrCreate('upi-vpa-input').value = 'merchant@okaxis';
  getOrCreate('error').textContent = 'Stale VPA error';

  ctx.switchUpiMode('URI');
  assert.equal(getOrCreate('error').textContent, '');
  assert.equal(getOrCreate('panel-upi-uri').hidden, false);
  assert.equal(getOrCreate('panel-upi-vpa').hidden, true);

  ctx.switchUpiMode('VPA');
  assert.equal(getOrCreate('content').value, 'merchant@okaxis');
});

test('BUG-03: React ScanForm syncs initialType changes and resets stale QR/image state on tab switch', () => {
  const scanFormTsx = fs.readFileSync(
    path.join(rootDir, 'client', 'src', 'components', 'scan', 'ScanForm.tsx'),
    'utf8'
  );
  assert.match(scanFormTsx, /useEffect\(\(\)\s*=>\s*\{[\s\S]*setSelectedType\(initialType\)/);
  assert.match(scanFormTsx, /setQrDecodedData\(null\)/);
});
