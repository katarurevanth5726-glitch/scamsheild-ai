import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

process.env.NODE_ENV = 'test';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.join(__dirname, '..');
const appSource = fs.readFileSync(path.join(rootDir, 'public', 'app.js'), 'utf8');

const { server } = await import('../server.mjs');

let base;
test.before(async () => {
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  base = `http://127.0.0.1:${server.address().port}`;
});

test.after(async () => {
  await new Promise(resolve => server.close(resolve));
});

function createPrivacyHarness() {
  const byId = new Map();
  const makeNode = (id) => {
    const classes = new Set();
    const listeners = new Map();
    const childList = [];
    let textVal = '';
    const node = {
      id,
      hidden: false,
      disabled: false,
      checked: id === 'ai' || id === 'save-history',
      value: '',
      get textContent() {
        if (childList.length === 0) return textVal;
        return textVal + childList.map(c => c.textContent || '').join('');
      },
      set textContent(v) {
        textVal = v == null ? '' : String(v);
        childList.length = 0;
      },
      style: {},
      dataset: {},
      attrs: {},
      children: childList,
      get className() { return [...classes].join(' '); },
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
          } else if (item) childList.push(item);
        }
      },
      appendChild(item) { childList.push(item); return item; },
      replaceChildren(...items) { childList.length = 0; node.append(...items); },
      querySelector() { return null; },
      querySelectorAll() { return []; },
      addEventListener(evt, fn) {
        if (!listeners.has(evt)) listeners.set(evt, []);
        listeners.get(evt).push(fn);
      },
      async dispatchEvent(evt) {
        const e = typeof evt === 'string' ? { type: evt, preventDefault() {} } : { preventDefault() {}, ...evt };
        for (const fn of (listeners.get(e.type) || [])) await fn(e);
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

  const storage = new Map();
  const win = {
    location: { protocol: 'http:', hostname: '127.0.0.1', origin: base, hash: '#home' },
    matchMedia: () => ({ matches: false, addEventListener() {} }),
    addEventListener() {},
    scrollTo() {}
  };
  const doc = {
    body: makeNode('body'),
    documentElement: makeNode('html'),
    getElementById(id) { return getOrCreate(id); },
    createElement(tag) { const n = makeNode(`el-${tag}`); n.tagName = tag.toUpperCase(); return n; },
    createElementNS(_ns, tag) { const n = makeNode(`svg-${tag}`); n.tagName = tag.toUpperCase(); return n; },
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
    fetch: (url, opts) => fetch(url, opts),
    confirm: () => true,
    alert() {},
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
  return { ctx, getOrCreate, storage };
}

test('BUG-07: sanitizeHistoryEntry masks 13-19 digit card numbers everywhere and strips raw image/fullInput data', () => {
  const { ctx } = createPrivacyHarness();
  const entry = ctx.sanitizeHistoryEntry(
    {
      scanType: 'MESSAGE',
      riskScore: 4,
      riskLevel: 'HIGH_RISK',
      image: 'data:image/png;base64,SECRET',
      imageBase64: 'SECRET',
      imagePreviewUrl: 'data:image/jpeg;base64,SECRET',
      fullInput: 'Sensitive message 4111-2222-3333-4444',
      signals: [{ code: 'CREDENTIAL_DISCLOSURE_REQUEST', evidence: 'Card 4111 2222 3333 4444 OTP' }],
      highlightedPhrases: ['4111222233334444']
    },
    'Send card 4111-2222-3333-4444 now',
    false
  );

  assert.equal('image' in entry, false);
  assert.equal('imageBase64' in entry, false);
  assert.equal('imagePreviewUrl' in entry, false);
  assert.equal('fullInput' in entry, false);
  assert.match(entry.inputPreview, /4111 •••• •••• 4444/);
  assert.doesNotMatch(entry.inputPreview, /2222|3333/);
  assert.match(entry.signals[0].evidence, /4111 •••• •••• 4444/);
  assert.doesNotMatch(entry.highlightedPhrases[0], /2222|3333/);
});

test('BUG-07: server /api/analyze masks card-like digit sequences in returned inputPreview', async () => {
  const res = await fetch(`${base}/api/analyze`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      type: 'MESSAGE',
      content: 'Verify card 4532 1111 2222 9876 immediately',
      useAI: false
    })
  });
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.match(data.inputPreview, /4532 \*\*\*\* \*\*\*\* 9876/);
  assert.doesNotMatch(data.inputPreview, /1111|2222/);
});

test('BUG-07: paused history blocks localStorage writes and shows privacy status notice; clear removes saved entries', async () => {
  const { ctx, getOrCreate, storage } = createPrivacyHarness();

  // Disable history saving via prefs
  vm.runInContext(`prefs.history = false; write('ss-preferences', prefs);`, ctx);
  ctx.openScanner('MESSAGE', false);
  getOrCreate('ai').checked = false;
  getOrCreate('msg-chat-input').value = 'Please confirm account notice';
  await getOrCreate('scanform').dispatchEvent('submit');

  assert.equal(storage.get('ss-history'), undefined);
  ctx.renderHistory();
  assert.match(getOrCreate('history-list').children[0].textContent, /paused in Privacy/i);

  // Re-enable history, run scan -> persists, then clear -> wipes ss-history and resets state
  vm.runInContext(`prefs.history = true; write('ss-preferences', prefs);`, ctx);
  await getOrCreate('scanform').dispatchEvent('submit');
  assert.ok(JSON.parse(storage.get('ss-history')).length === 1);

  await getOrCreate('clear').dispatchEvent('click');
  assert.deepEqual(JSON.parse(storage.get('ss-history')), []);
});

test('BUG-07: React useScanHistory strips fullInput/imagePreviewUrl and caps persisted items', () => {
  const hookTs = fs.readFileSync(path.join(rootDir, 'client', 'src', 'hooks', 'useScanHistory.ts'), 'utf8');
  assert.match(hookTs, /MAX_HISTORY_ITEMS\s*=\s*50/);
  assert.match(hookTs, /sanitizeResultForStorage/);
  assert.match(hookTs, /fullInput:\s*_omitFullInput/);
  assert.match(hookTs, /imagePreviewUrl:\s*_omitImageUrl/);
});
