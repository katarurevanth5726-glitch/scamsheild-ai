import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.join(__dirname, '..');

test('BUG-08: index.html includes skip link, <main> landmark, distinct nav labels, and dialog semantics', () => {
  const html = fs.readFileSync(path.join(rootDir, 'public', 'index.html'), 'utf8');

  assert.match(html, /<a href="#main-content" class="skip-link">Skip to main content<\/a>/);
  assert.match(html, /<main id="main-content" tabindex="-1">/);
  assert.match(html, /<\/main>/);
  assert.match(html, /<nav class="site-nav" aria-label="Main Navigation">/);
  assert.match(html, /<nav class="bottom-nav" aria-label="Mobile Bottom Navigation">/);
  assert.match(html, /id="settings-modal"[^>]*role="dialog"[^>]*aria-modal="true"[^>]*aria-labelledby="modal-title"/);
});

test('BUG-08: style.css enforces mobile overflow protection, >=44px touch targets, focus indicators, and small-screen layout rules', () => {
  const css = fs.readFileSync(path.join(rootDir, 'public', 'style.css'), 'utf8');

  assert.match(css, /html,\s*body\s*\{[\s\S]*overflow-x:\s*clip;/);
  assert.match(css, /\.skip-link\s*\{/);
  assert.match(css, /\.modal-close-btn\s*\{[\s\S]*min-width:\s*44px;[\s\S]*min-height:\s*44px;/);
  assert.match(css, /\.nav-tab\s*\{[\s\S]*min-height:\s*44px;/);
  assert.match(css, /\.url-cyber-bar:focus-within\s*\{/);
  assert.match(css, /\.url-cyber-input\s*\{[\s\S]*min-width:\s*0;/);
  assert.match(css, /@media\s*\(max-width:\s*420px\)\s*\{[\s\S]*\.modal-theme-options\s*\{\s*grid-template-columns:\s*1fr;/);
  assert.match(css, /@media\s*\(prefers-reduced-motion:\s*reduce\)/);
});

test('BUG-08: app.js manages aria-current="page" on active nav items and traps focus inside settings modal', () => {
  const appSource = fs.readFileSync(path.join(rootDir, 'public', 'app.js'), 'utf8');
  const byId = new Map();
  const winListeners = new Map();
  let focusedEl = null;

  const makeNode = (id, attrs = {}) => {
    const classes = new Set();
    const childList = [];
    const node = {
      id,
      hidden: id === 'settings-modal',
      disabled: false,
      inert: false,
      value: '',
      textContent: '',
      style: {},
      dataset: { ...(attrs.dataset || {}) },
      attrs: { ...(attrs.raw || {}) },
      children: childList,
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
      append(...items) { childList.push(...items); },
      appendChild(item) { childList.push(item); return item; },
      replaceChildren(...items) { childList.splice(0, childList.length, ...items); },
      contains() { return false; },
      querySelector(sel) {
        if (id === 'settings-modal' && sel.includes('input')) return firstBtn;
        return null;
      },
      querySelectorAll(sel) {
        if (id === 'settings-modal') return [firstBtn, closeBtn];
        return [];
      },
      addEventListener() {},
      dispatchEvent() {},
      focus() {
        focusedEl = node;
        doc.activeElement = node;
      }
    };
    return node;
  };
  const getOrCreate = (id) => {
    if (!byId.has(id)) byId.set(id, makeNode(id));
    return byId.get(id);
  };

  const firstBtn = makeNode('modal-first-btn');
  const closeBtn = getOrCreate('btn-close-modal');
  const triggerBtn = makeNode('trigger-btn');
  const navTabs = [makeNode('nt-home', { dataset: { page: 'home' } }), makeNode('nt-scan', { dataset: { page: 'scan' } })];
  const siteLinks = [makeNode('sl-home', { raw: { href: '#home' } }), makeNode('sl-scan', { raw: { href: '#scan' } })];
  const pages = ['welcome', 'home', 'scan', 'safety', 'history', 'profile'].map(getOrCreate);

  const storage = new Map();
  const win = {
    location: { protocol: 'http:', hostname: 'localhost', origin: 'http://localhost:3000', hash: '#home' },
    matchMedia: () => ({ matches: false, addEventListener() {} }),
    addEventListener(type, fn) {
      if (!winListeners.has(type)) winListeners.set(type, []);
      winListeners.get(type).push(fn);
    },
    scrollTo() {}
  };
  const doc = {
    activeElement: triggerBtn,
    body: makeNode('body'),
    documentElement: makeNode('html'),
    getElementById: getOrCreate,
    createElement: tag => makeNode(`el-${tag}`),
    createElementNS: (_ns, tag) => makeNode(`svg-${tag}`),
    querySelectorAll(sel) {
      if (sel === '.page') return pages;
      if (sel === '.nav-tab') return navTabs;
      if (sel === '.site-nav-link') return siteLinks;
      return [];
    },
    querySelector: () => null,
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

  // 1. aria-current sync
  ctx.page('scan', false);
  assert.equal(navTabs[1].getAttribute('aria-current'), 'page');
  assert.equal(navTabs[0].getAttribute('aria-current'), null);
  assert.equal(siteLinks[1].getAttribute('aria-current'), 'page');
  assert.equal(siteLinks[0].getAttribute('aria-current'), null);

  // 2. Modal focus trap + aria-hidden background + Escape close restore focus
  doc.activeElement = triggerBtn;
  ctx.openModal('Test Modal', makeNode('content-node'));
  assert.equal(getOrCreate('settings-modal').hidden, false);
  assert.equal(getOrCreate('app-shell').getAttribute('aria-hidden'), 'true');
  assert.equal(getOrCreate('app-shell').inert, true);
  assert.equal(focusedEl, firstBtn);

  // Shift+Tab from first wraps to last (closeBtn)
  for (const fn of winListeners.get('keydown') || []) {
    fn({ key: 'Tab', shiftKey: true, preventDefault() {} });
  }
  assert.equal(focusedEl, closeBtn);

  // Tab from last wraps back to first
  for (const fn of winListeners.get('keydown') || []) {
    fn({ key: 'Tab', shiftKey: false, preventDefault() {} });
  }
  assert.equal(focusedEl, firstBtn);

  // Escape closes modal, clears aria-hidden/inert, and restores focus to triggerBtn
  for (const fn of winListeners.get('keydown') || []) {
    fn({ key: 'Escape', preventDefault() {} });
  }
  assert.equal(getOrCreate('settings-modal').hidden, true);
  assert.equal(getOrCreate('app-shell').getAttribute('aria-hidden'), null);
  assert.equal(getOrCreate('app-shell').inert, false);
  assert.equal(focusedEl, triggerBtn);
});
