import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const appSource = fs.readFileSync(path.join(__dirname, '..', 'public', 'app.js'), 'utf8');

function createMockElement(tagName, ownerDocument) {
  const attrs = new Map();
  const classSet = new Set();
  let hiddenFlag = false;
  let textVal = '';
  const listeners = new Map();

  const el = {
    tagName: String(tagName || 'div').toUpperCase(),
    nodeType: 1,
    children: [],
    parentNode: null,
    style: {},
    dataset: {},
    disabled: false,
    checked: false,
    value: '',
    onclick: null,
    onchange: null,
    isConnected: true,
    ownerDocument,
    classList: {
      add(...tokens) { tokens.filter(Boolean).forEach(t => classSet.add(t)); },
      remove(...tokens) { tokens.forEach(t => classSet.delete(t)); },
      toggle(token, force) {
        if (force === undefined) {
          if (classSet.has(token)) { classSet.delete(token); return false; }
          classSet.add(token); return true;
        }
        if (force) classSet.add(token);
        else classSet.delete(token);
        return Boolean(force);
      },
      contains(token) { return classSet.has(token); }
    },
    get className() {
      return [...classSet].join(' ');
    },
    set className(val) {
      classSet.clear();
      String(val || '').split(/\s+/).filter(Boolean).forEach(t => classSet.add(t));
    },
    get hidden() {
      return hiddenFlag;
    },
    set hidden(val) {
      hiddenFlag = Boolean(val);
      ownerDocument?._notifyObservers?.(el);
    },
    get textContent() {
      if (el.children.length === 0) return textVal;
      return textVal + el.children.map(c => c.textContent || '').join('');
    },
    set textContent(val) {
      textVal = val == null ? '' : String(val);
      el.children = [];
    },
    setAttribute(name, val) {
      const str = String(val);
      attrs.set(name, str);
      if (name === 'class') el.className = str;
    },
    getAttribute(name) {
      if (name === 'class') return el.className;
      return attrs.has(name) ? attrs.get(name) : null;
    },
    removeAttribute(name) {
      attrs.delete(name);
      if (name === 'class') classSet.clear();
    },
    hasAttribute(name) {
      return name === 'class' ? classSet.size > 0 : attrs.has(name);
    },
    remove() {
      if (el.parentNode && Array.isArray(el.parentNode.children)) {
        const parent = el.parentNode;
        parent.children = parent.children.filter(c => c !== el);
        el.parentNode = null;
        el.isConnected = false;
        ownerDocument?._notifyObservers?.(parent);
      }
    },
    appendChild(child) {
      if (child && typeof child === 'object') {
        child.parentNode = el;
        child.isConnected = el.isConnected;
        el.children.push(child);
        ownerDocument?._notifyObservers?.(el);
      }
      return child;
    },
    append(...nodes) {
      for (const n of nodes) {
        if (typeof n === 'string') {
          const span = ownerDocument.createElement('span');
          span.textContent = n;
          el.appendChild(span);
        } else if (n) {
          el.appendChild(n);
        }
      }
    },
    replaceChildren(...nodes) {
      for (const old of el.children) {
        old.parentNode = null;
        old.isConnected = false;
      }
      el.children = [];
      textVal = '';
      el.append(...nodes);
      ownerDocument?._notifyObservers?.(el);
    },
    contains(target) {
      if (!target) return false;
      if (target === el) return true;
      return el.children.some(c => typeof c.contains === 'function' ? c.contains(target) : c === target);
    },
    querySelector(selector) {
      for (const child of el.children) {
        if (selector.startsWith('.')) {
          if (child.classList?.contains(selector.slice(1))) return child;
        } else if (selector === '[data-icon]') {
          if (child.getAttribute?.('data-icon')) return child;
        } else if (child.tagName === selector.toUpperCase()) {
          return child;
        }
        const nested = child.querySelector?.(selector);
        if (nested) return nested;
      }
      return null;
    },
    querySelectorAll() { return []; },
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, []);
      listeners.get(type).push(fn);
    },
    dispatchEvent(evt) {
      const eventObj = typeof evt === 'string' ? { type: evt, preventDefault() {} } : { preventDefault() {}, ...evt };
      const list = listeners.get(eventObj.type) || [];
      for (const fn of list) fn(eventObj);
    },
    click() {
      if (typeof el.onclick === 'function') el.onclick({ preventDefault() {} });
    },
    focus() {},
    scrollIntoView() {},
    closest() { return null; }
  };
  return el;
}

function createMockSpeechEnv({ supported = true } = {}) {
  const spoken = [];
  let cancelCount = 0;
  let speakingNow = false;

  class MockSpeechSynthesisUtterance {
    constructor(text) {
      this.text = text;
      this.lang = '';
      this.rate = 1;
      this.voice = null;
      this.onend = null;
      this.onerror = null;
    }
  }

  const speechSynthesis = supported
    ? {
        get speaking() { return speakingNow; },
        getVoices() {
          return [
            { name: 'Google UK English', lang: 'en-GB' },
            { name: 'Microsoft Ravi - English (India)', lang: 'en-IN' },
            { name: 'Google हिन्दी', lang: 'hi-IN' },
            { name: 'Google తెలుగు', lang: 'te-IN' }
          ];
        },
        speak(utterance) {
          speakingNow = true;
          spoken.push(utterance);
        },
        cancel() {
          cancelCount += 1;
          speakingNow = false;
        }
      }
    : undefined;

  return {
    spoken,
    get cancelCount() { return cancelCount; },
    get speakingNow() { return speakingNow; },
    SpeechSynthesisUtterance: supported ? MockSpeechSynthesisUtterance : undefined,
    speechSynthesis
  };
}

function loadAppTestHarness({ speechSupported = true } = {}) {
  const observers = [];
  const doc = {
    body: null,
    documentElement: null,
    _elementsById: new Map(),
    _observers: observers,
    _notifyObservers(target) {
      for (const obs of observers) {
        if (obs.targets.includes(target)) {
          obs.callback([{ target }]);
        }
      }
    },
    createElement(tag) {
      return createMockElement(tag, doc);
    },
    createElementNS(_ns, tag) {
      return createMockElement(tag, doc);
    },
    getElementById(id) {
      if (!this._elementsById.has(id)) {
        const el = createMockElement('div', doc);
        el.id = id;
        this._elementsById.set(id, el);
      }
      return this._elementsById.get(id);
    },
    querySelectorAll() {
      return [];
    },
    querySelector() {
      return null;
    },
    addEventListener() {}
  };
  doc.body = createMockElement('body', doc);
  doc.documentElement = createMockElement('html', doc);

  const speechEnv = createMockSpeechEnv({ supported: speechSupported });

  class MockMutationObserver {
    constructor(callback) {
      this.callback = callback;
      this.targets = [];
      observers.push(this);
    }
    observe(target) {
      this.targets.push(target);
    }
    disconnect() {
      this.targets = [];
    }
  }

  const storage = new Map();
  const winListeners = new Map();
  const win = {
    location: { protocol: 'http:', hostname: 'localhost', hash: '#home' },
    matchMedia: () => ({ matches: false, addEventListener() {} }),
    addEventListener(type, fn) {
      if (!winListeners.has(type)) winListeners.set(type, []);
      winListeners.get(type).push(fn);
    },
    scrollTo() {},
    MutationObserver: MockMutationObserver,
    SpeechSynthesisUtterance: speechEnv.SpeechSynthesisUtterance
  };
  if (speechSupported) {
    win.speechSynthesis = speechEnv.speechSynthesis;
  }

  const ctx = {
    window: win,
    document: doc,
    location: win.location,
    history: { replaceState() {}, pushState() {} },
    navigator: { mediaDevices: undefined },
    localStorage: {
      getItem: k => (storage.has(k) ? storage.get(k) : null),
      setItem: (k, v) => storage.set(k, String(v)),
      removeItem: k => storage.delete(k)
    },
    SpeechSynthesisUtterance: speechEnv.SpeechSynthesisUtterance,
    MutationObserver: MockMutationObserver,
    HTMLElement: function HTMLElement() {},
    Event: function Event(type) { this.type = type; },
    AbortSignal: { timeout: () => undefined },
    fetch: async () => ({
      ok: true,
      status: 200,
      text: async () => JSON.stringify({
        assessed: true,
        riskScore: 4,
        riskLevel: 'HIGH_RISK',
        scoringVersion: 'rubric-v1',
        explanation: 'Suspicious phishing link detected.',
        recommendations: ['Do not open the link.'],
        signals: []
      })
    }),
    alert() {},
    console,
    setTimeout,
    clearTimeout,
    URL,
    URLSearchParams,
    Blob: class {},
    FileReader: class {},
    Image: class {},
    globalThis: null
  };
  ctx.globalThis = ctx;
  ctx.self = win;
  if (speechSupported) {
    ctx.speechSynthesis = speechEnv.speechSynthesis;
  }

  // Ensure key UI nodes exist with realistic parent relationships
  const scannerSection = doc.getElementById('scanner');
  const resultBox = doc.getElementById('result');
  scannerSection.appendChild(resultBox);
  doc.getElementById('scanform');
  doc.getElementById('content');
  doc.getElementById('error');

  vm.createContext(ctx);
  vm.runInContext(appSource, ctx, { filename: 'public/app.js' });

  return { ctx, doc, win, speechEnv, storage, winListeners };
}

function findReadAloudButton(resultBox) {
  return resultBox.querySelector('.btn-read-aloud');
}

function findSpeechStatus(resultBox) {
  return resultBox.querySelector('.speech-status');
}

test('Read Aloud starts speech, toggles to Stop Reading with stop icon, cancels immediately, and restarts from beginning', () => {
  const { ctx, doc, speechEnv } = loadAppTestHarness({ speechSupported: true });
  const result = {
    assessed: true,
    riskScore: 4,
    riskLevel: 'HIGH_RISK',
    scoringVersion: 'rubric-v1',
    explanation: 'Possible OTP credential scam.',
    recommendations: ['Never share your OTP.', 'Call the official helpline.'],
    signals: []
  };

  ctx.showResult(result);
  const resultBox = doc.getElementById('result');
  const btn = findReadAloudButton(resultBox);
  assert.ok(btn, 'Read Aloud button should be rendered');

  // Idle state: Read Aloud + speaker icon
  assert.equal(btn.textContent, 'Read Aloud');
  assert.equal(btn.querySelector('[data-icon]').getAttribute('data-icon'), 'speaker');
  assert.equal(btn.getAttribute('aria-pressed'), 'false');

  // Click 1 -> Start speaking
  btn.click();
  assert.equal(speechEnv.spoken.length, 1);
  assert.equal(
    speechEnv.spoken[0].text,
    'Possible OTP credential scam.. Never share your OTP.. Call the official helpline.'
  );
  assert.equal(speechEnv.spoken[0].lang, 'en-IN');
  assert.equal(speechEnv.spoken[0].voice?.lang, 'en-IN');
  assert.equal(speechEnv.spoken[0].rate, 1);
  assert.equal(btn.textContent, 'Stop Reading');
  assert.equal(btn.querySelector('[data-icon]').getAttribute('data-icon'), 'stop');
  assert.equal(btn.getAttribute('aria-pressed'), 'true');
  assert.equal(btn.classList.contains('speaking'), true);

  // Click 2 -> Stop immediately via speechSynthesis.cancel()
  const cancelsBeforeStop = speechEnv.cancelCount;
  btn.click();
  assert.equal(speechEnv.cancelCount, cancelsBeforeStop + 1);
  assert.equal(speechEnv.speakingNow, false);
  assert.equal(btn.textContent, 'Read Aloud');
  assert.equal(btn.querySelector('[data-icon]').getAttribute('data-icon'), 'speaker');
  assert.equal(btn.getAttribute('aria-pressed'), 'false');
  assert.equal(btn.classList.contains('speaking'), false);

  // Click 3 -> Restart from the beginning with a fresh utterance
  btn.click();
  assert.equal(speechEnv.spoken.length, 2);
  assert.equal(speechEnv.spoken[1].text, speechEnv.spoken[0].text);
  assert.equal(btn.textContent, 'Stop Reading');
  assert.equal(btn.querySelector('[data-icon]').getAttribute('data-icon'), 'stop');
});

test('Read Aloud resets button on natural completion, errors, and ignores stale callbacks from cancelled utterances', () => {
  const { ctx, doc, speechEnv } = loadAppTestHarness({ speechSupported: true });
  ctx.showResult({
    assessed: true,
    riskScore: 2,
    riskLevel: 'SUSPICIOUS',
    scoringVersion: 'rubric-v1',
    explanation: 'Link uses HTTP without encryption.',
    recommendations: ['Avoid entering passwords.'],
    signals: []
  });

  const resultBox = doc.getElementById('result');
  const btn = findReadAloudButton(resultBox);
  const status = findSpeechStatus(resultBox);

  // Natural completion resets button to idle Read Aloud
  btn.click();
  assert.equal(btn.textContent, 'Stop Reading');
  speechEnv.spoken[0].onend();
  assert.equal(btn.textContent, 'Read Aloud');
  assert.equal(btn.querySelector('[data-icon]').getAttribute('data-icon'), 'speaker');

  // Start utterance 1, stop it, then start utterance 2 -> stale utterance 1 onend/onerror must NOT reset utterance 2
  btn.click();
  const firstUtterance = speechEnv.spoken[1];
  btn.click(); // stop
  btn.click(); // restart -> utterance 2
  const secondUtterance = speechEnv.spoken[2];
  assert.equal(btn.textContent, 'Stop Reading');

  firstUtterance.onend();
  assert.equal(btn.textContent, 'Stop Reading', 'Stale onend from stopped utterance must not reset active reading');
  firstUtterance.onerror({ error: 'interrupted' });
  assert.equal(btn.textContent, 'Stop Reading', 'Stale onerror from stopped utterance must not reset active reading');

  // Real playback error on active utterance resets button and displays clear status
  secondUtterance.onerror({ error: 'synthesis-failed' });
  assert.equal(btn.textContent, 'Read Aloud');
  assert.equal(btn.querySelector('[data-icon]').getAttribute('data-icon'), 'speaker');
  assert.match(status.textContent, /Could not play audio readout/i);
  assert.equal(status.hidden, false);
});

test('Controller prevents simultaneous speech utterances across multiple buttons and preserves configured language & rate', () => {
  const { ctx, doc, speechEnv } = loadAppTestHarness({ speechSupported: true });
  const btnA = doc.createElement('button');
  const btnB = doc.createElement('button');

  const controller = ctx.createSpeechController({
    window: {
      speechSynthesis: speechEnv.speechSynthesis,
      SpeechSynthesisUtterance: speechEnv.SpeechSynthesisUtterance
    },
    document: doc
  });

  controller.toggle('First report assessment', {
    button: btnA,
    lang: ctx.resolveSpeechLanguage('Hindi'),
    rate: 1.15
  });
  assert.equal(speechEnv.spoken.length, 1);
  assert.equal(speechEnv.spoken[0].lang, 'hi-IN');
  assert.equal(speechEnv.spoken[0].voice?.lang, 'hi-IN');
  assert.equal(speechEnv.spoken[0].rate, 1.15);
  assert.equal(btnA.textContent, 'Stop Reading');

  // Starting on button B cancels button A and resets button A back to Read Aloud
  const cancelsBeforeB = speechEnv.cancelCount;
  controller.toggle('Second report assessment', {
    button: btnB,
    lang: ctx.resolveSpeechLanguage('Telugu')
  });
  assert.ok(speechEnv.cancelCount > cancelsBeforeB, 'speechSynthesis.cancel() must run before new utterance');
  assert.equal(speechEnv.spoken.length, 2);
  assert.equal(speechEnv.spoken[1].lang, 'te-IN');
  assert.equal(speechEnv.spoken[1].voice?.lang, 'te-IN');
  assert.equal(btnA.textContent, 'Read Aloud');
  assert.equal(btnB.textContent, 'Stop Reading');
});

test('Unsupported browser handles Read Aloud click gracefully with a clear message', () => {
  const { ctx, doc } = loadAppTestHarness({ speechSupported: false });
  ctx.showResult({
    assessed: true,
    riskScore: 1,
    riskLevel: 'LOW',
    scoringVersion: 'rubric-v1',
    explanation: 'Minor indicator detected.',
    recommendations: ['Double check sender details.'],
    signals: []
  });

  const resultBox = doc.getElementById('result');
  const btn = findReadAloudButton(resultBox);
  const status = findSpeechStatus(resultBox);

  assert.doesNotThrow(() => btn.click());
  assert.equal(btn.textContent, 'Read Aloud');
  assert.equal(btn.querySelector('[data-icon]').getAttribute('data-icon'), 'speaker');
  assert.equal(status.hidden, false);
  assert.match(status.textContent, /not supported in this browser/i);
});

test('Active speech stops immediately on navigation, new scan start, and result replacement or removal', () => {
  const { ctx, doc, speechEnv } = loadAppTestHarness({ speechSupported: true });
  const sampleResult = {
    assessed: true,
    riskScore: 3,
    riskLevel: 'SUSPICIOUS',
    scoringVersion: 'rubric-v1',
    explanation: 'Advance fee indicator found.',
    recommendations: ['Do not pay fees upfront.'],
    signals: []
  };

  // 1. Screen navigation via page()
  ctx.showResult(sampleResult);
  let btn = findReadAloudButton(doc.getElementById('result'));
  btn.click();
  let cancels = speechEnv.cancelCount;
  ctx.page('safety', false);
  assert.equal(speechEnv.cancelCount, cancels + 1);
  assert.equal(btn.textContent, 'Read Aloud');

  // 2. Scanner switch via openScanner() and closeScannerView()
  ctx.showResult(sampleResult);
  btn = findReadAloudButton(doc.getElementById('result'));
  btn.click();
  cancels = speechEnv.cancelCount;
  ctx.openScanner('URL', false);
  assert.equal(speechEnv.cancelCount, cancels + 1);
  assert.equal(btn.textContent, 'Read Aloud');

  ctx.showResult(sampleResult);
  btn = findReadAloudButton(doc.getElementById('result'));
  btn.click();
  cancels = speechEnv.cancelCount;
  ctx.closeScannerView();
  assert.equal(speechEnv.cancelCount, cancels + 1);
  assert.equal(btn.textContent, 'Read Aloud');

  // 3. Result replacement via another showResult()
  ctx.showResult(sampleResult);
  const oldBtn = findReadAloudButton(doc.getElementById('result'));
  oldBtn.click();
  cancels = speechEnv.cancelCount;
  ctx.showResult({ ...sampleResult, explanation: 'Updated scan assessment.' });
  assert.equal(speechEnv.cancelCount, cancels + 1);

  // 4. Starting another scan via scanform submit
  const activeBtn = findReadAloudButton(doc.getElementById('result'));
  activeBtn.click();
  doc.getElementById('url-main-input').value = 'https://example.org';
  doc.getElementById('content').value = 'https://example.org';
  cancels = speechEnv.cancelCount;
  // Trigger submit while scanner is in URL mode
  doc.getElementById('scanform').dispatchEvent('submit');
  assert.equal(speechEnv.cancelCount, cancels + 1);
  assert.equal(activeBtn.textContent, 'Read Aloud');

  // 5. Result component hidden/removed externally triggers observer stop
  ctx.showResult(sampleResult);
  const observedBtn = findReadAloudButton(doc.getElementById('result'));
  observedBtn.click();
  cancels = speechEnv.cancelCount;
  doc.getElementById('result').hidden = true;
  assert.equal(speechEnv.cancelCount, cancels + 1);
  assert.equal(observedBtn.textContent, 'Read Aloud');

  // 6. Result DOM node removed directly triggers MutationObserver stop
  ctx.showResult(sampleResult);
  const removedBtn = findReadAloudButton(doc.getElementById('result'));
  removedBtn.click();
  cancels = speechEnv.cancelCount;
  doc.getElementById('result').remove();
  assert.equal(speechEnv.cancelCount, cancels + 1);
  assert.equal(removedBtn.textContent, 'Read Aloud');
});
