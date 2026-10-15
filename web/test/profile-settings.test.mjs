import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const webDir = path.resolve(__dirname, '..');

const indexHtml = fs.readFileSync(path.join(webDir, 'public', 'index.html'), 'utf-8');
const appJs = fs.readFileSync(path.join(webDir, 'public', 'app.js'), 'utf-8');
const styleCss = fs.readFileSync(path.join(webDir, 'public', 'style.css'), 'utf-8');

// Helper to extract JS objects or arrays defined in app.js
function extractFromAppJs(varName) {
  const match = appJs.match(new RegExp(`const ${varName} = ([\\s\\S]*?);\\n(?:const|let|function|if)`));
  if (!match) throw new Error(`Could not find ${varName} in app.js`);
  // Evaluate the extracted literal safely
  return new Function(`return ${match[1]}`)();
}

test('Local Profile: UI badges, editable display name, and avatar validation', () => {
  // Device-local profile indication in index.html
  assert.ok(
    indexHtml.includes('Device-Local Profile') || indexHtml.includes('device-local'),
    'Profile should clearly identify as device-local'
  );
  assert.ok(
    indexHtml.includes('profile-avatar-box'),
    'Profile avatar container exists'
  );
  assert.ok(
    indexHtml.includes('profile-avatar-img'),
    'Profile avatar image element exists'
  );
  assert.ok(
    indexHtml.includes('btn-profile-settings'),
    'Dedicated settings button inside Profile exists'
  );

  // Avatar validation logic in app.js
  assert.ok(appJs.includes("'image/png', 'image/jpeg', 'image/webp'"), 'Avatar accepts PNG, JPEG, and WebP');
  assert.ok(appJs.includes('2 * 1024 * 1024'), 'Avatar enforces 2MB size limit');
  assert.ok(appJs.includes('Device-Local Profile: Stored on this device only'), 'Clear device-local notice in edit profile modal');
});

test('Searchable Language Selector: Supports 50+ languages including all required regional languages', () => {
  const languages = extractFromAppJs('REPORT_LANGUAGES');
  assert.ok(Array.isArray(languages), 'REPORT_LANGUAGES should be an array');
  assert.ok(languages.length >= 50, `Should contain at least 50 languages, found ${languages.length}`);

  const requiredLanguages = [
    'English', 'Telugu', 'Hindi', 'Tamil', 'Kannada',
    'Malayalam', 'Marathi', 'Bengali', 'Gujarati', 'Punjabi',
    'Urdu', 'Odia'
  ];

  for (const reqLang of requiredLanguages) {
    const found = languages.find(l => l.name === reqLang);
    assert.ok(found, `Language "${reqLang}" must be in the list`);
    assert.ok(found.native && typeof found.native === 'string' && found.native.trim().length > 0, `Language "${reqLang}" must have a native name`);
    assert.ok(found.code && typeof found.code === 'string', `Language "${reqLang}" must have a language code`);
    assert.ok(found.name.length <= 40, `Language "${reqLang}" name length must be <= 40 for API server constraint`);
  }

  // Urdu should be flagged with rtl: true
  const urdu = languages.find(l => l.name === 'Urdu');
  assert.equal(urdu.rtl, true, 'Urdu should have rtl: true flag');

  // Verify search filtering logic exists in app.js
  assert.ok(appJs.includes('lang-search-input'), 'Search input class exists in app.js');
  assert.ok(appJs.includes('lang-list-container'), 'Language list container exists in app.js');
});

test('i18n Translations: Full coverage for English, Telugu, Hindi, and Urdu with RTL support', () => {
  const i18n = extractFromAppJs('I18N');
  assert.ok(i18n.en, 'English translation exists');
  assert.ok(i18n.te, 'Telugu translation exists');
  assert.ok(i18n.hi, 'Hindi translation exists');
  assert.ok(i18n.ur, 'Urdu translation exists');

  // Check key completeness
  const enKeys = Object.keys(i18n.en);
  assert.ok(enKeys.length >= 25, 'i18n dictionary should cover all profile & settings labels');

  for (const lang of ['te', 'hi', 'ur']) {
    for (const key of enKeys) {
      assert.ok(key in i18n[lang], `Language "${lang}" is missing translation key "${key}"`);
      assert.ok(typeof i18n[lang][key] === typeof i18n.en[key], `Type mismatch for key "${key}" in "${lang}"`);
    }
  }

  // RTL validation
  assert.equal(i18n.en.isRTL, false, 'English is LTR');
  assert.equal(i18n.ur.isRTL, true, 'Urdu is RTL');
  assert.ok(appJs.includes("profileEl.dir = dict.isRTL ? 'rtl' : 'ltr'"), 'Profile applies RTL direction dynamically');
  assert.ok(styleCss.includes('[dir="rtl"]'), 'CSS contains RTL layout rules');
});

test('Appearance: Light, Dark, and System preference options', () => {
  assert.ok(appJs.includes("prefs.theme = themeChoice || 'dark'"), 'Theme handling supports choices with dark default');
  assert.ok(appJs.includes("prefers-color-scheme: light"), 'Supports system color scheme matching');
  assert.ok(appJs.includes("document.body.classList.toggle('light', isLight)"), 'Toggles light body class');
  assert.ok(indexHtml.includes('data-settings-target="appearance"'), 'Appearance row exists in settings');
});

test('Accessibility: Text size scaling and reduced motion', () => {
  // Text size
  assert.ok(appJs.includes('applyTextSize'), 'applyTextSize function exists');
  assert.ok(styleCss.includes('.text-size-normal'), 'CSS has text-size-normal');
  assert.ok(styleCss.includes('.text-size-large'), 'CSS has text-size-large');
  assert.ok(styleCss.includes('.text-size-xlarge'), 'CSS has text-size-xlarge');

  // Reduced motion
  assert.ok(appJs.includes('applyReducedMotion'), 'applyReducedMotion function exists');
  assert.ok(appJs.includes('prefers-reduced-motion: reduce'), 'Supports OS reduced motion preference');
  assert.ok(styleCss.includes('html.reduce-motion'), 'CSS has reduce-motion override');
  assert.ok(indexHtml.includes('data-settings-target="accessibility"'), 'Accessibility settings row exists in index.html');
});

test('Privacy & History: Save-history toggle, clear history confirmation, and AI consent', () => {
  // Scan saving suppression when history is disabled
  assert.ok(
    appJs.includes('if (prefs.history !== false) {'),
    'New scans are only saved when prefs.history !== false'
  );

  // History clearing requires confirmation
  assert.ok(
    appJs.includes("confirm('Clear all saved scan summaries from this device?')") ||
    appJs.includes("confirm("),
    'Clearing history prompts for confirmation'
  );

  // AI Consent Default preference
  assert.ok(appJs.includes('aiConsentDefault: true'), 'Default AI consent is true');
  assert.ok(appJs.includes('prefs.aiConsentDefault !== false'), 'aiConsentDefault check guards AI checkbox state');
  assert.ok(appJs.includes("$('ai').checked = prefs.aiConsentDefault"), 'AI checkbox updates when preference changes');
});

test('Permissions: Real hardware status queries without fake toggles', () => {
  assert.ok(appJs.includes('navigator.permissions.query'), 'Queries real browser permissions where supported');
  assert.ok(appJs.includes('How to Manage Permissions in Your Browser:'), 'Explains browser address bar permission controls');
  assert.ok(appJs.includes('navigator.mediaDevices.getUserMedia'), 'Provides direct hardware test buttons');
  // Confirm no fake permission toggles
  assert.ok(
    !appJs.includes('permission.granted = true'),
    'Does not contain fake permission setters'
  );
});

test('About & Help: Version display and 0–5 threat scoring rubric explanation', () => {
  assert.ok(indexHtml.includes('App Version 1.0.0'), 'Shows App Version 1.0.0');
  assert.ok(indexHtml.includes('about-rubric-title'), 'Contains scoring rubric section');
  assert.ok(indexHtml.includes('Level 0 — Safe / No Indicators:'), 'Explains Level 0');
  assert.ok(indexHtml.includes('Level 1 — Low Risk / Weak Indicator:'), 'Explains Level 1');
  assert.ok(indexHtml.includes('Level 2 — Suspicious / Multiple Weak:'), 'Explains Level 2');
  assert.ok(indexHtml.includes('Level 3 — Suspicious with Pressure:'), 'Explains Level 3');
  assert.ok(indexHtml.includes('Level 4 — High Risk / Critical Request:'), 'Explains Level 4');
  assert.ok(indexHtml.includes('Level 5 — Critical / Coercive Takeover:'), 'Explains Level 5');
});

test('Language Propagation: Selected report language passes to /api/analyze and Gemini prompt', () => {
  // Check app.js fetch call
  assert.ok(
    appJs.includes('language: prefs.reportLanguage || prefs.language'),
    'Report language is passed in /api/analyze request payload'
  );

  // Check server.mjs Gemini instruction includes language
  const serverMjs = fs.readFileSync(path.join(webDir, 'server.mjs'), 'utf-8');
  assert.ok(
    serverMjs.includes('Respond in ${language}'),
    'server.mjs requests Gemini to respond in chosen report language'
  );

  // Fallback disclaimer in server.mjs remains English
  assert.ok(
    serverMjs.includes('This result uses English local rules only.'),
    'Local rule assessment engine remains clearly labelled as English fallback'
  );
});
