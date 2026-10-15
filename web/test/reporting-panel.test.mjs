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

test('Safety Hub and Scan Results: trigger buttons exist and are accessible', () => {
  // Safety Hub has "Report suspected scam" button with id="btn-safety-report"
  assert.match(indexHtml, /id="btn-safety-report"/, 'Safety Hub must contain btn-safety-report');
  assert.match(indexHtml, /Report suspected scam/, 'Button must have "Report suspected scam" text');

  // Accessible modal dialog attributes on settings-modal
  assert.match(indexHtml, /id="settings-modal"[^>]*role="dialog"/, 'settings-modal must have role="dialog"');
  assert.match(indexHtml, /id="settings-modal"[^>]*aria-modal="true"/, 'settings-modal must have aria-modal="true"');
  assert.match(indexHtml, /id="settings-modal"[^>]*aria-labelledby="modal-title"/, 'settings-modal must have aria-labelledby');

  // showResult in app.js adds "Report suspected scam" button to result actions
  assert.ok(appJs.includes("element('button', 'Report suspected scam'"), 'showResult must create Report suspected scam button');
  assert.ok(appJs.includes('openReportModal(r)'), 'showResult button must call openReportModal(r)');

  // Safety Hub button connects to openReportModal
  assert.ok(appJs.includes("$('btn-safety-report').onclick = () => openReportModal()"), 'btn-safety-report must trigger openReportModal');
});

test('Reporting panel content and official Indian reporting options', () => {
  // Check that getReportScamPanel is defined and contains official labels
  assert.ok(appJs.includes('Official Indian reporting options'), 'Must label options as official Indian reporting options');
  assert.ok(
    appJs.includes('You will complete your report on the official website. ScamShield does not submit it.'),
    'Must explain user completes report on official website and ScamShield does not submit it'
  );
  assert.ok(
    appJs.includes('Keep reporting accessible at every score, including UNABLE; a score is not proof of fraud.'),
    'Must state reporting is accessible at every score including UNABLE and a score is not proof of fraud'
  );

  // 1. “I lost money”
  assert.ok(appJs.includes('I lost money'), 'Must have "I lost money" category');
  assert.ok(appJs.includes('tel:1930'), 'Must prominently include tel:1930');
  assert.ok(appJs.includes('Call 1930'), 'Must prominently show Call 1930');
  assert.ok(
    appJs.includes('If you lost money, call 1930 immediately and report at cybercrime.gov.in. Prompt reporting may help authorities act, but recovery is not guaranteed.'),
    'Must use exact wording without fund freezing or recovery guarantees'
  );

  // 2. “Suspicious call, SMS or WhatsApp”
  assert.ok(appJs.includes('Suspicious call, SMS or WhatsApp'), 'Must have "Suspicious call, SMS or WhatsApp" category');
  assert.ok(appJs.includes('https://sancharsaathi.gov.in/sfc/'), 'Must link to https://sancharsaathi.gov.in/sfc/');

  // 3. “Suspicious website or other cybercrime”
  assert.ok(appJs.includes('Suspicious website or other cybercrime'), 'Must have "Suspicious website or other cybercrime" category');
  assert.ok(appJs.includes('https://cybercrime.gov.in/'), 'Must link to https://cybercrime.gov.in/');
  assert.ok(appJs.includes('Report Other Cyber Crime'), 'Must guide user to choose appropriate reporting option on portal');
});

test('Incident-summary draft and privacy constraints', () => {
  // Label requirement
  assert.ok(
    appJs.includes('ScamShield assessment—not official evidence of fraud.'),
    'Draft must be labeled "ScamShield assessment—not official evidence of fraud."'
  );

  // Privacy notice
  assert.ok(
    appJs.includes('Original messages, images, profile details, OTPs, passwords, or payment credentials are never automatically included.'),
    'Must clearly indicate sensitive credentials and original messages are excluded'
  );
  assert.ok(
    appJs.includes('ScamShield does not send scan data in external URLs or submit reports automatically.'),
    'Must indicate no data in external URLs and no automated submission'
  );

  // Structure contains required fields
  assert.ok(appJs.includes('Scan Date:'), 'Draft includes Scan Date');
  assert.ok(appJs.includes('Scan Type:'), 'Draft includes Scan Type');
  assert.ok(appJs.includes('Warning Signs:'), 'Draft includes Warning Signs');
  assert.ok(appJs.includes('User-Entered Incident Details:'), 'Draft includes User-Entered Incident Details');
});

test('Simulated DOM: getReportScamPanel handles scores, links, privacy, and copy', async () => {
  // Create minimal mock DOM environment to run getReportScamPanel directly
  const elementsCreated = [];
  function mockElement(tag, text, className) {
    const el = {
      tagName: tag.toUpperCase(),
      textContent: text || '',
      className: className || '',
      children: [],
      attributes: {},
      style: {},
      value: text || '',
      append(...children) {
        this.children.push(...children);
      },
      setAttribute(k, v) {
        this.attributes[k] = v;
      }
    };
    elementsCreated.push(el);
    return el;
  }

  // Extract getReportScamPanel function body and test with mockElement
  const startMarker = 'function getReportScamPanel(scanResult) {';
  const startIndex = appJs.indexOf(startMarker);
  assert.ok(startIndex !== -1, 'getReportScamPanel should exist in app.js');
  const endIndex = appJs.indexOf('if ($(\'btn-open-edit-profile\'))', startIndex);
  assert.ok(endIndex !== -1, 'end marker should exist in app.js');
  const slice = appJs.slice(startIndex + startMarker.length, endIndex);
  const fnBody = slice.slice(0, slice.lastIndexOf('}'));

  const testPanelFn = new Function('element', 'scanResult', fnBody);

  // Test Case 1: Scan with High Risk and signals containing sensitive data
  const highRiskResult = {
    scanType: 'MESSAGE',
    riskScore: 5,
    riskLevel: 'HIGH_RISK',
    timestamp: '2026-10-14T12:00:00.000Z',
    inputPreview: 'Confidential OTP 948201 for bank login',
    signals: [
      {
        code: 'CREDENTIAL_DISCLOSURE_REQUEST',
        title: 'Sensitive credential request',
        evidence: 'Confidential OTP 948201', // Should NEVER appear in draft
        severity: 'CRITICAL'
      },
      {
        code: 'URGENCY_TIME_PRESSURE',
        title: 'Time pressure',
        evidence: 'immediately within 5 minutes', // Should NEVER appear in draft
        severity: 'WARNING'
      }
    ]
  };

  const panel = testPanelFn(mockElement, highRiskResult);
  assert.ok(panel, 'Panel element should be created');

  // Verify external links in panel
  const links = elementsCreated.filter(e => e.tagName === 'A');
  const hrefs = links.map(l => l.attributes.href || l.href);
  assert.ok(hrefs.includes('tel:1930'), 'Must contain tel:1930');
  assert.ok(hrefs.includes('https://cybercrime.gov.in/'), 'Must contain https://cybercrime.gov.in/');
  assert.ok(hrefs.includes('https://sancharsaathi.gov.in/sfc/'), 'Must contain https://sancharsaathi.gov.in/sfc/');

  // Verify no URLs contain query parameters or leaked scan data
  for (const h of hrefs) {
    assert.ok(!h.includes('?'), `URL ${h} must not contain query parameters`);
    assert.ok(!h.includes('OTP'), `URL ${h} must not contain sensitive scan data`);
    assert.ok(!h.includes('948201'), `URL ${h} must not contain sensitive scan data`);
  }

  // Find draft textarea and verify privacy
  const textareas = elementsCreated.filter(e => e.tagName === 'TEXTAREA');
  const draftArea = textareas.find(t => t.className.includes('report-draft-textarea'));
  assert.ok(draftArea, 'Draft textarea must exist');

  const draftText = draftArea.value;
  assert.ok(draftText.includes('ScamShield assessment—not official evidence of fraud.'), 'Draft header present');
  assert.ok(draftText.includes('Scan Type: MESSAGE'), 'Scan type is present');
  assert.ok(draftText.includes('Warning Signs: Sensitive credential request, Time pressure'), 'Abstract warning signs present');

  // CRITICAL PRIVACY CHECKS: evidence substrings and OTPs must NOT be in draft
  assert.ok(!draftText.includes('948201'), 'Draft must NOT leak OTP or credentials');
  assert.ok(!draftText.includes('Confidential OTP'), 'Draft must NOT leak original message substrings');
  assert.ok(!draftText.includes('immediately within 5 minutes'), 'Draft must NOT leak evidence substrings');

  // Test Case 2: UNABLE score
  const unableResult = {
    scanType: 'IMAGE',
    riskScore: null,
    riskLevel: 'UNABLE',
    timestamp: '2026-10-14T13:00:00.000Z',
    signals: []
  };

  const unablePanel = testPanelFn(mockElement, unableResult);
  const unableDraftArea = elementsCreated.filter(e => e.className && e.className.includes('report-draft-textarea')).pop();
  assert.ok(unableDraftArea.value.includes('Scan Type: IMAGE'), 'Unable result preserves scan type');
  assert.ok(unableDraftArea.value.includes('Unable to assess'), 'Unable result clearly noted in draft');

  // Test Case 3: No scan attached (Safety Hub open)
  const noScanPanel = testPanelFn(mockElement, null);
  const noScanDraftArea = elementsCreated.filter(e => e.className && e.className.includes('report-draft-textarea')).pop();
  assert.ok(noScanDraftArea.value.includes('No scan attached'), 'Notes no scan attached when opened from Safety Hub');
});

test('Reporting panel CSS classes exist in style.css', () => {
  const requiredSelectors = [
    '.official-report-card',
    '.official-report-badge',
    '.report-trigger-btn',
    '.report-scam-panel',
    '.official-reporting-banner',
    '.report-gov-badge',
    '.report-option-card',
    '.financial-card',
    '.report-call-btn',
    '.report-link-btn',
    '.report-draft-section',
    '.report-draft-badge',
    '.report-draft-textarea',
    '.report-copy-btn',
    '.btn-report-scam'
  ];

  for (const sel of requiredSelectors) {
    assert.ok(styleCss.includes(sel), `style.css must contain ${sel}`);
  }
});
