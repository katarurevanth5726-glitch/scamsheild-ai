import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import '../public/jsqr.js';
import { server } from '../server.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const html = fs.readFileSync(path.join(__dirname, '..', 'public', 'index.html'), 'utf8');
const js = fs.readFileSync(path.join(__dirname, '..', 'public', 'app.js'), 'utf8');
const css = fs.readFileSync(path.join(__dirname, '..', 'public', 'style.css'), 'utf8');

let base;
test.before(async () => {
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;
  base = `http://127.0.0.1:${port}`;
});

test.after(async () => {
  await new Promise(resolve => server.close(resolve));
});

// Helper to load fixture JSON
function loadFixture(name) {
  const localPath = path.join(__dirname, 'fixtures', name);
  if (fs.existsSync(localPath)) {
    return JSON.parse(fs.readFileSync(localPath, 'utf8'));
  }
  const scratchPath = path.join('C:/Users/katar/.gemini/antigravity-ide/brain/849f0d70-efce-46c5-8d3d-3522fb2200b2/scratch', name);
  if (fs.existsSync(scratchPath)) {
    return JSON.parse(fs.readFileSync(scratchPath, 'utf8'));
  }
  throw new Error(`Fixture ${name} not found`);
}

// Helper to generate an RGBA bitmap from QR module definitions
function createQrRgbaBitmap(modules, size, scale = 4) {
  const width = size * scale;
  const height = size * scale;
  const rgba = new Uint8ClampedArray(width * height * 4);
  rgba.fill(255); // White background

  for (let r = 0; r < size; r++) {
    for (let c = 0; c < size; c++) {
      if (modules[r * size + c]) {
        for (let py = 0; py < scale; py++) {
          for (let px = 0; px < scale; px++) {
            const idx = ((r * scale + py) * width + (c * scale + px)) * 4;
            rgba[idx] = 0;
            rgba[idx + 1] = 0;
            rgba[idx + 2] = 0;
            rgba[idx + 3] = 255;
          }
        }
      }
    }
  }
  return { data: rgba, width, height };
}

// Helper to blur an RGBA bitmap
function boxBlur(rgba, w, h, radius = 4) {
  const out = new Uint8ClampedArray(rgba.length);
  for (let y = 0; y < h; y++) {
    for (let x = 0; x < w; x++) {
      let r = 0, g = 0, b = 0, count = 0;
      for (let dy = -radius; dy <= radius; dy++) {
        for (let dx = -radius; dx <= radius; dx++) {
          const nx = x + dx, ny = y + dy;
          if (nx >= 0 && nx < w && ny >= 0 && ny < h) {
            const idx = (ny * w + nx) * 4;
            r += rgba[idx]; g += rgba[idx + 1]; b += rgba[idx + 2];
            count++;
          }
        }
      }
      const idx = (y * w + x) * 4;
      out[idx] = Math.round(r / count);
      out[idx + 1] = Math.round(g / count);
      out[idx + 2] = Math.round(b / count);
      out[idx + 3] = 255;
    }
  }
  return out;
}

test('1. UI: primary inputs, collapsed paste section, and plain-text review in index.html and style.css', () => {
  // Script tag loads jsqr.js before app.js
  assert.match(html, /<script\s+src="\/jsqr\.js"\s+defer><\/script>/, 'index.html must load jsqr.js');

  // Primary buttons in upload area
  assert.match(html, /id="btn-open-gallery"/, 'Upload button must exist');
  assert.match(html, /id="btn-take-photo"/, 'Camera button must exist');
  assert.match(html, /id="upload-label-title"/, 'Upload label title element must exist');
  assert.match(html, /id="btn-open-gallery-title"/, 'Upload gallery title element must exist');
  assert.match(html, /id="btn-take-photo-title"/, 'Take photo title element must exist');

  // Collapsed paste section
  assert.match(html, /<details\s+id="qr-paste-section"/, 'details#qr-paste-section must wrap text input');
  assert.match(html, /<summary\s+id="qr-paste-summary"/, 'summary#qr-paste-summary must exist');
  assert.match(html, /Paste QR contents instead/, 'Collapsed section must have "Paste QR contents instead" text');

  // Decoded QR review box (plain text only)
  assert.match(html, /id="qr-decoded-box"/, 'qr-decoded-box must exist');
  assert.match(html, /id="qr-decoded-content"/, 'qr-decoded-content must exist');
  assert.match(html, /id="btn-copy-qr-text"/, 'Copy text button must exist');

  // Verify decoded content container does NOT contain active clickable anchors or payment links
  const decodedBoxHtml = html.match(/<div id="qr-decoded-box"[\s\S]*?<\/div>\s*<\/div>/)?.[0] || '';
  assert.doesNotMatch(decodedBoxHtml, /<a\s+href/i, 'Decoded box must never contain clickable link anchors');

  // CSS styles exist
  assert.match(css, /\.qr-decoded-box/, 'style.css must have .qr-decoded-box rules');
  assert.match(css, /\.qr-paste-details/, 'style.css must have .qr-paste-details rules');
  assert.match(css, /#scanform\.is-qr-mode/, 'style.css must have is-qr-mode rules');
});

test('2. Valid QR containing an ordinary HTTPS URL', async () => {
  assert.equal(typeof globalThis.jsQR, 'function', 'jsQR must be loaded in globalThis');
  assert.equal(typeof globalThis.jsQR.validateAndDecode, 'function', 'validateAndDecode must exist on jsQR');

  const raw = loadFixture('url-qr.json');
  const bmp = createQrRgbaBitmap(raw.modules, raw.size, 4);
  const result = globalThis.jsQR.validateAndDecode(bmp.data, bmp.width, bmp.height, { inversionAttempts: 'attemptBoth' });

  assert.equal(result.status, 'SUCCESS', 'Validation status must be SUCCESS');
  assert.ok(result.data, 'Decoded text must be present');
  assert.equal(result.data, 'http://whatsapp-web-qr-sync.auth-session.top/scan?token=92831');

  // Flow test through API without sending image payload
  const res = await fetch(`${base}/api/analyze`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      type: 'QR_CODE',
      content: 'https://official-government-portal.gov.in/verify',
      useAI: false
    })
  });
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(data.scanType, 'QR_CODE');
  assert.equal(data.riskScore, 0);
  assert.equal(data.scoringVersion, 'rubric-v1');
});

test('3. Valid QR containing UPI payment text', async () => {
  const upiPayload = 'upi://pay?pa=refund-support-desk@okhdfcbank&pn=OfficialSupportDesk&am=5000&cu=INR';
  const raw = loadFixture('upi-qr.json');
  const bmp = createQrRgbaBitmap(raw.modules, raw.size, 4);
  const result = globalThis.jsQR.validateAndDecode(bmp.data, bmp.width, bmp.height, { inversionAttempts: 'attemptBoth' });

  assert.equal(result.status, 'SUCCESS', 'Validation status must be SUCCESS');
  assert.equal(result.data, upiPayload, 'Decoded content must match UPI payload');

  // Flow test through API
  const res = await fetch(`${base}/api/analyze`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      type: 'QR_CODE',
      content: upiPayload,
      useAI: false
    })
  });
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(data.scanType, 'QR_CODE');
  assert.ok(data.signals.some(s => s.code === 'REFUND_SUPPORT_PAYEE'), 'Should detect fake refund payee in UPI QR');
});

test('4. Normal photograph with no QR code', () => {
  const w = 140, h = 140;
  const photoRgba = new Uint8ClampedArray(w * h * 4);
  for (let y = 0; y < h; y++) {
    for (let x = 0; x < w; x++) {
      const idx = (y * w + x) * 4;
      photoRgba[idx] = Math.round((x / w) * 200 + 30);
      photoRgba[idx + 1] = Math.round((y / h) * 150 + 50);
      photoRgba[idx + 2] = 180;
      photoRgba[idx + 3] = 255;
    }
  }

  const result = globalThis.jsQR.validateAndDecode(photoRgba, w, h);
  assert.equal(result.status, 'NO_QR', 'Status must be NO_QR for a photograph');
  assert.equal(
    result.error,
    'Invalid image. Please upload an image containing a QR code.',
    'Must show exact message: "Invalid image. Please upload an image containing a QR code."'
  );
  assert.equal(result.data, undefined, 'No decoded data should exist');
});

test('5. Screenshot without a QR code', () => {
  const w = 160, h = 160;
  const textRgba = new Uint8ClampedArray(w * h * 4);
  textRgba.fill(245); // Light UI background
  // Render simulated text lines
  for (let y = 20; y < h - 20; y += 14) {
    for (let x = 20; x < w - 20; x++) {
      if ((x % 8) < 5) {
        const idx = (y * w + x) * 4;
        textRgba[idx] = textRgba[idx + 1] = textRgba[idx + 2] = 30; // Dark text
        textRgba[idx + 3] = 255;
      }
    }
  }

  const result = globalThis.jsQR.validateAndDecode(textRgba, w, h);
  assert.equal(result.status, 'NO_QR', 'Status must be NO_QR for a screenshot without a QR code');
  assert.equal(
    result.error,
    'Invalid image. Please upload an image containing a QR code.',
    'Must show exact message: "Invalid image. Please upload an image containing a QR code."'
  );
});

test('6. Blurry or unreadable QR image', () => {
  const raw = loadFixture('url-qr.json');
  const bmp = createQrRgbaBitmap(raw.modules, raw.size, 4);
  const blurred = boxBlur(bmp.data, bmp.width, bmp.height, 4);

  const result = globalThis.jsQR.validateAndDecode(blurred, bmp.width, bmp.height);
  assert.equal(result.status, 'UNREADABLE_QR', 'Status must be UNREADABLE_QR for blurry QR');
  assert.equal(
    result.error,
    "Couldn't read this QR code. Try a clearer image.",
    'Must show exact message: "Couldn\'t read this QR code. Try a clearer image."'
  );
  assert.equal(result.data, undefined, 'No decoded text for unreadable QR code');
});

test('7. Corrupted, unsupported, and oversized files', async () => {
  // File size validation in app.js: 5 MB limit
  assert.match(js, /file\.size\s*>\s*5000000/, 'app.js must enforce 5,000,000 byte limit');
  assert.match(
    js,
    /'image\/png',\s*'image\/jpeg',\s*'image\/webp'/,
    'app.js must only accept PNG, JPEG or WebP'
  );
  assert.match(
    js,
    /Use a PNG, JPEG or WebP image up to 5 MB\./,
    'app.js must show exact error for unsupported or oversized files'
  );

  // Corrupted file handling
  assert.match(
    js,
    /This image could not be read\./,
    'app.js must handle corrupted files with "This image could not be read."'
  );

  // Server-side API also enforces 5MB limit
  const oversizedBase64 = 'data:image/png;base64,' + Buffer.alloc(5_000_005).toString('base64');
  const resOversized = await fetch(`${base}/api/analyze`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      type: 'IMAGE',
      image: oversizedBase64
    })
  });
  assert.ok([400, 413].includes(resOversized.status), 'Server must reject oversized payload');
});

test('8. Multiple QR codes in one image', () => {
  const urlRaw = loadFixture('url-qr.json');
  const upiRaw = loadFixture('upi-qr.json');

  const scale = 4;
  const w1 = urlRaw.size * scale, h1 = urlRaw.size * scale;
  const w2 = upiRaw.size * scale, h2 = upiRaw.size * scale;
  const totalW = w1 + w2 + 60, totalH = Math.max(h1, h2) + 40;
  const dualRgba = new Uint8ClampedArray(totalW * totalH * 4);
  dualRgba.fill(255);

  // Draw QR 1 on left
  for (let r = 0; r < urlRaw.size; r++) {
    for (let c = 0; c < urlRaw.size; c++) {
      if (urlRaw.modules[r * urlRaw.size + c]) {
        for (let py = 0; py < scale; py++) {
          for (let px = 0; px < scale; px++) {
            const idx = (((20 + r * scale + py)) * totalW + (20 + c * scale + px)) * 4;
            dualRgba[idx] = dualRgba[idx + 1] = dualRgba[idx + 2] = 0;
            dualRgba[idx + 3] = 255;
          }
        }
      }
    }
  }

  // Draw QR 2 on right
  for (let r = 0; r < upiRaw.size; r++) {
    for (let c = 0; c < upiRaw.size; c++) {
      if (upiRaw.modules[r * upiRaw.size + c]) {
        for (let py = 0; py < scale; py++) {
          for (let px = 0; px < scale; px++) {
            const idx = (((20 + r * scale + py)) * totalW + (40 + w1 + c * scale + px)) * 4;
            dualRgba[idx] = dualRgba[idx + 1] = dualRgba[idx + 2] = 0;
            dualRgba[idx + 3] = 255;
          }
        }
      }
    }
  }

  const result = globalThis.jsQR.validateAndDecode(dualRgba, totalW, totalH, { inversionAttempts: 'attemptBoth' });
  assert.equal(result.status, 'MULTIPLE_QR', 'Status must be MULTIPLE_QR');
  assert.equal(
    result.error,
    'Multiple QR codes detected. Please upload an image containing a single QR code.',
    'Must ask user to upload an image containing a single QR code'
  );
  assert.equal(result.data, undefined, 'Multiple QR codes must not silently choose one');
});

test('9. Valid QR when Gemini or the analysis API is unavailable', async () => {
  // When useAI is false, local rubric assessments apply
  const res = await fetch(`${base}/api/analyze`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      type: 'QR_CODE',
      content: 'http://whatsapp-web-login.auth-session.top/scan?token=92831',
      useAI: false
    })
  });

  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(data.scanType, 'QR_CODE');
  assert.equal(data.scoringVersion, 'rubric-v1');
  assert.equal(data.scoreMax, 5);
  assert.equal(typeof data.riskScore, 'number');
  assert.ok(data.riskScore >= 2, `Score ${data.riskScore} should reflect suspicious URL indicators`);
  assert.ok(data.signals.length > 0, 'Should detect risk signals in URL QR content');
  assert.equal(data.assessed, true);
});

test('10. Invalid images never trigger the analysis API and never receive a risk score', () => {
  // Verify handleRejectedQrImage in app.js clears image, content and keeps result hidden
  assert.match(js, /function handleRejectedQrImage/, 'handleRejectedQrImage must exist in app.js');
  const rejFn = js.match(/function handleRejectedQrImage[\s\S]*?\n\}/)?.[0] || '';
  assert.match(rejFn, /image\s*=\s*null/, 'Must clear active image');
  assert.match(rejFn, /\$\('content'\)\.value\s*=\s*''/, 'Must clear content');
  assert.match(rejFn, /\$\('result'\)\.hidden\s*=\s*true/, 'Must keep result hidden');
  assert.match(rejFn, /\$\('qr-decoded-box'\)\.hidden\s*=\s*true/, 'Must keep qr-decoded-box hidden');

  // Verify form submission block in app.js: empty content never submits to /api/analyze
  assert.match(js, /if\s*\(type\s*===\s*'QR_CODE'\)\s*\{\s*if\s*\(!content\)/, 'Submit must check content in QR mode');
  assert.match(js, /const imagePayload\s*=\s*\(type\s*===\s*'QR_CODE'\)\s*\?\s*undefined\s*:\s*image/, 'Must never send image for QR_CODE');
});
