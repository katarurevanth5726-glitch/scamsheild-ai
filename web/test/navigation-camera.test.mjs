import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

test('index.html structure: persistent bottom navigation is outside page sections and inside app-shell', () => {
  const html = fs.readFileSync('public/index.html', 'utf8');

  // Verify bottom-nav is not inside #profile
  const profileSectionMatch = html.match(/<section id="profile"[\s\S]*?<\/section>/);
  assert.ok(profileSectionMatch, 'Profile section must exist in index.html');
  assert.doesNotMatch(profileSectionMatch[0], /<nav class="bottom-nav"/, 'Bottom nav must NOT be nested inside #profile');

  // Verify bottom-nav is inside #app-shell
  const appShellMatch = html.match(/<div id="app-shell"[\s\S]*?<\/div> <!-- \/#app-shell -->/);
  assert.ok(appShellMatch, '#app-shell must exist in index.html');
  assert.match(appShellMatch[0], /<nav class="bottom-nav"/, 'Bottom nav must be placed within #app-shell');

  // Verify all 5 navigation tabs exist
  const navPages = ['home', 'scan', 'safety', 'history', 'profile'];
  for (const p of navPages) {
    assert.match(html, new RegExp(`data-page="${p}"`), `Nav tab for ${p} must exist`);
  }
});

test('index.html structure: scanner shortcuts and selector cards', () => {
  const html = fs.readFileSync('public/index.html', 'utf8');

  const types = ['URL', 'MESSAGE', 'IMAGE', 'QR_CODE', 'PAYMENT'];

  // Quick analyzer cards on Home
  for (const t of types) {
    assert.match(html, new RegExp(`data-target-type="${t}"`), `Home quick card for ${t} must exist`);
  }

  // Scanner selector cards in Scan Center
  for (const t of types) {
    assert.match(html, new RegExp(`data-type="${t}"`), `Scan Center selector card for ${t} must exist`);
  }

  // Back to Scan Center button
  assert.match(html, /id="btn-back-to-scan"/, 'Back to Scan Center button must exist');
});

test('index.html & app.js: camera elements and lifecycle attributes', () => {
  const html = fs.readFileSync('public/index.html', 'utf8');
  const js = fs.readFileSync('public/app.js', 'utf8');

  // Video element has required attributes
  const videoMatch = html.match(/<video id="camera-video"[^>]*>/);
  assert.ok(videoMatch, '<video id="camera-video"> must exist');
  assert.match(videoMatch[0], /playsinline/, 'video element must have playsinline');
  assert.match(videoMatch[0], /autoplay/, 'video element must have autoplay');
  assert.match(videoMatch[0], /muted/, 'video element must have muted');

  // Required camera buttons
  const cameraBtnIds = [
    'btn-take-photo',
    'btn-open-gallery',
    'btn-camera-capture',
    'btn-camera-cancel',
    'btn-camera-switch',
    'btn-retake',
    'remove-image'
  ];
  for (const id of cameraBtnIds) {
    assert.match(html, new RegExp(`id="${id}"`), `Camera button #${id} must exist in index.html`);
    assert.match(js, new RegExp(id), `Camera button #${id} must be handled in app.js`);
  }

  // Fallback native capture input
  assert.match(html, /id="camera-fallback-input"[^>]*capture="environment"/, 'Fallback input must have capture="environment"');
});

test('app.js: camera stream lifecycle handles dimensions, track release, and error handling', () => {
  const js = fs.readFileSync('public/app.js', 'utf8');

  // startCamera does not immediately call stopCamera while opening viewfinder
  const startCameraMatch = js.match(/async function startCamera\(\) \{([\s\S]*?)\n\}/);
  assert.ok(startCameraMatch, 'startCamera function must exist');
  assert.doesNotMatch(startCameraMatch[1], /\$\('camera-view'\)\.hidden = false;\s*stopCamera\(\);/, 'startCamera must not immediately re-hide camera-view by calling stopCamera()');

  // capturePhoto checks video dimensions before capturing
  const capturePhotoMatch = js.match(/function capturePhoto\(\) \{([\s\S]*?)\n\}/);
  assert.ok(capturePhotoMatch, 'capturePhoto function must exist');
  assert.match(capturePhotoMatch[1], /video\.videoWidth/, 'capturePhoto must check videoWidth');
  assert.match(capturePhotoMatch[1], /video\.videoHeight/, 'capturePhoto must check videoHeight');
  assert.match(capturePhotoMatch[1], /toDataURL\('image\/jpeg'/, 'capturePhoto must create image/jpeg');

  // switchCamera releases tracks
  const switchCameraMatch = js.match(/async function switchCamera\(\) \{([\s\S]*?)\n\}/);
  assert.ok(switchCameraMatch, 'switchCamera function must exist');
  assert.match(switchCameraMatch[1], /track\.stop\(\)/, 'switchCamera must stop existing stream tracks');

  // Insecure context detection
  assert.match(js, /isLiveCameraSupported/, 'isLiveCameraSupported must exist');
  assert.match(js, /isSecureContext/, 'isLiveCameraSupported must check isSecureContext');

  // Backgrounding / visibilitychange stops tracks
  assert.match(js, /visibilitychange/, 'app must handle visibilitychange');
  assert.match(js, /beforeunload/, 'app must handle beforeunload');
});

test('app.js: unified hash navigation and route restoration', () => {
  const js = fs.readFileSync('public/app.js', 'utf8');

  // Router constants
  assert.match(js, /VALID_PAGES\s*=\s*\['welcome',\s*'home',\s*'scan',\s*'safety',\s*'history',\s*'profile'\]/);
  assert.match(js, /VALID_TYPES\s*=\s*\['URL',\s*'MESSAGE',\s*'IMAGE',\s*'QR_CODE',\s*'PAYMENT'\]/);

  // navigateTo helper
  assert.match(js, /function navigateTo\(targetRoute\)/);

  // Hashchange listener
  assert.match(js, /window\.addEventListener\('hashchange',\s*navigateFromHash\)/);

  // Browser refresh restoration on startup
  assert.match(js, /navigateFromHash\(\);/);
});
