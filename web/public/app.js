const $ = id => document.getElementById(id);
const on = (idOrEl, event, handler) => {
  const el = typeof idOrEl === 'string' ? $(idOrEl) : idOrEl;
  if (el) el.addEventListener(event, handler);
};
const read = (key, fallback) => { try { return JSON.parse(localStorage.getItem(key)) ?? fallback; } catch { return fallback; } };
const write = (key, value) => { try { localStorage.setItem(key, JSON.stringify(value)); return true; } catch { return false; } };

let prefs = read('ss-preferences', {
  name: '',
  email: '',
  history: true,
  language: 'English',
  theme: 'dark',
  welcomeSeen: false,
  aiConsentDefault: true
});

let realHistory = read('ss-history', []);
if (!Array.isArray(realHistory)) realHistory = [];

let isDemoMode = false;
let demoHistory = [
  {
    id: 'demo-1',
    scanType: 'MESSAGE',
    assessed: true,
    riskScore: 85,
    riskLevel: 'HIGH_RISK',
    inputPreview: 'Urgent! Your electricity bill is unpaid. Power disconnected tonight at 9:30 PM. Call 9876543210 immediately.',
    analysisEngine: 'Gemini AI',
    timestamp: new Date(Date.now() - 1800000).toISOString(),
    explanation: 'High-pressure utility disconnection threat with unsolicited phone number observed. Demands urgent action before independent verification.',
    signals: [
      { title: 'Artificial urgency', description: 'Urgent demand for instant action before power shutoff.', severity: 'CRITICAL' },
      { title: 'Personal mobile contact', description: 'Utility provider notices never direct to personal mobile numbers.', severity: 'CRITICAL' }
    ],
    recommendations: [
      'Never call phone numbers sent via unsolicited SMS.',
      'Check your bill status exclusively on your official power company portal.'
    ]
  },
  {
    id: 'demo-2',
    scanType: 'URL',
    assessed: true,
    riskScore: 65,
    riskLevel: 'SUSPICIOUS',
    inputPreview: 'http://192.0.2.1/bank-update/login',
    analysisEngine: 'Local rule assessment',
    timestamp: new Date(Date.now() - 43200000).toISOString(),
    explanation: 'The link uses a numeric IP address rather than a verified registered domain name, transmitted over unencrypted HTTP.',
    signals: [
      { title: 'IP address host', description: 'Numeric IP host can obscure ownership and identity.', severity: 'WARNING' },
      { title: 'Unencrypted HTTP', description: 'Traffic is exposed in transit.', severity: 'WARNING' }
    ],
    recommendations: [
      'Do not enter credentials or passwords.',
      'Open the official bank app or website directly.'
    ]
  },
  {
    id: 'demo-3',
    scanType: 'PAYMENT',
    assessed: true,
    riskScore: 0,
    riskLevel: 'LOW',
    inputPreview: 'merchant.store@icici',
    analysisEngine: 'Local rule assessment',
    timestamp: new Date(Date.now() - 129600000).toISOString(),
    explanation: 'Standard merchant UPI format observed with no suspicious keywords.',
    signals: [
      { title: 'Payment identity unverified', description: 'A valid format alone does not guarantee payee identity.', severity: 'INFO' }
    ],
    recommendations: [
      'Confirm the verified recipient name in your payment app before authorizing.'
    ]
  }
];

function getActiveHistory() {
  return isDemoMode ? demoHistory : realHistory;
}

// Theme Engine
function applyTheme(themeChoice) {
  prefs.theme = themeChoice || 'dark';
  let isLight = false;
  if (prefs.theme === 'light') {
    isLight = true;
  } else if (prefs.theme === 'system') {
    isLight = window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches;
  }
  document.body.classList.toggle('light', isLight);
  if ($('current-theme-label')) {
    const labels = { dark: 'Dark Theme (Default)', light: 'Light Theme', system: 'System Preference' };
    $('current-theme-label').textContent = labels[prefs.theme] || 'Dark Theme';
  }
}

if (window.matchMedia) {
  window.matchMedia('(prefers-color-scheme: light)').addEventListener('change', () => {
    if (prefs.theme === 'system') applyTheme('system');
  });
}
applyTheme(prefs.theme || 'dark');

// Language definitions
const languages = ['English', 'Telugu', 'Hindi', 'Tamil', 'Kannada', 'Malayalam', 'Bengali', 'Marathi', 'Gujarati', 'Punjabi', 'Urdu', 'Odia', 'Assamese', 'Nepali', 'Spanish', 'French', 'German', 'Portuguese', 'Arabic', 'Japanese'];
for (const language of languages) {
  const o = document.createElement('option');
  o.textContent = language;
  o.value = language;
  if ($('language')) $('language').append(o);
}
if ($('language')) $('language').value = prefs.language || 'English';
if ($('name')) $('name').value = prefs.name || '';
if ($('save-history')) $('save-history').checked = prefs.history !== false;

// History Filters & Search State
let historySearchQuery = '';
let historyTypeFilter = 'ALL';
let historyRiskFilter = 'ALL';

function getFilteredHistory() {
  let list = getActiveHistory();
  if (historyTypeFilter !== 'ALL') {
    list = list.filter(item => item.scanType === historyTypeFilter);
  }
  if (historyRiskFilter !== 'ALL') {
    list = list.filter(item => item.riskLevel === historyRiskFilter);
  }
  if (historySearchQuery.trim()) {
    const q = historySearchQuery.trim().toLowerCase();
    list = list.filter(item => {
      const preview = (item.inputPreview || '').toLowerCase();
      const explanation = (item.explanation || '').toLowerCase();
      const typeStr = (item.scanType || '').toLowerCase();
      const signals = (item.signals || []).map(s => `${s.title} ${s.description}`).join(' ').toLowerCase();
      return preview.includes(q) || explanation.includes(q) || typeStr.includes(q) || signals.includes(q);
    });
  }
  return list;
}

// Stats & Profile Summaries
function updateAllStats() {
  const h = getActiveHistory();
  const total = h.length;
  const low = h.filter(x => x.riskLevel === 'LOW').length;
  const suspicious = h.filter(x => x.riskLevel === 'SUSPICIOUS').length;
  const high = h.filter(x => x.riskLevel === 'HIGH_RISK').length;

  // Home Stats
  if ($('stat-total')) $('stat-total').textContent = total;
  if ($('stat-low')) $('stat-low').textContent = low;
  if ($('stat-suspicious')) $('stat-suspicious').textContent = suspicious;
  if ($('stat-high')) $('stat-high').textContent = high;

  // Profile Activity Grid
  if ($('profile-stat-total')) $('profile-stat-total').textContent = total;
  if ($('profile-stat-low')) $('profile-stat-low').textContent = low;
  if ($('profile-stat-suspicious')) $('profile-stat-suspicious').textContent = suspicious;
  if ($('profile-stat-high')) $('profile-stat-high').textContent = high;

  // Security Summary (Seventh Screenshot)
  if ($('sec-total-scans')) $('sec-total-scans').textContent = total;
  if ($('sec-high-scans')) $('sec-high-scans').textContent = high;

  // Exclude 'Unable to assess' results from average score
  const scoredScans = h.filter(x => typeof x.riskScore === 'number' && x.riskScore !== null);
  const avgScore = scoredScans.length ? Math.round(scoredScans.reduce((a, b) => a + b.riskScore, 0) / scoredScans.length) : null;
  if ($('sec-avg-score')) $('sec-avg-score').textContent = avgScore !== null ? `${avgScore}/100` : '—';

  if ($('sec-last-date')) {
    if (h.length > 0 && h[0].timestamp) {
      $('sec-last-date').textContent = new Date(h[0].timestamp).toLocaleDateString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
    } else {
      $('sec-last-date').textContent = 'No scans yet';
    }
  }

  // Profile User Card (Sixth Screenshot)
  const displayName = prefs.name?.trim() || 'Local User';
  if ($('profile-display-name')) $('profile-display-name').textContent = displayName;

  // Initials
  if ($('profile-avatar-initials')) {
    const parts = displayName.split(' ').filter(Boolean);
    const initials = parts.length > 1 ? (parts[0][0] + parts[1][0]).toUpperCase() : displayName.slice(0, 2).toUpperCase();
    $('profile-avatar-initials').textContent = initials || 'U';
  }

  // Email badge only if supplied
  if ($('profile-email-badge')) {
    if (prefs.email?.trim()) {
      $('profile-email-badge').textContent = prefs.email.trim();
      $('profile-email-badge').className = 'profile-local-tag has-email';
    } else {
      $('profile-email-badge').textContent = 'Device-Local Profile';
      $('profile-email-badge').className = 'profile-local-tag';
    }
  }

  if ($('current-language-label')) {
    $('current-language-label').textContent = `${prefs.language || 'English'} (Gemini AI translation)`;
  }

  renderProfileRecentList();
}

// Profile Recent Activity List (Top 3 items)
function renderProfileRecentList() {
  const container = $('profile-recent-list');
  if (!container) return;
  container.replaceChildren();
  const h = getActiveHistory().slice(0, 3);
  if (!h.length) {
    container.append(element('div', 'No recent scan activity recorded on this browser.', 'empty-history-box'));
    return;
  }
  for (const r of h) {
    const row = element('button', undefined, 'recent-item-btn');
    row.type = 'button';
    const left = element('div', undefined, 'recent-item-left');
    left.append(
      element('strong', `${r.scanType ? r.scanType.replace('_', ' ') : 'SCAN'} · ${r.inputPreview || 'Scan Content'}`, 'recent-item-title'),
      element('span', `${new Date(r.timestamp).toLocaleDateString()} · ${r.analysisEngine || 'Engine'}`, 'recent-item-date')
    );
    const scoreClass = r.riskLevel === 'HIGH_RISK' ? 'high' : r.riskLevel === 'SUSPICIOUS' ? 'suspicious' : '';
    const scoreBadge = element('span', r.riskScore === null ? '—' : `${r.riskScore}/100`, `recent-item-score ${scoreClass}`);
    row.append(left, scoreBadge);
    row.onclick = () => {
      openScanner(r.scanType || 'URL');
      showResult(r);
    };
    container.append(row);
  }
}

// Camera Lifecycle Management
let type = 'URL', image = null, imageSource = null, busy = false, installPrompt = null;
let currentStream = null, currentFacingMode = 'environment', availableVideoDevices = [], currentDeviceIndex = 0;

function stopCamera() {
  if (currentStream) {
    currentStream.getTracks().forEach(track => { try { track.stop(); } catch { } });
    currentStream = null;
  }
  const video = $('camera-video');
  if (video) video.srcObject = null;
  if ($('camera-view')) $('camera-view').hidden = true;
}

function isLiveCameraSupported() {
  const isSecure = window.isSecureContext || ['localhost', '127.0.0.1'].includes(location.hostname) || location.protocol === 'https:';
  return isSecure && !!(navigator.mediaDevices && typeof navigator.mediaDevices.getUserMedia === 'function');
}

function showCameraError(msg, allowFallback = true) {
  $('camera-alert-msg').textContent = msg;
  $('camera-alert').hidden = false;
  $('camera-alert-fallback').hidden = !allowFallback;
}

async function updateCameraDevices() {
  if (!navigator.mediaDevices?.enumerateDevices) return;
  try {
    const devices = await navigator.mediaDevices.enumerateDevices();
    availableVideoDevices = devices.filter(d => d.kind === 'videoinput');
    const switchBtn = $('btn-camera-switch');
    if (switchBtn) {
      const hasFacingMode = 'facingMode' in (navigator.mediaDevices.getSupportedConstraints?.() || {});
      switchBtn.hidden = availableVideoDevices.length < 2 && !hasFacingMode;
    }
  } catch { }
}

async function startCamera() {
  clearImage();
  $('camera-alert').hidden = true;
  $('camera-alert-fallback').hidden = true;
  $('error').textContent = '';

  if (!isLiveCameraSupported()) {
    showCameraError('Live camera requires HTTPS or localhost. You can use the native phone camera picker below.', true);
    return;
  }

  $('image-source-options').hidden = true;
  $('preview-container').hidden = true;
  $('camera-view').hidden = false;
  $('btn-camera-capture').disabled = true;

  stopCamera();

  try {
    let constraints = {
      video: {
        facingMode: { ideal: currentFacingMode },
        width: { ideal: 1920 },
        height: { ideal: 1080 }
      },
      audio: false
    };
    if (availableVideoDevices.length > 1 && availableVideoDevices[currentDeviceIndex]?.deviceId) {
      constraints.video.deviceId = { exact: availableVideoDevices[currentDeviceIndex].deviceId };
    }

    let stream;
    try {
      stream = await navigator.mediaDevices.getUserMedia(constraints);
    } catch {
      stream = await navigator.mediaDevices.getUserMedia({ video: true, audio: false });
    }

    currentStream = stream;
    const video = $('camera-video');
    video.srcObject = stream;
    await video.play();
    $('btn-camera-capture').disabled = false;
    await updateCameraDevices();
  } catch (err) {
    stopCamera();
    $('camera-view').hidden = true;
    $('image-source-options').hidden = false;

    let msg = 'Could not access camera.';
    let allowFallback = true;
    if (err.name === 'NotAllowedError' || err.name === 'PermissionDeniedError') {
      msg = 'Camera permission was denied. Please allow camera access in your browser settings to take a photo.';
    } else if (err.name === 'NotFoundError' || err.name === 'DevicesNotFoundError') {
      msg = 'No camera was found on this device. You can upload an image from your gallery instead.';
      allowFallback = false;
    } else if (err.name === 'NotReadableError' || err.name === 'TrackStartError') {
      msg = 'The camera is currently in use by another application or cannot be accessed. Please close other camera apps and try again.';
    } else if (err.name === 'OverconstrainedError') {
      msg = 'The requested camera settings are not supported on this device.';
    } else {
      msg = `Camera error: ${err.message || 'Unable to start camera stream'}.`;
    }
    showCameraError(msg, allowFallback);
  }
}

async function switchCamera() {
  if (availableVideoDevices.length > 1) {
    currentDeviceIndex = (currentDeviceIndex + 1) % availableVideoDevices.length;
  }
  currentFacingMode = (currentFacingMode === 'environment' ? 'user' : 'environment');
  await startCamera();
}

function capturePhoto() {
  const video = $('camera-video');
  if (!video || !video.videoWidth || !video.videoHeight) return;
  const canvas = document.createElement('canvas');
  let w = video.videoWidth, h = video.videoHeight;
  const maxDim = 1920;
  if (w > maxDim || h > maxDim) {
    if (w > h) { h = Math.round((h * maxDim) / w); w = maxDim; }
    else { w = Math.round((w * maxDim) / h); h = maxDim; }
  }
  canvas.width = w; canvas.height = h;
  const ctx = canvas.getContext('2d');
  ctx.drawImage(video, 0, 0, w, h);
  const dataUrl = canvas.toDataURL('image/jpeg', 0.88);
  stopCamera();
  setImage(dataUrl, 'camera');
}

function setImage(dataUrl, source = 'gallery') {
  image = dataUrl;
  imageSource = source;
  $('preview').src = dataUrl;
  $('preview-container').hidden = false;
  $('image-source-options').hidden = true;
  $('camera-view').hidden = true;
  $('camera-alert').hidden = true;
  $('error').textContent = '';
  $('preview-tag').textContent = source === 'camera' ? 'Captured photo ready' : 'Uploaded image ready';
}

function clearImage() {
  stopCamera();
  image = null;
  imageSource = null;
  $('image').value = '';
  if ($('gallery-input')) $('gallery-input').value = '';
  if ($('camera-fallback-input')) $('camera-fallback-input').value = '';
  $('preview').removeAttribute('src');
  $('preview-container').hidden = true;
  $('image-source-options').hidden = false;
  $('camera-alert').hidden = true;
}

async function handleFileInput(inputEl, sourceName) {
  const file = inputEl.files?.[0];
  if (!file) return;
  if (file.size > 5000000 || !['image/png', 'image/jpeg', 'image/webp'].includes(file.type)) {
    $('error').textContent = 'Use a PNG, JPEG or WebP image up to 5 MB.';
    return;
  }
  try {
    const bitmap = await createImageBitmap(file);
    bitmap.close();
    const dataUrl = await new Promise((resolve, reject) => {
      const r = new FileReader();
      r.onload = () => resolve(r.result);
      r.onerror = reject;
      r.readAsDataURL(file);
    });
    setImage(dataUrl, sourceName);
  } catch {
    $('error').textContent = 'This image could not be read.';
  }
}

// Camera & file input bindings
on('btn-take-photo', 'click', () => startCamera());
on('btn-open-gallery', 'click', () => $('gallery-input')?.click());
on('gallery-input', 'change', () => handleFileInput($('gallery-input'), 'gallery'));
on('image', 'change', () => handleFileInput($('image'), 'gallery'));
on('camera-fallback-input', 'change', () => handleFileInput($('camera-fallback-input'), 'camera'));
on('camera-alert-fallback', 'click', () => $('camera-fallback-input')?.click());
on('btn-camera-capture', 'click', () => capturePhoto());
on('btn-camera-cancel', 'click', () => { stopCamera(); if ($('image-source-options')) $('image-source-options').hidden = false; });
on('btn-camera-switch', 'click', () => switchCamera());
on('btn-retake', 'click', () => startCamera());
on('remove-image', 'click', () => clearImage());

// Navigation Controller
// Valid pages (top-level page IDs)
const VALID_PAGES = ['welcome', 'home', 'scan', 'safety', 'history', 'profile'];
// Valid scanner types for sub-routes
const VALID_TYPES = ['URL', 'MESSAGE', 'IMAGE', 'QR_CODE', 'PAYMENT'];

// Scanner title map for the detail view heading
const scannerTitles = {
  URL: 'URL \u0026 Link Analyzer',
  MESSAGE: 'SMS \u0026 Message Analyzer',
  IMAGE: 'Screenshot \u0026 Image Analyzer',
  QR_CODE: 'QR Code Scanner',
  PAYMENT: 'UPI \u0026 Payment Checker'
};

function page(id) {
  stopCamera();
  if (!VALID_PAGES.includes(id)) id = 'home';

  document.querySelectorAll('.page').forEach(el => el.hidden = el.id !== id);
  if ($('app-shell')) $('app-shell').hidden = (id === 'welcome');
  document.querySelectorAll('.nav-tab').forEach(el => el.classList.toggle('active', el.dataset.page === id));

  // When navigating to scan page directly (not via openScanner), show selector view
  if (id === 'scan') {
    if ($('scan-selector-view')) $('scan-selector-view').hidden = false;
    if ($('scan-detail-view')) $('scan-detail-view').hidden = true;
  }

  if (id === 'history') renderHistory();
  if (id === 'home' || id === 'profile') updateAllStats();

  // Only update hash if it doesn't already match (avoid pushing duplicate entries)
  const currentHash = location.hash.slice(1);
  if (currentHash !== id) {
    location.hash = id;
  }
  window.scrollTo({ top: 0, behavior: 'smooth' });
}

// Open a specific scanner — shows the detail view, hides the selector cards
function openScanner(scannerType, pushHistory = true) {
  if (!VALID_TYPES.includes(scannerType)) scannerType = 'URL';

  stopCamera();
  type = scannerType;

  // Make sure the scan section is visible
  document.querySelectorAll('.page').forEach(el => el.hidden = el.id !== 'scan');
  if ($('app-shell')) $('app-shell').hidden = false;
  document.querySelectorAll('.nav-tab').forEach(el => el.classList.toggle('active', el.dataset.page === 'scan'));

  // Switch sub-views
  if ($('scan-selector-view')) $('scan-selector-view').hidden = true;
  if ($('scan-detail-view')) $('scan-detail-view').hidden = false;

  // Update heading
  if ($('scanner-detail-title')) {
    $('scanner-detail-title').textContent = scannerTitles[scannerType] || scannerType;
  }

  // Configure the form for this scanner type (reuse existing selectType logic)
  _configureForm(scannerType);

  // Push/replace the hash sub-route  
  const newHash = `scan/${scannerType}`;
  if (pushHistory) {
    if (location.hash.slice(1) !== newHash) {
      location.hash = newHash;
    }
  }

  // Scroll to top and focus heading
  window.scrollTo({ top: 0, behavior: 'instant' });
  setTimeout(() => {
    if ($('scanner-detail-title')) {
      try { $('scanner-detail-title').focus(); } catch {}
    }
  }, 50);
}

// Return from scanner detail view to selector cards
function closeScannerView() {
  stopCamera();
  if ($('scan-selector-view')) $('scan-selector-view').hidden = false;
  if ($('scan-detail-view')) $('scan-detail-view').hidden = true;
  if ($('result')) $('result').hidden = true;
  if ($('error')) $('error').textContent = '';
  // Go back to #scan in history
  if (location.hash.slice(1).startsWith('scan/')) {
    location.hash = 'scan';
  }
  window.scrollTo({ top: 0, behavior: 'smooth' });
}

// Configure only the form fields (without toggling views)
function _configureForm(t) {
  if ($('content')) $('content').value = '';
  if ($('chars')) $('chars').textContent = '0 / 15,000';
  if ($('input-label') && meta[t]) $('input-label').textContent = meta[t][0];
  if ($('content') && meta[t]) $('content').placeholder = meta[t][1];
  if ($('upload-area')) $('upload-area').hidden = !['IMAGE', 'QR_CODE'].includes(t);
  if ($('qr-note')) $('qr-note').hidden = t !== 'QR_CODE';
  if ($('result')) $('result').hidden = true;
  if ($('error')) $('error').textContent = '';
  clearImage();
}

// Parse hash and navigate to correct page or scanner
function navigateFromHash() {
  const hash = location.hash.slice(1);
  if (!hash) {
    // No hash at all
    if (!prefs.welcomeSeen) {
      page('welcome');
    } else {
      page('home');
    }
    return;
  }
  if (hash.startsWith('scan/')) {
    const scannerType = hash.slice(5).toUpperCase();
    if (VALID_TYPES.includes(scannerType)) {
      openScanner(scannerType, false);
    } else {
      page('scan');
    }
  } else if (VALID_PAGES.includes(hash)) {
    page(hash);
  } else {
    page('home');
  }
}

document.querySelectorAll('.nav-tab').forEach(b => on(b, 'click', () => page(b.dataset.page)));
window.addEventListener('hashchange', navigateFromHash);

// Back-to-scan-center button
on('btn-back-to-scan', 'click', () => closeScannerView());

// Welcome & Demo Handlers
on('btn-welcome-start', 'click', () => {
  prefs.welcomeSeen = true;
  write('ss-preferences', prefs);
  page('home');
});

function startDemoMode() {
  isDemoMode = true;
  if ($('demo-banner')) $('demo-banner').hidden = false;
  page('home');
  updateAllStats();
}

function exitDemoMode() {
  isDemoMode = false;
  if ($('demo-banner')) $('demo-banner').hidden = true;
  updateAllStats();
  if (location.hash.slice(1) === 'history') renderHistory();
}

on('btn-welcome-demo', 'click', () => startDemoMode());
on('btn-exit-demo', 'click', () => exitDemoMode());
on('btn-hero-scan', 'click', () => page('scan'));
on('btn-header-profile', 'click', () => page('profile'));
on('btn-goto-history', 'click', () => page('history'));

// Quick Analyzer Cards on Home — open the scanner directly
document.querySelectorAll('[data-target-type]').forEach(btn => {
  on(btn, 'click', () => openScanner(btn.dataset.targetType));
});

// Scanner Selectors
const meta = {
  URL: ['Enter a website URL', 'https://example.com'],
  MESSAGE: ['Paste a message or SMS', 'Paste an SMS, WhatsApp or Telegram message here…'],
  IMAGE: ['Optional context or visible text', 'Describe the screenshot or paste its visible text…'],
  QR_CODE: ['Paste decoded QR contents', 'https://example.com or upi://pay?pa=merchant@bank'],
  PAYMENT: ['Enter a UPI address or payment URI', 'merchant@bank or upi://pay?pa=merchant@bank']
};

// Legacy selectType kept for history card compatibility
function selectType(t) {
  openScanner(t);
}

// Bind scanner card clicks to openScanner
document.querySelectorAll('#types [data-type]').forEach(b => on(b, 'click', () => openScanner(b.dataset.type)));
on('content', 'input', () => {
  if ($('chars') && $('content')) $('chars').textContent = `${$('content').value.length.toLocaleString()} / 15,000`;
});

on('sample', 'click', () => {
  const samples = {
    URL: 'http://192.0.2.1/verify-account',
    MESSAGE: 'Urgent! Your electricity bill is unpaid. Power disconnected tonight at 9:30 PM. Call 9876543210 immediately.',
    PAYMENT: 'refund.customercare@icici',
    QR_CODE: 'upi://pay?pa=refund.support@bank&am=500',
    IMAGE: 'Upload a screenshot or take a photo to examine visible scam indicators.'
  };
  if ($('content')) {
    $('content').value = samples[type] || '';
    if ($('chars')) $('chars').textContent = `${$('content').value.length.toLocaleString()} / 15,000`;
  }
});

function element(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (className) node.className = className;
  return node;
}

function showResult(r) {
  const box = $('result');
  box.replaceChildren();

  const head = element('div', undefined, 'result-header');
  const scoreBadge = element('div', r.riskScore === null ? '—' : `${r.riskScore}/100`, `score-pill ${r.riskLevel === 'HIGH_RISK' ? 'high' : r.riskLevel === 'SUSPICIOUS' ? 'suspicious' : ''}`);

  const titleMeta = element('div', undefined, 'result-title-meta');
  const labelMap = { LOW: 'LOW INDICATORS', SUSPICIOUS: 'SUSPICIOUS INDICATORS', HIGH_RISK: 'HIGH RISK DETECTED', UNABLE: 'UNABLE TO ASSESS' };
  titleMeta.append(
    element('div', labelMap[r.riskLevel] || 'ASSESSMENT', 'result-label'),
    element('p', r.analysisEngine || 'ScamShield Engine', 'engine-tag')
  );
  head.append(scoreBadge, titleMeta);
  box.append(head);

  box.append(element('p', r.explanation, 'result-explanation'));

  if (r.notice) {
    box.append(element('p', r.notice, 'result-notice'));
  }

  box.append(element('p', '0–29: Low indicators · 30–69: Suspicious · 70–100: High risk. Heuristic indicators, not guaranteed fraud probabilities.', 'result-disclaimer-note'));

  if (r.signals && r.signals.length > 0) {
    box.append(element('h3', 'Observed Risk Signals', 'signals-section-title'));
    for (const s of r.signals) {
      const card = element('div', undefined, 'signal-card');
      const sHead = element('div', undefined, 'signal-head');
      sHead.append(
        element('h4', s.title),
        element('span', s.severity || 'WARNING', `severity-pill ${s.severity || 'WARNING'}`)
      );
      card.append(sHead, element('p', s.description, 'signal-desc'));
      box.append(card);
    }
  }

  box.append(element('h3', 'Recommended Next Steps', 'next-steps-title'));
  const list = element('ul', undefined, 'recommendations-list');
  for (const rec of r.recommendations || ['Confirm request independently through official contacts.']) {
    list.append(element('li', rec));
  }
  box.append(list);

  const actions = element('div', undefined, 'result-actions');
  const download = element('button', 'Download Report', 'btn-secondary');
  download.type = 'button';
  download.onclick = () => downloadJSON(r, 'scamshield-report.json');
  actions.append(download);

  const speak = element('button', 'Read Aloud', 'btn-secondary');
  speak.type = 'button';
  speak.onclick = () => {
    if (!('speechSynthesis' in window)) return;
    speechSynthesis.cancel();
    const utterance = new SpeechSynthesisUtterance([r.explanation, ...(r.recommendations || [])].join('. '));
    const codes = { Telugu: 'te-IN', Hindi: 'hi-IN', Tamil: 'ta-IN', English: 'en-IN' };
    utterance.lang = codes[prefs.language] || 'en';
    speechSynthesis.speak(utterance);
  };
  actions.append(speak);
  box.append(actions);

  box.hidden = false;
  box.focus();
  box.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

const interactiveSelectors = '[data-type],#content,#image,#gallery-input,#camera-fallback-input,#remove-image,#btn-take-photo,#btn-open-gallery,#btn-retake,#sample,#ai,#voice,.scanner-card';

on('scanform', 'submit', async event => {
  event.preventDefault();
  if (busy) return;
  if ($('error')) $('error').textContent = '';
  const content = $('content') ? $('content').value.trim() : '';
  if (!content && !image) {
    if ($('error')) $('error').textContent = 'Add content or a photo to check.';
    return;
  }
  if (type === 'IMAGE' && !image) {
    if ($('error')) $('error').textContent = 'Upload an image or take a photo, or use the message scanner for text.';
    return;
  }

  busy = true;
  if ($('analyze')) {
    $('analyze').disabled = true;
    $('analyze').textContent = 'Reviewing indicators…';
  }
  document.querySelectorAll(interactiveSelectors).forEach(el => el.disabled = true);

  try {
    const useAI = $('ai') ? $('ai').checked : false;
    const res = await fetch('/api/analyze', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ type, content, image, useAI, language: prefs.language }),
      signal: AbortSignal.timeout(45000)
    });
    const r = await res.json();
    if (!res.ok) throw new Error(r.error || 'Unable to scan.');

    if (prefs.history !== false) {
      const saved = { ...r, inputPreview: image ? (imageSource === 'camera' ? 'Captured photo' : 'Uploaded image') : (content.slice(0, 160) || `${type} scan`) };
      if (isDemoMode) {
        demoHistory = [saved, ...demoHistory].slice(0, 50);
      } else {
        realHistory = [saved, ...realHistory].slice(0, 50);
        if (!write('ss-history', realHistory)) r.notice = (r.notice || '') + ' History could not be saved in this browser.';
      }
      updateAllStats();
    }
    showResult(r);
  } catch (e) {
    if ($('error')) {
      $('error').textContent = e.name === 'TimeoutError' ? 'Analysis timed out. Please try again.' : e.message === 'Failed to fetch' ? 'Cannot reach the server. Local history is still available.' : e.message;
    }
  } finally {
    busy = false;
    if ($('analyze')) {
      $('analyze').disabled = false;
      $('analyze').textContent = 'Check for scam indicators →';
    }
    document.querySelectorAll(interactiveSelectors).forEach(el => el.disabled = false);
    if (!SpeechAPI && $('voice')) $('voice').disabled = true;
  }
});

// HISTORY RENDERING & FILTERING (Fifth Screenshot)
function renderHistory() {
  const list = $('history-list');
  if (!list) return;
  list.replaceChildren();

  const allActive = getActiveHistory();
  if ($('history-count-badge')) {
    $('history-count-badge').textContent = `${allActive.length} report${allActive.length === 1 ? '' : 's'}`;
  }

  if (!allActive.length) {
    const emptyBox = element('div', undefined, 'empty-history-box');
    emptyBox.append(
      element('p', 'No scans saved yet on this browser.'),
      element('small', 'Checks you perform with history enabled will appear here.')
    );
    list.append(emptyBox);
    return;
  }

  const filtered = getFilteredHistory();
  if (!filtered.length) {
    const noMatchBox = element('div', undefined, 'empty-history-box');
    noMatchBox.append(
      element('p', 'No matching scan reports found.'),
      element('small', 'Try adjusting your search terms or active filter chips.')
    );
    const resetBtn = element('button', 'Reset Filters', 'btn-secondary small');
    resetBtn.type = 'button';
    resetBtn.style.marginTop = '10px';
    resetBtn.onclick = () => {
      historySearchQuery = '';
      historyTypeFilter = 'ALL';
      historyRiskFilter = 'ALL';
      if ($('history-search')) $('history-search').value = '';
      if ($('btn-clear-search')) $('btn-clear-search').hidden = true;
      document.querySelectorAll('#history-type-chips .filter-chip').forEach(b => b.classList.toggle('active', b.dataset.filterType === 'ALL'));
      document.querySelectorAll('#history-risk-chips .filter-chip').forEach(b => b.classList.toggle('active', b.dataset.filterRisk === 'ALL'));
      renderHistory();
    };
    noMatchBox.append(resetBtn);
    list.append(noMatchBox);
    return;
  }

  for (const r of filtered) {
    const riskKey = r.riskLevel ? r.riskLevel.toLowerCase().replace('_', '-') : 'unable';
    const card = element('button', undefined, `history-card-item risk-${riskKey}`);
    card.type = 'button';

    const body = element('div', undefined, 'history-card-body');
    const typeRow = element('div', undefined, 'history-card-type-row');
    typeRow.append(
      element('span', r.scanType ? r.scanType.replace('_', ' ') : 'SCAN', 'history-card-type'),
      element('span', '•', 'history-dot'),
      element('span', new Date(r.timestamp).toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }), 'history-card-date')
    );

    const snippet = element('p', r.inputPreview || r.explanation || 'Scan content', 'history-card-snippet');

    const metaRow = element('div', undefined, 'history-card-meta-row');
    const signalCount = (r.signals || []).length;
    metaRow.append(
      element('span', signalCount === 1 ? '1 signal detected' : signalCount > 1 ? `${signalCount} signals detected` : 'No signals', 'history-signal-count-badge'),
      element('span', r.analysisEngine || 'Local Engine', 'history-card-date')
    );

    body.append(typeRow, snippet, metaRow);

    const right = element('div', undefined, 'history-card-right');
    const scoreClass = r.riskLevel === 'HIGH_RISK' ? 'high' : r.riskLevel === 'SUSPICIOUS' ? 'suspicious' : r.riskLevel === 'LOW' ? 'low' : 'unable';
    right.append(
      element('span', r.riskScore === null ? '—' : `${r.riskScore}/100`, `history-score-display ${scoreClass}`),
      element('span', (r.riskLevel || 'UNABLE').replace('_', ' '), 'history-risk-text-label')
    );

    card.append(body, right);
    card.onclick = () => {
      openScanner(r.scanType || 'URL');
      showResult(r);
    };
    list.append(card);
  }
}

// History Search & Filter Events
on('history-search', 'input', e => {
  historySearchQuery = e.target.value;
  if ($('btn-clear-search')) $('btn-clear-search').hidden = !historySearchQuery;
  renderHistory();
});

on('btn-clear-search', 'click', () => {
  historySearchQuery = '';
  if ($('history-search')) $('history-search').value = '';
  if ($('btn-clear-search')) $('btn-clear-search').hidden = true;
  renderHistory();
});

document.querySelectorAll('#history-type-chips .filter-chip').forEach(btn => {
  on(btn, 'click', () => {
    historyTypeFilter = btn.dataset.filterType;
    document.querySelectorAll('#history-type-chips .filter-chip').forEach(b => b.classList.toggle('active', b === btn));
    renderHistory();
  });
});

document.querySelectorAll('#history-risk-chips .filter-chip').forEach(btn => {
  on(btn, 'click', () => {
    historyRiskFilter = btn.dataset.filterRisk;
    document.querySelectorAll('#history-risk-chips .filter-chip').forEach(b => b.classList.toggle('active', b === btn));
    renderHistory();
  });
});

function downloadJSON(data, name) {
  const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' }));
  const a = element('a');
  a.href = url;
  a.download = name;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

on('export', 'click', () => downloadJSON(getActiveHistory(), 'scamshield-history.json'));
on('clear', 'click', () => {
  const h = getActiveHistory();
  if (!h.length) return;
  if (confirm('Delete all saved scan summaries from this device?')) {
    if (isDemoMode) {
      demoHistory = [];
    } else {
      realHistory = [];
      write('ss-history', []);
    }
    renderHistory();
    updateAllStats();
  }
});

// Voice Recognition & TTS
const SpeechAPI = window.SpeechRecognition || window.webkitSpeechRecognition;
if (!SpeechAPI) {
  if ($('voice')) {
    $('voice').disabled = true;
    $('voice').title = 'Voice input is unavailable in this browser.';
  }
  if ($('tool-voice-status')) $('tool-voice-status').textContent = '● Read-Aloud Only';
} else {
  on('voice', 'click', () => {
    if (!confirm('Browser speech recognition may send audio to its provider. Start dictation?')) return;
    const rec = new SpeechAPI();
    rec.lang = 'en-IN';
    rec.onresult = e => {
      if ($('content')) {
        $('content').value = ($('content').value + ' ' + e.results[0][0].transcript).slice(0, 15000);
        if ($('chars')) $('chars').textContent = `${$('content').value.length.toLocaleString()} / 15,000`;
      }
    };
    rec.onerror = () => { if ($('error')) $('error').textContent = 'Microphone unavailable or permission denied.'; };
    try { rec.start(); } catch { if ($('error')) $('error').textContent = 'Unable to start dictation.'; }
  });
}

// API Server Status
fetch('/api/status').then(r => r.json()).then(s => {
  if ($('ai-status')) {
    $('ai-status').textContent = s.aiConfigured ? '● AI Ready' : '● Local Rules Only';
    $('ai-status').className = `status-pill ${s.aiConfigured ? 'status-ready' : 'status-local'}`;
  }
  if ($('tool-gemini-status')) {
    $('tool-gemini-status').textContent = s.aiConfigured ? '● Configured (Optional)' : '● Not Configured';
    $('tool-gemini-status').className = `tool-state ${s.aiConfigured ? 'active' : ''}`;
  }
}).catch(() => {
  if ($('ai-status')) {
    $('ai-status').textContent = '● Offline';
    $('ai-status').className = 'status-pill status-local';
  }
});

let lastActiveElement = null;

// SETTINGS MODALS (Seventh Screenshot Navigation Rows)
function openModal(title, contentElement) {
  lastActiveElement = document.activeElement;
  $('modal-title').textContent = title;
  const body = $('modal-body');
  body.replaceChildren(contentElement);
  $('settings-modal').hidden = false;
  document.body.style.overflow = 'hidden';
  const firstFocusable = $('settings-modal').querySelector('input, select, button, [tabindex]:not([tabindex="-1"])');
  if (firstFocusable) firstFocusable.focus();
}

function closeModal() {
  $('settings-modal').hidden = true;
  document.body.style.overflow = '';
  if (lastActiveElement && typeof lastActiveElement.focus === 'function') {
    try { lastActiveElement.focus(); } catch { }
  }
}

$('btn-close-modal').onclick = closeModal;
$('settings-modal').onclick = e => {
  if (e.target === $('settings-modal')) closeModal();
};

window.addEventListener('keydown', e => {
  if (e.key === 'Escape' && $('settings-modal') && !$('settings-modal').hidden) {
    closeModal();
  }
});

// 1. Edit Profile Panel
function getEditProfilePanel() {
  const wrap = element('div');
  const group1 = element('div', undefined, 'modal-field-group');
  group1.append(element('label', 'Display Name'));
  const nameInput = element('input');
  nameInput.type = 'text';
  nameInput.value = prefs.name || '';
  nameInput.placeholder = 'e.g. Alex Doe';
  nameInput.maxLength = 60;
  group1.append(nameInput);

  const group2 = element('div', undefined, 'modal-field-group');
  group2.append(element('label', 'Contact / Report Email (Optional)'));
  const emailInput = element('input');
  emailInput.type = 'text';
  emailInput.value = prefs.email || '';
  emailInput.placeholder = 'e.g. user@example.com';
  emailInput.maxLength = 80;
  const hint = element('p', 'Displayed on exported PDF/JSON reports. Stored device-locally only.', 'field-hint');
  group2.append(emailInput, hint);

  const saveBtn = element('button', 'Save Profile', 'btn-primary full-width');
  saveBtn.type = 'button';
  saveBtn.onclick = () => {
    prefs.name = nameInput.value.trim();
    prefs.email = emailInput.value.trim();
    write('ss-preferences', prefs);
    updateAllStats();
    closeModal();
  };
  wrap.append(group1, group2, saveBtn);
  return wrap;
}

// 2. Language Panel
function getLanguagePanel() {
  const wrap = element('div');
  const group = element('div', undefined, 'modal-field-group');
  group.append(element('label', 'Gemini AI Explanation Language'));
  const sel = element('select');
  for (const l of languages) {
    const opt = element('option', l);
    opt.value = l;
    if (l === (prefs.language || 'English')) opt.selected = true;
    sel.append(opt);
  }
  const note = element('p', 'ScamShield interface and local heuristic rule detections are in English. When Gemini AI analysis is enabled, explanations and recommendations are translated into the selected language.', 'field-hint');
  group.append(sel, note);

  const saveBtn = element('button', 'Apply Language', 'btn-primary full-width');
  saveBtn.type = 'button';
  saveBtn.onclick = () => {
    prefs.language = sel.value;
    if ($('language')) $('language').value = sel.value;
    write('ss-preferences', prefs);
    updateAllStats();
    closeModal();
  };
  wrap.append(group, saveBtn);
  return wrap;
}

// 3. Privacy & Security Panel
function getPrivacyPanel() {
  const wrap = element('div');
  const chk1 = element('div', undefined, 'form-group-checkbox');
  const label1 = element('label', undefined, 'custom-checkbox');
  const box1 = element('input');
  box1.type = 'checkbox';
  box1.checked = prefs.history !== false;
  const text1 = element('span', undefined, 'checkbox-text');
  text1.append(
    element('strong', 'Save Scan Summaries Locally'),
    element('small', 'Saves input previews and risk scores on this browser. Uncheck on shared devices.')
  );
  label1.append(box1, text1);
  chk1.append(label1);

  const chk2 = element('div', undefined, 'form-group-checkbox');
  const label2 = element('label', undefined, 'custom-checkbox');
  const box2 = element('input');
  box2.type = 'checkbox';
  box2.checked = prefs.aiConsentDefault !== false;
  const text2 = element('span', undefined, 'checkbox-text');
  text2.append(
    element('strong', 'Enable Gemini AI Analysis by Default'),
    element('small', 'When checked, the AI analysis box is enabled by default in Scan Center.')
  );
  label2.append(box2, text2);
  chk2.append(label2);

  const clearBtn = element('button', 'Clear Local Scan History', 'btn-secondary danger full-width');
  clearBtn.type = 'button';
  clearBtn.style.marginBottom = '14px';
  clearBtn.onclick = () => {
    if (confirm('Clear all saved scan summaries from this device?')) {
      realHistory = [];
      write('ss-history', []);
      updateAllStats();
      alert('Local history cleared.');
    }
  };

  const saveBtn = element('button', 'Save Privacy Settings', 'btn-primary full-width');
  saveBtn.type = 'button';
  saveBtn.onclick = () => {
    prefs.history = box1.checked;
    prefs.aiConsentDefault = box2.checked;
    if ($('save-history')) $('save-history').checked = prefs.history;
    if ($('ai')) $('ai').checked = prefs.aiConsentDefault;
    write('ss-preferences', prefs);
    updateAllStats();
    closeModal();
  };
  wrap.append(chk1, chk2, clearBtn, saveBtn);
  return wrap;
}

// 4. Appearance Panel
function getAppearancePanel() {
  const wrap = element('div');
  const desc = element('p', 'Choose how ScamShield looks on your device.', 'card-desc');
  const grid = element('div', undefined, 'modal-theme-options');

  const themes = [
    { id: 'dark', label: 'Dark Mode (Default)' },
    { id: 'light', label: 'Light Mode' },
    { id: 'system', label: 'System Match' }
  ];

  let selected = prefs.theme || 'dark';
  const btns = [];

  for (const t of themes) {
    const btn = element('button', t.label, `theme-option-btn ${selected === t.id ? 'active' : ''}`);
    btn.type = 'button';
    btn.onclick = () => {
      selected = t.id;
      btns.forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      applyTheme(selected);
    };
    btns.push(btn);
    grid.append(btn);
  }

  const saveBtn = element('button', 'Save Appearance', 'btn-primary full-width');
  saveBtn.type = 'button';
  saveBtn.style.marginTop = '16px';
  saveBtn.onclick = () => {
    prefs.theme = selected;
    write('ss-preferences', prefs);
    closeModal();
  };
  wrap.append(desc, grid, saveBtn);
  return wrap;
}

// 5. Notifications Panel
function getNotificationsPanel() {
  const wrap = element('div');
  const desc = element('p', 'Browser notification support for completed scans and periodic security hygiene reminders.', 'card-desc');

  const stateBox = element('div', undefined, 'form-group-checkbox');
  const stateText = element('p');
  const hasNotif = 'Notification' in window;
  const currentPerm = hasNotif ? Notification.permission : 'unsupported';
  stateText.innerHTML = `<strong>Browser Notification Status:</strong> <span style="color: ${currentPerm === 'granted' ? '#34D399' : '#60A5FA'}">${currentPerm.toUpperCase()}</span>`;
  stateBox.append(stateText);

  const reqBtn = element('button', currentPerm === 'granted' ? 'Send Test Notification' : 'Request Notification Permission', 'btn-primary full-width');
  reqBtn.type = 'button';
  reqBtn.onclick = async () => {
    if (!hasNotif) {
      alert('Notifications are not supported in this browser environment.');
      return;
    }
    if (Notification.permission === 'granted') {
      try {
        new Notification('ScamShield AI', { body: 'Notifications active! You will be alerted when background analysis completes.', icon: '/icon.svg' });
      } catch {
        alert('Notification triggered.');
      }
    } else {
      const p = await Notification.requestPermission();
      stateText.innerHTML = `<strong>Browser Notification Status:</strong> <span style="color: ${p === 'granted' ? '#34D399' : '#F87171'}">${p.toUpperCase()}</span>`;
      if (p === 'granted') {
        try { new Notification('ScamShield AI', { body: 'Notification permission granted.', icon: '/icon.svg' }); } catch { }
      }
    }
  };
  wrap.append(desc, stateBox, reqBtn);
  return wrap;
}

// 6. Hardware Permissions Panel
function getPermissionsPanel() {
  const wrap = element('div');
  const desc = element('p', 'ScamShield only accesses device hardware on explicit user action (e.g. clicking "Take photo" or "Dictate").', 'card-desc');

  const infoGrid = element('div', undefined, 'form-group-checkbox');
  const secureStatus = window.isSecureContext || ['localhost', '127.0.0.1'].includes(location.hostname) || location.protocol === 'https:';
  infoGrid.innerHTML = `
    <p><strong>Connection Context:</strong> ${secureStatus ? '<span style="color:#34D399">Secure (HTTPS / Localhost)</span>' : '<span style="color:#F87171">Insecure (HTTP)</span>'}</p>
    <p style="margin-top:6px"><strong>Camera Hardware:</strong> ${navigator.mediaDevices?.getUserMedia ? '<span style="color:#34D399">Supported</span>' : '<span style="color:#F87171">Not Available</span>'}</p>
    <p style="margin-top:6px"><strong>Microphone API:</strong> ${SpeechAPI ? '<span style="color:#34D399">Speech Recognition Ready</span>' : '<span style="color:#FBBF24">TTS Only</span>'}</p>
  `;

  const btnRow = element('div', undefined, 'settings-btn-row');
  const testCamBtn = element('button', 'Test Camera Access', 'btn-secondary small');
  testCamBtn.type = 'button';
  testCamBtn.onclick = async () => {
    try {
      const s = await navigator.mediaDevices.getUserMedia({ video: true });
      s.getTracks().forEach(t => t.stop());
      alert('Camera access verified successfully.');
    } catch (e) {
      alert(`Camera test error: ${e.message}`);
    }
  };

  const testMicBtn = element('button', 'Test Microphone', 'btn-secondary small');
  testMicBtn.type = 'button';
  testMicBtn.onclick = () => {
    if (!SpeechAPI) {
      alert('SpeechRecognition is not supported in this browser.');
      return;
    }
    try {
      const rec = new SpeechAPI();
      rec.onstart = () => alert('Microphone active! Speak now.');
      rec.onerror = e => alert(`Microphone error: ${e.error}`);
      rec.start();
    } catch (e) {
      alert(`Could not start microphone: ${e.message}`);
    }
  };
  btnRow.append(testCamBtn, testMicBtn);
  wrap.append(desc, infoGrid, btnRow);
  return wrap;
}

// 7. Voice Assistant Panel
function getVoicePanel() {
  const wrap = element('div');
  const desc = element('p', 'Configure text-to-speech report readout and voice dictation settings.', 'card-desc');

  const testBtn = element('button', 'Play Voice Sample (Read Aloud)', 'btn-primary full-width');
  testBtn.type = 'button';
  testBtn.onclick = () => {
    if (!('speechSynthesis' in window)) {
      alert('SpeechSynthesis is unavailable in this browser.');
      return;
    }
    speechSynthesis.cancel();
    const u = new SpeechSynthesisUtterance('ScamShield AI speech assistant is ready. I can read scan assessments and safety recommendations aloud.');
    const codes = { Telugu: 'te-IN', Hindi: 'hi-IN', Tamil: 'ta-IN', English: 'en-IN' };
    u.lang = codes[prefs.language] || 'en-IN';
    speechSynthesis.speak(u);
  };
  wrap.append(desc, testBtn);
  return wrap;
}

// 8. Reset Profile Panel
function getResetPanel() {
  const wrap = element('div');
  const desc = element('p', 'This will reset your local device display name, preferences, and delete all scan summaries saved in this browser. This cannot be undone.', 'card-desc');

  const confirmBtn = element('button', 'Confirm Full Device Reset', 'btn-secondary danger full-width');
  confirmBtn.type = 'button';
  confirmBtn.onclick = () => {
    if (confirm('Are you sure you want to reset all local preferences and history?')) {
      localStorage.removeItem('ss-preferences');
      localStorage.removeItem('ss-history');
      realHistory = [];
      prefs = { name: '', email: '', history: true, language: 'English', theme: 'dark', welcomeSeen: false };
      applyTheme('dark');
      updateAllStats();
      closeModal();
      page('welcome');
    }
  };
  wrap.append(desc, confirmBtn);
  return wrap;
}

// Bind Settings Rows
document.querySelectorAll('[data-settings-target]').forEach(row => {
  row.onclick = () => {
    const target = row.dataset.settingsTarget;
    if (target === 'edit-profile') openModal('Edit Local Profile', getEditProfilePanel());
    else if (target === 'language') openModal('AI Result Language', getLanguagePanel());
    else if (target === 'privacy') openModal('Privacy & Security', getPrivacyPanel());
    else if (target === 'appearance') openModal('Appearance & Theme', getAppearancePanel());
    else if (target === 'notifications') openModal('Browser Notifications', getNotificationsPanel());
    else if (target === 'permissions') openModal('Hardware & Permissions', getPermissionsPanel());
    else if (target === 'voice') openModal('Voice & Speech Tools', getVoicePanel());
    else if (target === 'reset-profile') openModal('Reset Local Profile', getResetPanel());
  };
});

if ($('btn-open-edit-profile')) {
  $('btn-open-edit-profile').onclick = () => openModal('Edit Local Profile', getEditProfilePanel());
}

// App Initialization — parse initial hash (supports #scan/TYPE for direct links and refresh)
navigateFromHash();
updateAllStats();

// Lifecycle Handlers
document.addEventListener('visibilitychange', () => {
  if (document.visibilityState === 'hidden') {
    stopCamera();
    if (!image && $('upload-area') && !$('upload-area').hidden) {
      $('image-source-options').hidden = false;
    }
  }
});
window.addEventListener('beforeunload', stopCamera);
window.addEventListener('pagehide', stopCamera);

if ('serviceWorker' in navigator) navigator.serviceWorker.register('/sw.js').catch(() => { });
