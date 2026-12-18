const $ = id => document.getElementById(id);
const on = (idOrEl, event, handler) => {
  const el = typeof idOrEl === 'string' ? $(idOrEl) : idOrEl;
  if (el) el.addEventListener(event, handler);
};
const read = (key, fallback) => { try { return JSON.parse(localStorage.getItem(key)) ?? fallback; } catch { return fallback; } };
const write = (key, value) => { try { localStorage.setItem(key, JSON.stringify(value)); return true; } catch { return false; } };

const PRODUCTION_API_BASE = 'https://scamsheild-ai-jhga.onrender.com';

function detectDesktopRuntime() {
  if (typeof window === 'undefined') return 'server';
  const ua = (typeof navigator !== 'undefined' && navigator.userAgent) ? navigator.userAgent : '';
  if (/Electron\//i.test(ua) || (window.process && window.process.versions && window.process.versions.electron)) {
    return 'Electron';
  }
  if (window.__TAURI__ || /^tauri:/i.test(window.location?.protocol || '')) {
    return 'Tauri WebView';
  }
  if (window.chrome && window.chrome.webview) {
    return 'WebView2';
  }
  if (window.location?.protocol === 'file:') {
    return 'Desktop File Runtime';
  }
  const isStandalonePwa =
    (typeof window.matchMedia === 'function' && (
      window.matchMedia('(display-mode: standalone)').matches ||
      window.matchMedia('(display-mode: window-controls-overlay)').matches
    )) ||
    (typeof navigator !== 'undefined' && navigator.standalone === true);
  if (isStandalonePwa) {
    return 'Standalone Desktop PWA';
  }
  return 'Browser';
}

function resolveApiBase() {
  if (typeof window === 'undefined' || !window.location) {
    return PRODUCTION_API_BASE;
  }
  const { protocol, origin } = window.location;
  const isHttpOrigin = (protocol === 'http:' || protocol === 'https:') && origin && origin !== 'null';
  if (isHttpOrigin) {
    return origin.replace(/\/+$/, '');
  }
  return PRODUCTION_API_BASE;
}

const DESKTOP_RUNTIME = detectDesktopRuntime();
const API_BASE = resolveApiBase();
const ANALYZE_ENDPOINT = `${API_BASE}/api/analyze`;
const STATUS_ENDPOINT = `${API_BASE}/api/status`;

async function fetchApi(path, options = {}) {
  const primaryEndpoint = path === '/api/analyze' ? ANALYZE_ENDPOINT : path === '/api/status' ? STATUS_ENDPOINT : `${API_BASE}${path}`;
  try {
    const res = await fetch(primaryEndpoint, options);
    return { res, endpoint: primaryEndpoint };
  } catch (primaryErr) {
    if (
      API_BASE !== PRODUCTION_API_BASE &&
      primaryErr?.name !== 'TimeoutError' &&
      primaryErr?.name !== 'AbortError'
    ) {
      const fallbackEndpoint = `${PRODUCTION_API_BASE}${path}`;
      try {
        const res = await fetch(fallbackEndpoint, options);
        return { res, endpoint: fallbackEndpoint };
      } catch (fallbackErr) {
        fallbackErr.endpoint = fallbackEndpoint;
        fallbackErr.primaryEndpoint = primaryEndpoint;
        throw fallbackErr;
      }
    }
    primaryErr.endpoint = primaryEndpoint;
    throw primaryErr;
  }
}

if (typeof window !== 'undefined') {
  window.__SCAMSHIELD_RUNTIME__ = {
    desktopRuntime: DESKTOP_RUNTIME,
    href: window.location?.href || '',
    origin: window.location?.origin || '',
    apiBase: API_BASE,
    productionApiBase: PRODUCTION_API_BASE,
    analyzeEndpoint: ANALYZE_ENDPOINT,
    statusEndpoint: STATUS_ENDPOINT
  };
}

let prefs = {
  name: '',
  email: '',
  avatar: null,
  history: true,
  language: 'English',
  reportLanguage: 'English',
  interfaceLanguage: 'en',
  theme: 'dark',
  textSize: 'normal',
  reducedMotion: 'system',
  welcomeSeen: false,
  aiConsentDefault: true,
  ...read('ss-preferences', {})
};
if (!prefs.reportLanguage && prefs.language) prefs.reportLanguage = prefs.language;
if (!prefs.interfaceLanguage) prefs.interfaceLanguage = 'en';
if (!prefs.textSize) prefs.textSize = 'normal';
if (!prefs.reducedMotion) prefs.reducedMotion = 'system';

let realHistory = read('ss-history', []);
if (!Array.isArray(realHistory)) realHistory = [];

let currentScanResult = null;
let isDemoMode = false;
let demoHistory = [
  {
    id: 'demo-1',
    scanType: 'MESSAGE',
    assessed: true,
    riskScore: 5,
    scoreMax: 5,
    scoringVersion: 'rubric-v1',
    riskLevel: 'HIGH_RISK',
    scoreLabel: '5/5 - Critical Credential/Control with Aggravation',
    scoreReason: 'Level 5 applied: critical credential/control request (CREDENTIAL_DISCLOSURE_REQUEST) combined with urgency/time pressure and threat of loss.',
    isDemo: true,
    inputPreview: 'Urgent! Your electricity power will be disconnected tonight. Send OTP immediately to verify account.',
    analysisEngine: 'Gemini AI',
    timestamp: new Date(Date.now() - 1800000).toISOString(),
    explanation: 'High-pressure utility disconnection threat combined with a direct credential disclosure request.',
    signals: [
      { code: 'CREDENTIAL_DISCLOSURE_REQUEST', title: 'Sensitive credential request', description: 'Direct request to disclose private OTP code.', severity: 'CRITICAL', evidence: 'Send OTP immediately' },
      { code: 'URGENCY_TIME_PRESSURE', title: 'Time pressure', description: 'Urgent demand for instant action before power shutoff.', severity: 'WARNING', evidence: 'Urgent!' },
      { code: 'THREAT_COERCION', title: 'Threat of loss or disconnection', description: 'Utility disconnection threat combined with action demand.', severity: 'WARNING', evidence: 'power will be disconnected' }
    ],
    recommendations: [
      'Never share your OTP with anyone under any circumstances.',
      'Check your bill status exclusively on your official power company portal.'
    ]
  },
  {
    id: 'demo-2',
    scanType: 'URL',
    assessed: true,
    riskScore: 2,
    scoreMax: 5,
    scoringVersion: 'rubric-v1',
    riskLevel: 'SUSPICIOUS',
    scoreLabel: '2/5 - Suspicious / Multiple Weak Indicators',
    scoreReason: 'Level 2 applied: meaningful suspicious indicator detected (IP_ADDRESS_HOST).',
    isDemo: true,
    inputPreview: 'http://192.0.2.1/bank-update/login',
    analysisEngine: 'Local rule assessment',
    timestamp: new Date(Date.now() - 43200000).toISOString(),
    explanation: 'The link uses a numeric IP address rather than a registered domain name, transmitted over unencrypted HTTP.',
    signals: [
      { code: 'IP_ADDRESS_HOST', title: 'Numeric IP address host', description: 'Numeric IP host can obscure ownership and identity.', severity: 'WARNING', evidence: '192.0.2.1' },
      { code: 'UNENCRYPTED_HTTP', title: 'Unencrypted URL (HTTP)', description: 'Traffic is exposed in transit.', severity: 'WARNING', evidence: 'http:' }
    ],
    recommendations: [
      'Do not enter credentials or passwords on numeric IP addresses.',
      'Open the official bank app or website directly.'
    ]
  },
  {
    id: 'demo-3',
    scanType: 'PAYMENT',
    assessed: true,
    riskScore: 0,
    scoreMax: 5,
    scoringVersion: 'rubric-v1',
    riskLevel: 'LOW',
    scoreLabel: '0/5 - No Warning Indicators',
    scoreReason: 'Level 0 applied: no configured warning indicators detected. This does not independently verify sender identity, TLS certificates, domain ownership, reputation, or destination.',
    isDemo: true,
    inputPreview: 'merchant.store@icici',
    analysisEngine: 'Local rule assessment',
    timestamp: new Date(Date.now() - 129600000).toISOString(),
    explanation: 'Standard merchant UPI format observed with no suspicious keywords.',
    signals: [
      { code: 'PAYMENT_UNVERIFIED_FORMAT', title: 'Payment identity is unverified', description: 'A valid format alone does not guarantee payee identity.', severity: 'INFO', evidence: 'merchant.store@icici' }
    ],
    recommendations: [
      'Confirm the verified recipient name in your payment app before authorizing.'
    ]
  }
];

function getActiveHistory() {
  return isDemoMode ? demoHistory : realHistory;
}

// 50+ Languages Supported with Native Names
const REPORT_LANGUAGES = [
  { name: 'English', native: 'English', code: 'en' },
  { name: 'Telugu', native: 'తెలుగు', code: 'te' },
  { name: 'Hindi', native: 'हिन्दी', code: 'hi' },
  { name: 'Tamil', native: 'தமிழ்', code: 'ta' },
  { name: 'Kannada', native: 'ಕನ್ನಡ', code: 'kn' },
  { name: 'Malayalam', native: 'മലയാളം', code: 'ml' },
  { name: 'Marathi', native: 'मराठी', code: 'mr' },
  { name: 'Bengali', native: 'বাংলা', code: 'bn' },
  { name: 'Gujarati', native: 'ગુજરાતી', code: 'gu' },
  { name: 'Punjabi', native: 'ਪੰਜਾਬੀ', code: 'pa' },
  { name: 'Urdu', native: 'اردو', code: 'ur', rtl: true },
  { name: 'Odia', native: 'ଓଡ଼ିଆ', code: 'or' },
  { name: 'Assamese', native: 'অসমীয়া', code: 'as' },
  { name: 'Nepali', native: 'नेपाली', code: 'ne' },
  { name: 'Sanskrit', native: 'संस्कृतम्', code: 'sa' },
  { name: 'Maithili', native: 'मैथिली', code: 'mai' },
  { name: 'Konkani', native: 'कोंकणी', code: 'kok' },
  { name: 'Sindhi', native: 'سنڌي', code: 'sd', rtl: true },
  { name: 'Kashmiri', native: 'کٲشُر', code: 'ks', rtl: true },
  { name: 'Arabic', native: 'العربية', code: 'ar', rtl: true },
  { name: 'Persian', native: 'فارسی', code: 'fa', rtl: true },
  { name: 'Hebrew', native: 'עברית', code: 'he', rtl: true },
  { name: 'Spanish', native: 'Español', code: 'es' },
  { name: 'French', native: 'Français', code: 'fr' },
  { name: 'German', native: 'Deutsch', code: 'de' },
  { name: 'Portuguese', native: 'Português', code: 'pt' },
  { name: 'Russian', native: 'Русский', code: 'ru' },
  { name: 'Japanese', native: '日本語', code: 'ja' },
  { name: 'Chinese (Simplified)', native: '简体中文', code: 'zh-CN' },
  { name: 'Chinese (Traditional)', native: '繁體中文', code: 'zh-TW' },
  { name: 'Korean', native: '한국어', code: 'ko' },
  { name: 'Italian', native: 'Italiano', code: 'it' },
  { name: 'Dutch', native: 'Nederlands', code: 'nl' },
  { name: 'Turkish', native: 'Türkçe', code: 'tr' },
  { name: 'Vietnamese', native: 'Tiếng Việt', code: 'vi' },
  { name: 'Thai', native: 'ไทย', code: 'th' },
  { name: 'Indonesian', native: 'Bahasa Indonesia', code: 'id' },
  { name: 'Malay', native: 'Bahasa Melayu', code: 'ms' },
  { name: 'Filipino', native: 'Filipino', code: 'fil' },
  { name: 'Polish', native: 'Polski', code: 'pl' },
  { name: 'Ukrainian', native: 'Українська', code: 'uk' },
  { name: 'Swedish', native: 'Svenska', code: 'sv' },
  { name: 'Norwegian', native: 'Norsk', code: 'no' },
  { name: 'Danish', native: 'Dansk', code: 'da' },
  { name: 'Finnish', native: 'Suomi', code: 'fi' },
  { name: 'Greek', native: 'Ελληνικά', code: 'el' },
  { name: 'Czech', native: 'Čeština', code: 'cs' },
  { name: 'Hungarian', native: 'Magyar', code: 'hu' },
  { name: 'Romanian', native: 'Română', code: 'ro' },
  { name: 'Sinhala', native: 'සිංහල', code: 'si' },
  { name: 'Burmese', native: 'မြန်မာ', code: 'my' },
  { name: 'Swahili', native: 'Kiswahili', code: 'sw' },
  { name: 'Amharic', native: 'አማርኛ', code: 'am' },
  { name: 'Somali', native: 'Soomaali', code: 'so' }
];
const languages = REPORT_LANGUAGES.map(l => l.name);

// i18n Translation Dictionary for Settings & Profile Views
const I18N = {
  en: {
    langName: 'English',
    isRTL: false,
    profileTitle: 'Profile & Settings',
    profileSubtitle: 'Manage your local device profile, security preferences, and AI configurations.',
    deviceLocalBadge: 'Device-Local Profile',
    editProfile: 'Edit Profile',
    settings: 'Settings',
    engineStatusTitle: 'Scanning Tools & Engine Status',
    heuristicsEngine: 'Local Heuristics Engine',
    heuristicsActive: '● Active (Offline)',
    geminiAi: 'Google Gemini AI',
    cameraGallery: 'Camera & Gallery Upload',
    voiceDictation: 'Voice Dictation & Read-Aloud',
    activityOverview: 'Activity Overview',
    activityOverviewSub: 'Scans on this browser',
    totalScans: 'Total Scans',
    lowRisk: 'Low Risk',
    suspicious: 'Suspicious',
    highRisk: 'High Risk',
    recentActivity: 'Recent Activity',
    viewAll: 'View All ↗',
    securitySummary: 'Security Summary',
    securitySummarySub: 'Aggregated metrics across device scans',
    scoreLevels: 'Score Levels (0–5)',
    highRiskThreats: 'High-Risk Threats',
    lastScanDate: 'Last Scan Date',
    accountSettings: 'Account & Settings',
    accountSettingsSub: 'Configure preferences',
    rowEditProfileTitle: 'Edit Profile',
    rowEditProfileDesc: 'Display name, avatar and device-local profile details',
    rowLanguageTitle: 'Language & Translation',
    rowPrivacyTitle: 'Privacy & Security',
    rowPrivacyDesc: 'AI consent, history storage toggle & clear cache',
    rowAppearanceTitle: 'Appearance & Theme',
    rowAccessibilityTitle: 'Accessibility & Display',
    rowAccessibilityDesc: 'Text size scaling and reduced motion preferences',
    rowNotificationsTitle: 'Browser Notifications',
    rowNotificationsDesc: 'Scan complete alerts & safety reminders',
    rowPermissionsTitle: 'Hardware & Permissions',
    rowPermissionsDesc: 'Camera, microphone & secure context info',
    rowVoiceTitle: 'Voice & Speech Tools',
    rowVoiceDesc: 'Speech dictation & report read-aloud voice',
    rowResetTitle: 'Reset Local Profile',
    rowResetDesc: 'Reset device preferences and clear cache',
    aboutTitle: 'About & Resources',
    aboutSub: 'Security guidelines & app details',
    aboutApp: 'About ScamShield AI',
    aboutRubric: 'ScamShield Threat Scoring Rubric (Levels 0–5)',
    aboutHelp: 'Help & Official Support Resources',
    aboutPrivacy: 'Privacy & Data Protection',
    aboutDisclaimer: 'Heuristic Disclaimer',
    appVersion: 'App Version 1.0.0 (Web Edition)',
    footerTagline: 'Awareness is your first line of defense.',
    footerLegal: 'Informational fraud defense guide · Client-side safety companion'
  },
  te: {
    langName: 'తెలుగు (Telugu)',
    isRTL: false,
    profileTitle: 'ప్రొఫైల్ & సెట్టింగ్‌లు',
    profileSubtitle: 'మీ పరికర ప్రొఫైల్, భద్రతా ప్రాధాన్యతలు మరియు AI సెట్టింగ్‌లను నిర్వహించండి.',
    deviceLocalBadge: 'పరికరంలో మాత్రమే (Device-Local)',
    editProfile: 'ప్రొఫైల్ సవరించండి',
    settings: 'సెట్టింగ్‌లు',
    engineStatusTitle: 'స్కానింగ్ సాధనాలు & ఇంజిన్ స్థితి',
    heuristicsEngine: 'లోకల్ హ్యూరిస్టిక్స్ ఇంజిన్',
    heuristicsActive: '● క్రియాశీలం (ఆఫ్‌లైన్)',
    geminiAi: 'గూగుల్ జెమిని AI',
    cameraGallery: 'కెమెరా & గ్యాలరీ అప్‌లోడ్',
    voiceDictation: 'వాయిస్ డిక్టేషన్ & చదవడం',
    activityOverview: 'కార్యాచరణ సమీక్ష',
    activityOverviewSub: 'ఈ బ్రౌజర్‌లో స్కాన్‌లు',
    totalScans: 'మొత్తం స్కాన్‌లు',
    lowRisk: 'తక్కువ ప్రమాదం',
    suspicious: 'అనుమానాస్పదం',
    highRisk: 'అధిక ప్రమాదం',
    recentActivity: 'ఇటీవలి కార్యాచరణ',
    viewAll: 'అన్నీ చూడండి ↗',
    securitySummary: 'భద్రతా సారాంశం',
    securitySummarySub: 'పరికర స్కాన్‌ల సమగ్ర వివరాలు',
    scoreLevels: 'స్కోర్ స్థాయిలు (0–5)',
    highRiskThreats: 'అధిక ప్రమాద బెదిరింపులు',
    lastScanDate: 'చివరి స్కాన్ తేదీ',
    accountSettings: 'ఖాతా & సెట్టింగ్‌లు',
    accountSettingsSub: 'ప్రాధాన్యతలను కాన్ఫిగర్ చేయండి',
    rowEditProfileTitle: 'ప్రొఫైల్ సవరణ',
    rowEditProfileDesc: 'పేరు, అవతార్ మరియు పరికర ప్రొఫైల్ వివరాలు',
    rowLanguageTitle: 'భాష & అనువాదం',
    rowPrivacyTitle: 'గోప్యత & భద్రత',
    rowPrivacyDesc: 'AI సమ్మతి, చరిత్ర నిల్వ మరియు కాష్ క్లియర్ చేయండి',
    rowAppearanceTitle: 'రూపం & థీమ్',
    rowAccessibilityTitle: 'యాక్సెసిబిలిటీ & డిస్‌ప్లే',
    rowAccessibilityDesc: 'టెక్స్ట్ సైజు మరియు మోషన్ ప్రాధాన్యతలు',
    rowNotificationsTitle: 'బ్రౌజర్ నోటిఫికేషన్‌లు',
    rowNotificationsDesc: 'స్కాన్ హెచ్చరికలు & భద్రతా రిమైండర్‌లు',
    rowPermissionsTitle: 'హార్డ్‌వేర్ & అనుమతులు',
    rowPermissionsDesc: 'కెమెరా, మైక్రోఫోన్ & సెక్యూర్ కంటెక్స్ట్ వివరాలు',
    rowVoiceTitle: 'వాయిస్ & స్పీచ్ సాధనాలు',
    rowVoiceDesc: 'స్పీచ్ డిక్టేషన్ & చదివి వినిపించే స్వరం',
    rowResetTitle: 'లోకల్ ప్రొఫైల్ రీసెట్',
    rowResetDesc: 'ప్రాధాన్యతలను రీసెట్ చేయండి మరియు కాష్ క్లియర్ చేయండి',
    aboutTitle: 'యాప్ సమాచారం & వనరులు',
    aboutSub: 'భద్రతా మార్గదర్శకాలు & యాప్ వివరాలు',
    aboutApp: 'స్కామ్‌షీల్డ్ AI గురించి',
    aboutRubric: 'స్కామ్‌షీల్డ్ ముప్పు స్కోరింగ్ పద్ధతి (0–5)',
    aboutHelp: 'సహాయం & అధికారిక వనరులు',
    aboutPrivacy: 'గోప్యత & డేటా రక్షణ',
    aboutDisclaimer: 'హ్యూరిస్టిక్ నిరాకరణ',
    appVersion: 'యాప్ వెర్షన్ 1.0.0 (వెబ్ ఎడిషన్)',
    footerTagline: 'అవగాహన మీ మొదటి రక్షణ శ్రేణి.',
    footerLegal: 'సమాచార మోసాల రక్షణ గైడ్ · పరికర-స్థానిక భద్రతా సహచరుడు'
  },
  hi: {
    langName: 'हिन्दी (Hindi)',
    isRTL: false,
    profileTitle: 'प्रोफ़ाइल और सेटिंग्स',
    profileSubtitle: 'अपनी स्थानीय डिवाइस प्रोफ़ाइल, सुरक्षा प्राथमिकताएं और एआई कॉन्फ़िगरेशन प्रबंधित करें।',
    deviceLocalBadge: 'डिवाइस-स्थानीय प्रोफ़ाइल',
    editProfile: 'प्रोफ़ाइल संपादित करें',
    settings: 'सेटिंग्स',
    engineStatusTitle: 'स्कैनिंग टूल्स और इंजन स्थिति',
    heuristicsEngine: 'स्थानीय अनुमानी इंजन',
    heuristicsActive: '● सक्रिय (ऑफ़लाइन)',
    geminiAi: 'गूगल जेमिनी एआई',
    cameraGallery: 'कैमरा और गैलरी अपलोड',
    voiceDictation: 'वॉयस डिक्टेशन और बोलकर सुनाना',
    activityOverview: 'गतिविधि अवलोकन',
    activityOverviewSub: 'इस ब्राउज़र पर किए गए स्कैन',
    totalScans: 'कुल स्कैन',
    lowRisk: 'कम जोखिम',
    suspicious: 'संदेहास्पद',
    highRisk: 'उच्च जोखिम',
    recentActivity: 'हाल की गतिविधि',
    viewAll: 'सभी देखें ↗',
    securitySummary: 'सुरक्षा सारांश',
    securitySummarySub: 'डिवाइस स्कैन के समग्र मेट्रिक्स',
    scoreLevels: 'स्कोर स्तर (0–5)',
    highRiskThreats: 'उच्च जोखिम वाले खतरे',
    lastScanDate: 'अंतिम स्कैन तिथि',
    accountSettings: 'खाता और सेटिंग्स',
    accountSettingsSub: 'प्राथमिकताएं कॉन्फ़िगर करें',
    rowEditProfileTitle: 'प्रोफ़ाइल संपादित करें',
    rowEditProfileDesc: 'प्रदर्शित नाम, अवतार और स्थानीय प्रोफ़ाइल विवरण',
    rowLanguageTitle: 'भाषा और अनुवाद',
    rowPrivacyTitle: 'गोपनीयता और सुरक्षा',
    rowPrivacyDesc: 'एआई सहमति, इतिहास भंडारण और कैश साफ़ करना',
    rowAppearanceTitle: 'दिखावट और थीम',
    rowAccessibilityTitle: 'अभिगम्यता और डिस्प्ले',
    rowAccessibilityDesc: 'टेक्स्ट आकार और मोशन सेटिंग्स',
    rowNotificationsTitle: 'ब्राउज़र सूचनाएं',
    rowNotificationsDesc: 'स्कैन अलर्ट और सुरक्षा अनुस्मारक',
    rowPermissionsTitle: 'हार्डवेयर और अनुमतियाँ',
    rowPermissionsDesc: 'कैमरा, माइक्रोफ़ोन और सुरक्षित संदर्भ जानकारी',
    rowVoiceTitle: 'वॉयस और स्पीच टूल्स',
    rowVoiceDesc: 'स्पीच डिक्टेशन और बोलकर सुनाने की आवाज़',
    rowResetTitle: 'स्थानीय प्रोफ़ाइल रीसेट करें',
    rowResetDesc: 'डिवाइस प्राथमिकताएं रीसेट करें और कैश साफ़ करें',
    aboutTitle: 'के बारे में और संसाधन',
    aboutSub: 'सुरक्षा दिशानिर्देश और ऐप विवरण',
    aboutApp: 'स्कैमशील्ड एआई के बारे में',
    aboutRubric: 'स्कैमशील्ड थ्रेट स्कोरिंग रूब्रिक (0–5)',
    aboutHelp: 'सहायता और आधिकारिक संसाधन',
    aboutPrivacy: 'गोपनीयता और डेटा सुरक्षा',
    aboutDisclaimer: 'अनुमानी अस्वीकरण',
    appVersion: 'ऐप संस्करण 1.0.0 (वेब संस्करण)',
    footerTagline: 'जागरूकता आपकी सुरक्षा की पहली पंक्ति है।',
    footerLegal: 'सूचनात्मक धोखाधड़ी रक्षा गाइड · डिवाइस-स्थानीय सुरक्षा साथी'
  },
  ur: {
    langName: 'اردو (Urdu)',
    isRTL: true,
    profileTitle: 'پروفائل اور ترتیبات',
    profileSubtitle: 'اپنی مقامی ڈیوائس پروفائل، سیکیورٹی ترجیحات اور AI ترتیبات کا انتظام کریں۔',
    deviceLocalBadge: 'مقامی ڈیوائس پروفائل',
    editProfile: 'پروفائل تبدیل کریں',
    settings: 'ترتیبات',
    engineStatusTitle: 'اسکیننگ ٹولز اور انجن کی حالت',
    heuristicsEngine: 'مقامی ہیورسٹک انجن',
    heuristicsActive: '● فعال (آف لائن)',
    geminiAi: 'گوگل جیمنی AI',
    cameraGallery: 'کیمرہ اور گیلری اپ لوڈ',
    voiceDictation: 'صوتی ڈکٹیشن اور بلند آواز سے پڑھنا',
    activityOverview: 'سرگرمی کا جائزہ',
    activityOverviewSub: 'اس براؤزر پر کیے گئے اسکینز',
    totalScans: 'کل اسکینز',
    lowRisk: 'کم خطرہ',
    suspicious: 'مشکوک',
    highRisk: 'زیادہ خطرہ',
    recentActivity: 'حالیہ سرگرمی',
    viewAll: 'تمام دیکھیں ↗',
    securitySummary: 'سیکیورٹی کا خلاصہ',
    securitySummarySub: 'ڈیوائس اسکینز کے مجموعی اعداد و شمار',
    scoreLevels: 'اسکور کی سطح (0–5)',
    highRiskThreats: 'زیادہ خطرے والے خطرات',
    lastScanDate: 'آخری اسکین کی تاریخ',
    accountSettings: 'اکاؤنٹ اور ترتیبات',
    accountSettingsSub: 'ترجیحات ترتیب دیں',
    rowEditProfileTitle: 'پروفائل میں ترمیم کریں',
    rowEditProfileDesc: 'نام، اوتار اور مقامی ڈیوائس کی تفصیلات',
    rowLanguageTitle: 'زبان اور ترجمہ',
    rowPrivacyTitle: 'رازداری اور سیکیورٹی',
    rowPrivacyDesc: 'AI رضامندی، ہسٹری اسٹوریج اور کیشے صاف کرنا',
    rowAppearanceTitle: 'ظاہری شکل اور تھیم',
    rowAccessibilityTitle: 'رسائی اور ڈسپلے',
    rowAccessibilityDesc: 'متن کا سائز اور موشن کی ترجیحات',
    rowNotificationsTitle: 'براؤزر اطلاعات',
    rowNotificationsDesc: 'اسکین الرٹس اور سیکیورٹی یاد دہانیاں',
    rowPermissionsTitle: 'ہارڈویئر اور اجازتیں',
    rowPermissionsDesc: 'کیمرہ، مائیکروفون اور سیکیور کنٹیکسٹ',
    rowVoiceTitle: 'آواز اور اسپیچ ٹولز',
    rowVoiceDesc: 'صوتی ڈکٹیشن اور بول کر سنانے کی آواز',
    rowResetTitle: 'مقامی پروفائل ری سیٹ کریں',
    rowResetDesc: 'ترجیحات ری سیٹ کریں اور کیشے حذف کریں',
    aboutTitle: 'معلومات اور وسائل',
    aboutSub: 'سیکیورٹی رہنما خطوط اور ایپ کی تفصیلات',
    aboutApp: 'اسکیم شیلڈ AI کے بارے میں',
    aboutRubric: 'اسکیم شیلڈ خطرے کی اسکورنگ کا طریقہ (0–5)',
    aboutHelp: 'مدد اور سرکاری امدادی وسائل',
    aboutPrivacy: 'رازداری اور ڈیٹا کی حفاظت',
    aboutDisclaimer: 'ہیورسٹک دستبرداری',
    appVersion: 'ایپ ورژن 1.0.0 (ویب ایڈیشن)',
    footerTagline: 'آگاہی آپ کے دفاع کی پہلی لائن ہے۔',
    footerLegal: 'معلوماتی دھوکہ دہی کے دفاع کا گائیڈ · مقامی سیکیورٹی ساتھی'
  }
};

function applyInterfaceLanguage(lang) {
  const dict = I18N[lang] || I18N['en'];
  prefs.interfaceLanguage = I18N[lang] ? lang : 'en';

  const profileEl = $('profile');
  if (profileEl) {
    profileEl.dir = dict.isRTL ? 'rtl' : 'ltr';
    profileEl.classList.toggle('rtl-mode', !!dict.isRTL);
  }

  if ($('profile-header-title')) $('profile-header-title').textContent = dict.profileTitle;
  if ($('profile-header-sub')) $('profile-header-sub').textContent = dict.profileSubtitle;
  if ($('profile-email-badge') && !prefs.email?.trim()) $('profile-email-badge').textContent = dict.deviceLocalBadge;
  if ($('lbl-edit-profile-btn')) $('lbl-edit-profile-btn').textContent = dict.editProfile;
  if ($('lbl-settings-btn')) $('lbl-settings-btn').textContent = dict.settings;
  if ($('system-status-title')) $('system-status-title').textContent = dict.engineStatusTitle;
  if ($('tool-heuristics-name')) $('tool-heuristics-name').textContent = dict.heuristicsEngine;
  if ($('tool-heuristics-state')) $('tool-heuristics-state').textContent = dict.heuristicsActive;
  if ($('tool-gemini-name')) $('tool-gemini-name').textContent = dict.geminiAi;
  if ($('tool-camera-name')) $('tool-camera-name').textContent = dict.cameraGallery;
  if ($('tool-voice-name')) $('tool-voice-name').textContent = dict.voiceDictation;
  if ($('activity-overview-title')) $('activity-overview-title').textContent = dict.activityOverview;
  if ($('activity-overview-sub')) $('activity-overview-sub').textContent = dict.activityOverviewSub;
  if ($('lbl-total-scans')) $('lbl-total-scans').textContent = dict.totalScans;
  if ($('lbl-low-risk')) $('lbl-low-risk').textContent = dict.lowRisk;
  if ($('lbl-suspicious')) $('lbl-suspicious').textContent = dict.suspicious;
  if ($('lbl-high-risk')) $('lbl-high-risk').textContent = dict.highRisk;
  if ($('recent-activity-title')) $('recent-activity-title').textContent = dict.recentActivity;
  if ($('btn-goto-history')) $('btn-goto-history').textContent = dict.viewAll;
  if ($('security-summary-title')) $('security-summary-title').textContent = dict.securitySummary;
  if ($('security-summary-sub')) $('security-summary-sub').textContent = dict.securitySummarySub;
  if ($('lbl-total-scans-sec')) $('lbl-total-scans-sec').textContent = dict.totalScans;
  if ($('lbl-score-levels')) $('lbl-score-levels').textContent = dict.scoreLevels;
  if ($('lbl-high-threats')) $('lbl-high-threats').textContent = dict.highRiskThreats;
  if ($('lbl-last-date')) $('lbl-last-date').textContent = dict.lastScanDate;
  if ($('account-settings-title')) $('account-settings-title').textContent = dict.accountSettings;
  if ($('account-settings-sub')) $('account-settings-sub').textContent = dict.accountSettingsSub;
  if ($('lbl-row-edit-profile')) $('lbl-row-edit-profile').textContent = dict.rowEditProfileTitle;
  if ($('desc-row-edit-profile')) $('desc-row-edit-profile').textContent = dict.rowEditProfileDesc;
  if ($('lbl-row-language')) $('lbl-row-language').textContent = dict.rowLanguageTitle;
  if ($('lbl-row-privacy')) $('lbl-row-privacy').textContent = dict.rowPrivacyTitle;
  if ($('desc-row-privacy')) $('desc-row-privacy').textContent = dict.rowPrivacyDesc;
  if ($('lbl-row-appearance')) $('lbl-row-appearance').textContent = dict.rowAppearanceTitle;
  if ($('lbl-row-accessibility')) $('lbl-row-accessibility').textContent = dict.rowAccessibilityTitle;
  if ($('desc-row-accessibility')) $('desc-row-accessibility').textContent = dict.rowAccessibilityDesc;
  if ($('lbl-row-notifications')) $('lbl-row-notifications').textContent = dict.rowNotificationsTitle;
  if ($('desc-row-notifications')) $('desc-row-notifications').textContent = dict.rowNotificationsDesc;
  if ($('lbl-row-permissions')) $('lbl-row-permissions').textContent = dict.rowPermissionsTitle;
  if ($('desc-row-permissions')) $('desc-row-permissions').textContent = dict.rowPermissionsDesc;
  if ($('lbl-row-voice')) $('lbl-row-voice').textContent = dict.rowVoiceTitle;
  if ($('desc-row-voice')) $('desc-row-voice').textContent = dict.rowVoiceDesc;
  if ($('lbl-row-reset')) $('lbl-row-reset').textContent = dict.rowResetTitle;
  if ($('desc-row-reset')) $('desc-row-reset').textContent = dict.rowResetDesc;
  if ($('about-section-title')) $('about-section-title').textContent = dict.aboutTitle;
  if ($('about-section-sub')) $('about-section-sub').textContent = dict.aboutSub;
  if ($('about-app-title')) $('about-app-title').textContent = dict.aboutApp;
  if ($('about-rubric-title')) $('about-rubric-title').textContent = dict.aboutRubric;
  if ($('about-help-title')) $('about-help-title').textContent = dict.aboutHelp;
  if ($('about-privacy-title')) $('about-privacy-title').textContent = dict.aboutPrivacy;
  if ($('about-disclaimer-title')) $('about-disclaimer-title').textContent = dict.aboutDisclaimer;
  if ($('footer-app-version')) $('footer-app-version').textContent = dict.appVersion;
  if ($('footer-tagline')) $('footer-tagline').textContent = dict.footerTagline;
  if ($('footer-legal')) $('footer-legal').textContent = dict.footerLegal;

  if ($('current-language-label')) {
    const reportName = prefs.reportLanguage || prefs.language || 'English';
    const uiName = dict.langName;
    $('current-language-label').textContent = `${reportName} (AI Report) · ${uiName} (UI)`;
  }
}

// Text Size Engine
function applyTextSize(sizeChoice) {
  prefs.textSize = sizeChoice || 'normal';
  document.documentElement.classList.remove('text-size-normal', 'text-size-large', 'text-size-xlarge');
  document.documentElement.classList.add(`text-size-${prefs.textSize}`);
  if ($('current-textsize-label')) {
    const labels = { normal: 'Normal (100%)', large: 'Large (115%)', xlarge: 'Extra Large (130%)' };
    $('current-textsize-label').textContent = labels[prefs.textSize] || 'Normal (100%)';
  }
}

// Reduced Motion Engine
function applyReducedMotion(motionChoice) {
  prefs.reducedMotion = motionChoice || 'system';
  let shouldReduce = false;
  if (prefs.reducedMotion === 'reduce') {
    shouldReduce = true;
  } else if (prefs.reducedMotion === 'system') {
    shouldReduce = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  }
  document.documentElement.classList.toggle('reduce-motion', shouldReduce);
  if ($('current-motion-label')) {
    const labels = { system: 'System Match', reduce: 'Reduced Motion', 'no-preference': 'Allow Motion' };
    $('current-motion-label').textContent = labels[prefs.reducedMotion] || 'System Match';
  }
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
  window.matchMedia('(prefers-reduced-motion: reduce)').addEventListener('change', () => {
    if (prefs.reducedMotion === 'system') applyReducedMotion('system');
  });
}
applyTheme(prefs.theme || 'dark');
applyTextSize(prefs.textSize || 'normal');
applyReducedMotion(prefs.reducedMotion || 'system');
applyInterfaceLanguage(prefs.interfaceLanguage || 'en');

if ($('language')) {
  $('language').replaceChildren();
  for (const l of REPORT_LANGUAGES) {
    const o = document.createElement('option');
    o.textContent = `${l.name} (${l.native})`;
    o.value = l.name;
    $('language').append(o);
  }
  $('language').value = prefs.reportLanguage || prefs.language || 'English';
}
if ($('name')) $('name').value = prefs.name || '';
if ($('save-history')) $('save-history').checked = prefs.history !== false;
if ($('ai')) $('ai').checked = prefs.aiConsentDefault !== false;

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

// Standardized 0–5 Risk Score Display Helper
function formatRiskScoreDisplay(r, demoSuffix = '') {
  if (!r || typeof r !== 'object') return 'Unable';
  const rawScore = r.riskScore;
  const numericScore = Number(rawScore);
  const isUnable = r.assessed === false || rawScore === null || rawScore === undefined || !Number.isFinite(numericScore);
  const isRubric = r.scoringVersion === 'rubric-v1' || r.scoreMax === 5;
  let text = isUnable ? 'Unable' : isRubric ? `${numericScore}/5` : `Legacy ${numericScore}/100`;
  if (demoSuffix) text += demoSuffix;
  return text;
}
if (typeof globalThis !== 'undefined') globalThis.formatRiskScoreDisplay = formatRiskScoreDisplay;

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

  // Group scans by rubric version and level; do not average different scales
  const currentAssessed = h.filter(x => x.scoringVersion === 'rubric-v1' && x.assessed !== false && typeof x.riskScore === 'number');
  const levelCounts = [0, 1, 2, 3, 4, 5].map(lvl => currentAssessed.filter(x => x.riskScore === lvl).length);
  const legacyScans = h.filter(x => x.scoringVersion !== 'rubric-v1' && typeof x.riskScore === 'number' && x.riskScore !== null);
  const unassessedCount = h.filter(x => x.assessed === false || x.riskScore === null).length;

  if ($('sec-avg-score')) {
    if (currentAssessed.length === 0 && legacyScans.length === 0 && unassessedCount === 0) {
      $('sec-avg-score').textContent = '—';
    } else {
      $('sec-avg-score').textContent = levelCounts.map((count, lvl) => `L${lvl}:${count}`).join(' ');
    }
  }

  if ($('sec-score-breakdown')) {
    if (currentAssessed.length > 0 || legacyScans.length > 0 || unassessedCount > 0) {
      const parts = [];
      if (currentAssessed.length > 0) parts.push(`${currentAssessed.length} current (0–5)`);
      if (legacyScans.length > 0) parts.push(`${legacyScans.length} legacy (0–100)`);
      if (unassessedCount > 0) parts.push(`${unassessedCount} unassessed`);
      $('sec-score-breakdown').textContent = parts.join(' · ');
    } else {
      $('sec-score-breakdown').textContent = '';
    }
  }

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

  // Avatar handling (img vs initials)
  if (prefs.avatar) {
    if ($('profile-avatar-img')) {
      $('profile-avatar-img').src = prefs.avatar;
      $('profile-avatar-img').hidden = false;
    }
    if ($('profile-avatar-initials')) $('profile-avatar-initials').hidden = true;
  } else {
    if ($('profile-avatar-img')) {
      $('profile-avatar-img').hidden = true;
      $('profile-avatar-img').removeAttribute('src');
    }
    if ($('profile-avatar-initials')) {
      const parts = displayName.split(' ').filter(Boolean);
      const initials = parts.length > 1 ? (parts[0][0] + parts[1][0]).toUpperCase() : displayName.slice(0, 2).toUpperCase();
      $('profile-avatar-initials').textContent = initials || 'U';
      $('profile-avatar-initials').hidden = false;
    }
  }

  // Email badge only if supplied
  if ($('profile-email-badge')) {
    if (prefs.email?.trim()) {
      $('profile-email-badge').textContent = prefs.email.trim();
      $('profile-email-badge').className = 'profile-local-tag has-email';
    } else {
      $('profile-email-badge').textContent = I18N[prefs.interfaceLanguage]?.deviceLocalBadge || 'Device-Local Profile';
      $('profile-email-badge').className = 'profile-local-tag';
    }
  }

  if ($('current-language-label')) {
    const reportName = prefs.reportLanguage || prefs.language || 'English';
    const uiName = I18N[prefs.interfaceLanguage]?.langName || 'English';
    $('current-language-label').textContent = `${reportName} (AI Report) · ${uiName} (UI)`;
  }

  if ($('current-accessibility-label')) {
    const sizeLabels = { normal: 'Normal', large: 'Large', xlarge: 'Extra Large' };
    const motionLabels = { system: 'System', reduce: 'Reduced', 'no-preference': 'Standard' };
    $('current-accessibility-label').textContent = `${sizeLabels[prefs.textSize] || 'Normal'} text · ${motionLabels[prefs.reducedMotion] || 'System'} motion`;
  }

  applyInterfaceLanguage(prefs.interfaceLanguage);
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
    const scoreDisplay = formatRiskScoreDisplay(r, r.isDemo ? ' (Demo)' : '');
    const scoreBadge = element('span', scoreDisplay, `recent-item-score ${scoreClass}`);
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
let qrScanTimer = null;

function stopCamera() {
  if (qrScanTimer) {
    clearTimeout(qrScanTimer);
    qrScanTimer = null;
  }
  if (currentStream) {
    currentStream.getTracks().forEach(track => { try { track.stop(); } catch { } });
    currentStream = null;
  }
  const video = $('camera-video');
  if (video) {
    try { video.pause(); } catch { }
    video.srcObject = null;
  }
  if ($('camera-view')) $('camera-view').hidden = true;
  if ($('btn-camera-capture')) $('btn-camera-capture').disabled = true;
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

function startQrCameraScan() {
  if (qrScanTimer) {
    clearTimeout(qrScanTimer);
    qrScanTimer = null;
  }
  const video = $('camera-video');
  if (!video || !currentStream || type !== 'QR_CODE') return;

  const checkFrame = () => {
    if (!currentStream || type !== 'QR_CODE') return;
    if (video.readyState >= 2 && video.videoWidth > 0 && video.videoHeight > 0) {
      try {
        const offCanvas = document.createElement('canvas');
        offCanvas.width = video.videoWidth;
        offCanvas.height = video.videoHeight;
        const ctx = offCanvas.getContext('2d', { willReadFrequently: true });
        ctx.drawImage(video, 0, 0, offCanvas.width, offCanvas.height);
        const imgData = ctx.getImageData(0, 0, offCanvas.width, offCanvas.height);
        const decoder = typeof jsQR === 'function' ? jsQR : (typeof window !== 'undefined' ? window.jsQR : null);
        if (decoder) {
          if (typeof decoder.validateAndDecode === 'function') {
            const valRes = decoder.validateAndDecode(imgData.data, imgData.width, imgData.height, {
              inversionAttempts: 'attemptBoth'
            });
            if (valRes.status === 'MULTIPLE_QR') {
              stopCamera();
              handleRejectedQrImage(null, 'camera', valRes.error);
              return;
            }
            if (valRes.status === 'SUCCESS' && valRes.data) {
              const dataUrl = offCanvas.toDataURL('image/jpeg', 0.85);
              stopCamera();
              handleDecodedQr(valRes.data, dataUrl, 'camera');
              return;
            }
          } else {
            const code = decoder(imgData.data, imgData.width, imgData.height, {
              inversionAttempts: 'attemptBoth'
            });
            if (code && typeof code.data === 'string' && code.data.trim()) {
              const dataUrl = offCanvas.toDataURL('image/jpeg', 0.85);
              stopCamera();
              handleDecodedQr(code.data.trim(), dataUrl, 'camera');
              return;
            }
          }
        }
      } catch (err) {
        console.warn('Frame scan warning:', err);
      }
    }
    if (currentStream && type === 'QR_CODE') {
      qrScanTimer = setTimeout(checkFrame, 200);
    }
  };

  qrScanTimer = setTimeout(checkFrame, 400);
}

async function startCamera() {
  // Stop existing tracks first without hiding camera view
  if (currentStream) {
    currentStream.getTracks().forEach(track => { try { track.stop(); } catch { } });
    currentStream = null;
  }
  const video = $('camera-video');
  if (video) {
    try { video.pause(); } catch { }
    video.srcObject = null;
  }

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
    video.muted = true;
    video.playsInline = true;
    video.autoplay = true;
    video.srcObject = stream;

    try {
      await video.play();
    } catch (playErr) {
      console.warn('Video play deferred:', playErr);
    }

    // Enable capture once video stream produces valid dimensions
    const checkReady = () => {
      if (video.videoWidth > 0 && video.videoHeight > 0) {
        $('btn-camera-capture').disabled = false;
        if (type === 'QR_CODE') {
          startQrCameraScan();
        }
        return true;
      }
      return false;
    };

    if (!checkReady()) {
      video.onloadedmetadata = checkReady;
      video.onplaying = checkReady;
      setTimeout(checkReady, 350);
      setTimeout(checkReady, 1000);
    }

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
  if (currentStream) {
    currentStream.getTracks().forEach(track => { try { track.stop(); } catch { } });
    currentStream = null;
  }
  if (availableVideoDevices.length > 1) {
    currentDeviceIndex = (currentDeviceIndex + 1) % availableVideoDevices.length;
  }
  currentFacingMode = (currentFacingMode === 'environment' ? 'user' : 'environment');
  await startCamera();
}

function capturePhoto() {
  const video = $('camera-video');
  if (!video || !video.videoWidth || !video.videoHeight) {
    showCameraError('Camera is still preparing frame. Please wait a moment and try again.', false);
    return;
  }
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

  if (type === 'QR_CODE') {
    const imgData = ctx.getImageData(0, 0, w, h);
    const decoder = typeof jsQR === 'function' ? jsQR : (typeof window !== 'undefined' ? window.jsQR : null);
    let qrRes = null;
    if (decoder) {
      if (typeof decoder.validateAndDecode === 'function') {
        qrRes = decoder.validateAndDecode(imgData.data, imgData.width, imgData.height, {
          inversionAttempts: 'attemptBoth'
        });
      } else {
        const code = decoder(imgData.data, imgData.width, imgData.height, {
          inversionAttempts: 'attemptBoth'
        });
        qrRes = code && code.data ? { status: 'SUCCESS', data: code.data } : { status: 'UNREADABLE_QR', error: "Couldn't read this QR code. Try a clearer image." };
      }
    }
    if (qrRes && qrRes.status === 'SUCCESS' && qrRes.data) {
      handleDecodedQr(qrRes.data, dataUrl, 'camera');
    } else {
      const err = qrRes?.error || "Invalid image. Please upload an image containing a QR code.";
      handleRejectedQrImage(dataUrl, 'camera', err);
    }
  } else {
    setImage(dataUrl, 'camera');
  }
}

async function validateAndDecodeQrFromDataUrl(dataUrl) {
  return new Promise((resolve) => {
    const img = new Image();
    img.crossOrigin = 'anonymous';
    img.onload = async () => {
      try {
        if (typeof BarcodeDetector !== 'undefined') {
          try {
            const detector = new BarcodeDetector({ formats: ['qr_code'] });
            const detected = await detector.detect(img);
            if (detected.length > 1) {
              return resolve({ status: 'MULTIPLE_QR', error: 'Multiple QR codes detected. Please upload an image containing a single QR code.' });
            }
          } catch {}
        }
        const canvas = document.createElement('canvas');
        let w = img.naturalWidth || img.width;
        let h = img.naturalHeight || img.height;
        if (w > 2000 || h > 2000) {
          const maxDim = 2000;
          if (w > h) { h = Math.round((h * maxDim) / w); w = maxDim; }
          else { w = Math.round((w * maxDim) / h); h = maxDim; }
        }
        canvas.width = w;
        canvas.height = h;
        const ctx = canvas.getContext('2d', { willReadFrequently: true });
        if (!ctx) return resolve({ status: 'NO_QR', error: 'Invalid image. Please upload an image containing a QR code.' });
        ctx.drawImage(img, 0, 0, w, h);
        const imageData = ctx.getImageData(0, 0, w, h);
        const decoder = typeof jsQR === 'function' ? jsQR : (typeof window !== 'undefined' ? window.jsQR : null);
        if (!decoder) return resolve({ status: 'NO_QR', error: 'Invalid image. Please upload an image containing a QR code.' });
        if (typeof decoder.validateAndDecode === 'function') {
          return resolve(decoder.validateAndDecode(imageData.data, imageData.width, imageData.height, {
            inversionAttempts: 'attemptBoth'
          }));
        }
        const code = decoder(imageData.data, imageData.width, imageData.height, {
          inversionAttempts: 'attemptBoth'
        });
        if (code && typeof code.data === 'string' && code.data.trim()) {
          return resolve({ status: 'SUCCESS', data: code.data.trim() });
        }
        resolve({ status: 'NO_QR', error: 'Invalid image. Please upload an image containing a QR code.' });
      } catch {
        resolve({ status: 'NO_QR', error: 'Invalid image. Please upload an image containing a QR code.' });
      }
    };
    img.onerror = () => resolve({ status: 'NO_QR', error: 'Invalid image. Please upload an image containing a QR code.' });
    img.src = dataUrl;
  });
}

async function decodeQrFromDataUrl(dataUrl) {
  const res = await validateAndDecodeQrFromDataUrl(dataUrl);
  return res.status === 'SUCCESS' ? res.data : null;
}

function handleDecodedQr(decodedText, dataUrl, source = 'gallery') {
  image = dataUrl;
  imageSource = source;
  $('preview').src = dataUrl;
  $('preview-container').hidden = false;
  $('image-source-options').hidden = true;
  $('camera-view').hidden = true;
  $('camera-alert').hidden = true;
  $('error').textContent = '';
  $('preview-tag').textContent = source === 'camera' ? 'Scanned QR code ready' : 'Uploaded QR code ready';

  // Requirement 3: Show decoded content as plain text for review; never automatically open links or initiate payments
  if ($('qr-decoded-box')) $('qr-decoded-box').hidden = false;
  if ($('qr-decoded-content')) $('qr-decoded-content').textContent = decodedText;

  // Sync with content textarea
  if ($('content')) $('content').value = decodedText;
  if ($('chars')) $('chars').textContent = `${decodedText.length.toLocaleString()} / 15,000`;
  if ($('result')) $('result').hidden = true;
}

function handleRejectedQrImage(dataUrl, source = 'gallery', errorMessage) {
  image = null;
  imageSource = null;
  if ($('preview')) $('preview').removeAttribute('src');
  if ($('preview-container')) $('preview-container').hidden = true;
  if ($('image-source-options')) $('image-source-options').hidden = false;
  if ($('camera-view')) $('camera-view').hidden = true;
  if ($('camera-alert')) $('camera-alert').hidden = true;

  if ($('qr-decoded-box')) $('qr-decoded-box').hidden = true;
  if ($('qr-decoded-content')) $('qr-decoded-content').textContent = '';
  if ($('content')) $('content').value = '';
  if ($('chars')) $('chars').textContent = '0 / 15,000';
  if ($('result')) $('result').hidden = true;
  if ($('error')) $('error').textContent = errorMessage;
}

function handleFailedQrDecode(dataUrl, source = 'gallery', customMsg) {
  const msg = customMsg || "Couldn't read this QR code. Try a clearer image.";
  handleRejectedQrImage(dataUrl, source, msg);
}

if (typeof globalThis !== 'undefined') {
  globalThis.validateAndDecodeQr = function(imageData, options) {
    const decoder = typeof jsQR === 'function' ? jsQR : (typeof window !== 'undefined' ? window.jsQR : null);
    if (!decoder || typeof decoder.validateAndDecode !== 'function') {
      return { status: 'NO_QR', error: 'Invalid image. Please upload an image containing a QR code.' };
    }
    return decoder.validateAndDecode(imageData.data, imageData.width, imageData.height, options);
  };
}

function setImage(dataUrl, source = 'gallery') {
  image = dataUrl;
  imageSource = source;
  $('preview').src = dataUrl;
  $('preview-container').hidden = false;
  $('image-source-options').hidden = true;
  if ($('image-main-dropzone')) $('image-main-dropzone').hidden = true;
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
  if ($('image-main-dropzone')) $('image-main-dropzone').hidden = false;
  $('image-source-options').hidden = (type === 'IMAGE');
  $('camera-alert').hidden = true;
  if (type === 'QR_CODE') {
    if ($('qr-decoded-box')) $('qr-decoded-box').hidden = true;
    if ($('qr-decoded-content')) $('qr-decoded-content').textContent = '';
    if ($('content')) $('content').value = '';
    if ($('chars')) $('chars').textContent = '0 / 15,000';
    if ($('error')) $('error').textContent = '';
  }
}

async function handleImageFile(file, sourceName = 'gallery') {
  if (!file) return;
  if (file.size > 5000000 || !['image/png', 'image/jpeg', 'image/webp'].includes(file.type)) {
    $('error').textContent = 'Use a PNG, JPEG or WebP image up to 5 MB.';
    return;
  }
  try {
    const bitmap = await createImageBitmap(file);
    let dataUrl;
    const maxDim = 1600;
    if (bitmap.width > maxDim || bitmap.height > maxDim) {
      let w = bitmap.width;
      let h = bitmap.height;
      if (w > h) {
        h = Math.round((h * maxDim) / w);
        w = maxDim;
      } else {
        w = Math.round((w * maxDim) / h);
        h = maxDim;
      }
      const canvas = document.createElement('canvas');
      canvas.width = w;
      canvas.height = h;
      const ctx = canvas.getContext('2d');
      if (ctx) {
        ctx.imageSmoothingEnabled = true;
        ctx.imageSmoothingQuality = 'high';
        ctx.drawImage(bitmap, 0, 0, w, h);
        dataUrl = canvas.toDataURL(file.type === 'image/png' ? 'image/png' : 'image/jpeg', 0.90);
        if (file.type === 'image/png' && dataUrl && dataUrl.length > 6000000) {
          dataUrl = canvas.toDataURL('image/jpeg', 0.88);
        }
      }
    }
    bitmap.close();
    if (!dataUrl) {
      dataUrl = await new Promise((resolve, reject) => {
        const r = new FileReader();
        r.onload = () => resolve(r.result);
        r.onerror = reject;
        r.readAsDataURL(file);
      });
    }
    if (type === 'QR_CODE') {
      const qrRes = await validateAndDecodeQrFromDataUrl(dataUrl);
      if (qrRes && qrRes.status === 'SUCCESS' && qrRes.data) {
        handleDecodedQr(qrRes.data, dataUrl, sourceName);
      } else {
        const err = qrRes?.error || 'Invalid image. Please upload an image containing a QR code.';
        handleRejectedQrImage(dataUrl, sourceName, err);
      }
    } else {
      setImage(dataUrl, sourceName);
    }
  } catch {
    if (type === 'QR_CODE') {
      handleRejectedQrImage(null, sourceName, 'This image could not be read.');
    } else {
      $('error').textContent = 'This image could not be read.';
    }
  }
}

async function handleFileInput(inputEl, sourceName) {
  const file = inputEl.files?.[0];
  if (!file) return;
  await handleImageFile(file, sourceName);
}

// Camera & file input bindings
on('btn-take-photo', 'click', () => startCamera());
on('btn-open-gallery', 'click', () => $('gallery-input')?.click());
on('gallery-input', 'change', () => handleFileInput($('gallery-input'), 'gallery'));
on('image', 'change', () => handleFileInput($('image'), 'gallery'));
on('camera-fallback-input', 'change', () => handleFileInput($('camera-fallback-input'), 'camera'));
on('camera-alert-fallback', 'click', () => $('camera-fallback-input')?.click());
on('btn-camera-capture', 'click', () => capturePhoto());
on('btn-camera-cancel', 'click', () => {
  stopCamera();
  if (image) {
    $('preview-container').hidden = false;
    $('image-source-options').hidden = true;
    if ($('image-main-dropzone')) $('image-main-dropzone').hidden = true;
  } else {
    $('image-source-options').hidden = (type === 'IMAGE');
    if ($('image-main-dropzone')) $('image-main-dropzone').hidden = false;
  }
});
on('btn-camera-switch', 'click', () => switchCamera());
on('btn-retake', 'click', () => startCamera());
on('remove-image', 'click', () => clearImage());
on('btn-copy-qr-text', 'click', () => {
  const text = $('qr-decoded-content') ? $('qr-decoded-content').textContent : '';
  if (text && navigator.clipboard) {
    navigator.clipboard.writeText(text).then(() => {
      if ($('copy-qr-label')) $('copy-qr-label').textContent = 'Copied!';
      setTimeout(() => {
        if ($('copy-qr-label')) $('copy-qr-label').textContent = 'Copy text';
      }, 2000);
    }).catch(() => {});
  }
});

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

function syncNavIndicators(activePage) {
  document.querySelectorAll('.nav-tab').forEach(el => {
    const isAct = el.dataset.page === activePage;
    el.classList.toggle('active', isAct);
    if (typeof el.setAttribute === 'function') {
      if (isAct) el.setAttribute('aria-current', 'page');
      else if (typeof el.removeAttribute === 'function') el.removeAttribute('aria-current');
    }
  });
  document.querySelectorAll('.site-nav-link').forEach(el => {
    const href = el.getAttribute('href') || '';
    if (href.startsWith('#')) {
      const isAct = href.slice(1) === activePage;
      el.classList.toggle('active', isAct);
      if (typeof el.setAttribute === 'function') {
        if (isAct) el.setAttribute('aria-current', 'page');
        else if (typeof el.removeAttribute === 'function') el.removeAttribute('aria-current');
      }
    }
  });
}

function page(id, updateHash = true) {
  speechController.stop();
  stopCamera();
  if (typeof closeModal === 'function') closeModal();
  if (!VALID_PAGES.includes(id)) id = 'home';

  document.querySelectorAll('.page').forEach(el => el.hidden = el.id !== id);
  if ($('app-shell')) $('app-shell').hidden = (id === 'welcome');
  syncNavIndicators(id);

  // When navigating to scan page directly (not via openScanner), show selector view
  if (id === 'scan') {
    if ($('scan-selector-view')) $('scan-selector-view').hidden = false;
    if ($('scan-detail-view')) $('scan-detail-view').hidden = true;
  }

  if (id === 'history') renderHistory();
  if (id === 'home' || id === 'profile') updateAllStats();

  if (updateHash && location.hash.slice(1) !== id) {
    location.hash = id;
  }
  window.scrollTo({ top: 0, behavior: 'instant' });
}

// Open a specific scanner — shows the detail view, hides the selector cards
function openScanner(scannerType, updateHash = true) {
  if (!VALID_TYPES.includes(scannerType)) scannerType = 'URL';

  speechController.stop();
  stopCamera();
  if (typeof closeModal === 'function') closeModal();
  type = scannerType;

  // Make sure the scan section is visible
  document.querySelectorAll('.page').forEach(el => el.hidden = el.id !== 'scan');
  if ($('app-shell')) $('app-shell').hidden = false;
  syncNavIndicators('scan');

  // Switch sub-views
  if ($('scan-selector-view')) $('scan-selector-view').hidden = true;
  if ($('scan-detail-view')) $('scan-detail-view').hidden = false;

  // Update heading
  if ($('scanner-detail-title')) {
    $('scanner-detail-title').textContent = scannerTitles[scannerType] || scannerType;
  }

  // Configure form fields
  _configureForm(scannerType);

  const newHash = `scan/${scannerType}`;
  if (updateHash && location.hash.slice(1) !== newHash) {
    location.hash = newHash;
  }

  window.scrollTo({ top: 0, behavior: 'instant' });
  setTimeout(() => {
    if ($('scanner-detail-title')) {
      try { $('scanner-detail-title').focus(); } catch {}
    }
  }, 50);
}

// Return from scanner detail view to selector cards
function closeScannerView() {
  speechController.stop();
  stopCamera();
  if ($('scan-selector-view')) $('scan-selector-view').hidden = false;
  if ($('scan-detail-view')) $('scan-detail-view').hidden = true;
  if ($('result')) $('result').hidden = true;
  if ($('error')) $('error').textContent = '';
  syncNavIndicators('scan');
  navigateTo('scan');
  window.scrollTo({ top: 0, behavior: 'instant' });
}

// Current active mode for UPI module: 'VPA' | 'URI' | 'RECEIPT'
let currentUpiMode = 'VPA';
function switchUpiMode(mode) {
  currentUpiMode = mode;
  document.querySelectorAll('.upi-seg-btn').forEach(btn => {
    const isAct = btn.dataset.upiMode === mode;
    btn.classList.toggle('active', isAct);
    btn.setAttribute('aria-selected', isAct ? 'true' : 'false');
  });
  if ($('panel-upi-vpa')) $('panel-upi-vpa').hidden = (mode !== 'VPA');
  if ($('panel-upi-uri')) $('panel-upi-uri').hidden = (mode !== 'URI');
  if ($('panel-upi-receipt')) $('panel-upi-receipt').hidden = (mode !== 'RECEIPT');
  if ($('error')) $('error').textContent = '';

  if (mode === 'RECEIPT') {
    if ($('content')) $('content').value = image ? 'Payment receipt image upload' : '';
  } else if (mode === 'VPA') {
    if ($('upi-vpa-input') && $('content')) $('content').value = $('upi-vpa-input').value.trim();
    clearImage();
  } else if (mode === 'URI') {
    if ($('upi-uri-input') && $('content')) $('content').value = $('upi-uri-input').value.trim();
    clearImage();
  }
}

// Configure form fields and module layouts
function _configureForm(t) {
  if ($('content')) $('content').value = '';
  if ($('chars')) $('chars').textContent = '0 / 15,000';
  if ($('input-label') && meta[t]) $('input-label').textContent = meta[t][0];
  if ($('content') && meta[t]) $('content').placeholder = meta[t][1];
  if ($('upload-area')) $('upload-area').hidden = !['IMAGE', 'QR_CODE'].includes(t);
  if ($('qr-note')) $('qr-note').hidden = t !== 'QR_CODE';
  if ($('result')) {
    speechController.stop();
    $('result').hidden = true;
  }
  if ($('error')) $('error').textContent = '';
  if ($('ai')) $('ai').checked = prefs.aiConsentDefault !== false;

  // Toggle 5 distinct module UI views
  if ($('module-upi-container')) $('module-upi-container').hidden = (t !== 'PAYMENT');
  if ($('module-url-container')) $('module-url-container').hidden = (t !== 'URL');
  if ($('module-message-container')) $('module-message-container').hidden = (t !== 'MESSAGE');
  if ($('module-image-container')) $('module-image-container').hidden = (t !== 'IMAGE');
  if ($('module-qr-container')) $('module-qr-container').hidden = (t !== 'QR_CODE');

  // Reset module inputs
  if (t === 'PAYMENT') {
    switchUpiMode('VPA');
    if ($('upi-vpa-input')) $('upi-vpa-input').value = '';
    if ($('upi-uri-input')) $('upi-uri-input').value = '';
    if ($('upi-vpa-feedback')) $('upi-vpa-feedback').hidden = true;
    if ($('upi-uri-params-box')) $('upi-uri-params-box').hidden = true;
    if ($('upi-receipt-preview-wrap')) $('upi-receipt-preview-wrap').hidden = true;
    if ($('upi-receipt-dropzone')) $('upi-receipt-dropzone').hidden = false;
  } else if (t === 'URL') {
    if ($('url-main-input')) $('url-main-input').value = '';
    if ($('url-parser-card')) $('url-parser-card').hidden = true;
  } else if (t === 'MESSAGE') {
    if ($('msg-chat-input')) $('msg-chat-input').value = '';
    if ($('msg-char-counter')) $('msg-char-counter').textContent = '0 / 15,000 characters';
  } else if (t === 'IMAGE') {
    if ($('image-context-input')) $('image-context-input').value = '';
  }

  const isQr = (t === 'QR_CODE');
  const isImg = (t === 'IMAGE');
  if ($('scanform')) $('scanform').classList.toggle('is-qr-mode', isQr);
  if ($('qr-paste-section')) {
    $('qr-paste-section').hidden = !isQr;
    $('qr-paste-section').open = false;
  }
  if ($('qr-paste-summary')) $('qr-paste-summary').hidden = !isQr;
  if ($('qr-decoded-box')) $('qr-decoded-box').hidden = true;
  if ($('qr-decoded-content')) $('qr-decoded-content').textContent = '';

  const uploadLabelGroup = $('upload-area')?.querySelector?.('.upload-label-group');
  if (uploadLabelGroup) uploadLabelGroup.hidden = isImg;

  if (isQr) {
    if ($('upload-label-title')) $('upload-label-title').textContent = 'Scan or upload QR code';
    if ($('upload-label-sub')) $('upload-label-sub').textContent = 'Upload a QR screenshot or scan with your camera';
    if ($('btn-open-gallery-title')) $('btn-open-gallery-title').textContent = 'Upload QR image';
    if ($('btn-open-gallery-sub')) $('btn-open-gallery-sub').textContent = 'PNG, JPEG or WebP files';
    if ($('btn-take-photo-title')) $('btn-take-photo-title').textContent = 'Scan QR with camera';
    if ($('btn-take-photo-sub')) $('btn-take-photo-sub').textContent = 'Live camera viewfinder';
  } else if (isImg) {
    if ($('image-main-dropzone')) $('image-main-dropzone').hidden = false;
    if ($('upload-label-title')) $('upload-label-title').textContent = 'Photo or screenshot';
    if ($('upload-label-sub')) $('upload-label-sub').textContent = 'PNG, JPEG or WebP · up to 5 MB';
    if ($('btn-open-gallery-title')) $('btn-open-gallery-title').textContent = 'Upload from gallery';
    if ($('btn-open-gallery-sub')) $('btn-open-gallery-sub').textContent = 'Browse image files';
    if ($('btn-take-photo-title')) $('btn-take-photo-title').textContent = 'Take photo';
    if ($('btn-take-photo-sub')) $('btn-take-photo-sub').textContent = 'Live camera viewfinder';
  }

  clearImage();
}

function navigateTo(targetRoute) {
  if (location.hash.slice(1) === targetRoute) {
    navigateFromHash();
  } else {
    location.hash = targetRoute;
  }
}

// Parse hash and navigate to correct page or scanner
function navigateFromHash() {
  const hash = location.hash.slice(1);
  if (!hash) {
    if (!prefs.welcomeSeen) {
      page('welcome', false);
    } else {
      page('home', false);
    }
    return;
  }
  if (hash === 'scan') {
    page('scan', false);
  } else if (hash.startsWith('scan/')) {
    const scannerType = hash.slice(5).toUpperCase();
    if (VALID_TYPES.includes(scannerType)) {
      const isAlreadyOnScanner = !$('scan').hidden && !$('scan-detail-view').hidden && type === scannerType;
      if (!isAlreadyOnScanner) {
        openScanner(scannerType, false);
      }
    } else {
      page('scan', false);
    }
  } else if (hash === 'settings') {
    page('profile', false);
    setTimeout(() => {
      const s = $('profile-settings-section');
      if (s) s.scrollIntoView({ behavior: 'smooth' });
    }, 50);
  } else if (VALID_PAGES.includes(hash)) {
    page(hash, false);
  } else {
    page('home', false);
  }
}

document.querySelectorAll('.nav-tab').forEach(b => on(b, 'click', () => navigateTo(b.dataset.page)));
window.addEventListener('hashchange', navigateFromHash);

if ($('btn-profile-settings')) {
  $('btn-profile-settings').onclick = () => {
    const s = $('profile-settings-section');
    if (s) s.scrollIntoView({ behavior: 'smooth' });
  };
}

// Back-to-scan-center button
on('btn-back-to-scan', 'click', () => closeScannerView());

// Welcome & Demo Handlers
on('btn-welcome-start', 'click', () => {
  prefs.welcomeSeen = true;
  write('ss-preferences', prefs);
  navigateTo('home');
});

function startDemoMode() {
  isDemoMode = true;
  if ($('demo-banner')) $('demo-banner').hidden = false;
  navigateTo('home');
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
on('btn-hero-scan', 'click', () => navigateTo('scan'));
on('btn-hero-features', 'click', () => {
  const target = $('features-section');
  if (target) target.scrollIntoView({ behavior: 'smooth' });
});
on('btn-header-profile', 'click', () => navigateTo('profile'));
on('btn-goto-history', 'click', () => navigateTo('history'));

// Quick Analyzer Cards on Home — open the scanner directly
document.querySelectorAll('[data-target-type]').forEach(btn => {
  on(btn, 'click', () => navigateTo(`scan/${btn.dataset.targetType}`));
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

// Bind scanner card clicks to openScanner via unified router
document.querySelectorAll('#types [data-type]').forEach(b => on(b, 'click', () => navigateTo(`scan/${b.dataset.type}`)));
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
    const sampleVal = samples[type] || '';
    $('content').value = sampleVal;
    if ($('chars')) $('chars').textContent = `${sampleVal.length.toLocaleString()} / 15,000`;
    if (type === 'URL' && $('url-main-input')) {
      $('url-main-input').value = sampleVal;
      $('url-main-input').dispatchEvent(new Event('input'));
    } else if (type === 'MESSAGE' && $('msg-chat-input')) {
      $('msg-chat-input').value = sampleVal;
      $('msg-chat-input').dispatchEvent(new Event('input'));
    } else if (type === 'PAYMENT') {
      if (currentUpiMode === 'URI' && $('upi-uri-input')) {
        $('upi-uri-input').value = 'upi://pay?pa=refund.customercare@icici&pn=Support&am=500&cu=INR';
        $('upi-uri-input').dispatchEvent(new Event('input'));
      } else if ($('upi-vpa-input')) {
        switchUpiMode('VPA');
        $('upi-vpa-input').value = sampleVal;
        $('upi-vpa-input').dispatchEvent(new Event('input'));
      }
    } else if (type === 'IMAGE' && $('image-context-input')) {
      $('image-context-input').value = sampleVal;
    } else if (type === 'QR_CODE') {
      if ($('qr-decoded-box')) $('qr-decoded-box').hidden = false;
      if ($('qr-decoded-content')) $('qr-decoded-content').textContent = sampleVal;
      if ($('error')) $('error').textContent = '';
      if ($('result')) $('result').hidden = true;
    }
  }
});

function element(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (className) node.className = className;
  return node;
}

const SPEECH_LANG_CODES = {
  English: 'en-IN',
  Telugu: 'te-IN',
  Hindi: 'hi-IN',
  Tamil: 'ta-IN',
  Urdu: 'ur-PK',
  Kannada: 'kn-IN',
  Malayalam: 'ml-IN',
  Marathi: 'mr-IN',
  Bengali: 'bn-IN',
  Gujarati: 'gu-IN',
  Punjabi: 'pa-IN',
  Odia: 'or-IN',
  Assamese: 'as-IN',
  Nepali: 'ne-NP',
  Sanskrit: 'sa-IN',
  Maithili: 'mai-IN',
  Konkani: 'kok-IN',
  Sindhi: 'sd-IN'
};

function resolveSpeechLanguage(preferredLanguage, reportLanguages = REPORT_LANGUAGES) {
  if (!preferredLanguage) return 'en-IN';
  if (SPEECH_LANG_CODES[preferredLanguage]) return SPEECH_LANG_CODES[preferredLanguage];
  const entry = Array.isArray(reportLanguages)
    ? reportLanguages.find(l => l.name === preferredLanguage || l.code === preferredLanguage)
    : null;
  if (entry && entry.code) return SPEECH_LANG_CODES[entry.name] || entry.code;
  return 'en';
}

function buildSpeechIconNode(doc, kind) {
  const svgNs = 'http://www.w3.org/2000/svg';
  if (doc && typeof doc.createElementNS === 'function') {
    try {
      const svg = doc.createElementNS(svgNs, 'svg');
      svg.setAttribute('viewBox', '0 0 24 24');
      svg.setAttribute('width', '16');
      svg.setAttribute('height', '16');
      svg.setAttribute('aria-hidden', 'true');
      svg.setAttribute('class', 'speech-icon');
      svg.setAttribute('data-icon', kind);
      if (kind === 'stop') {
        svg.setAttribute('fill', 'currentColor');
        const rect = doc.createElementNS(svgNs, 'rect');
        rect.setAttribute('x', '6');
        rect.setAttribute('y', '6');
        rect.setAttribute('width', '12');
        rect.setAttribute('height', '12');
        rect.setAttribute('rx', '2');
        svg.appendChild(rect);
      } else {
        svg.setAttribute('fill', 'none');
        svg.setAttribute('stroke', 'currentColor');
        svg.setAttribute('stroke-width', '2');
        svg.setAttribute('stroke-linecap', 'round');
        svg.setAttribute('stroke-linejoin', 'round');
        const poly = doc.createElementNS(svgNs, 'polygon');
        poly.setAttribute('points', '11 5 6 9 2 9 2 15 6 15 11 19 11 5');
        const p1 = doc.createElementNS(svgNs, 'path');
        p1.setAttribute('d', 'M15.54 8.46a5 5 0 0 1 0 7.07');
        const p2 = doc.createElementNS(svgNs, 'path');
        p2.setAttribute('d', 'M19.07 4.93a10 10 0 0 1 0 14.14');
        svg.appendChild(poly);
        svg.appendChild(p1);
        svg.appendChild(p2);
      }
      return svg;
    } catch {
      // Fall back to text icon when running under minimal DOM mocks.
    }
  }
  const span = doc.createElement('span');
  span.className = 'speech-icon';
  span.setAttribute('aria-hidden', 'true');
  span.setAttribute('data-icon', kind);
  span.textContent = kind === 'stop' ? '⏹' : '🔊';
  return span;
}

function setSpeechButtonUI(button, {
  speaking,
  idleLabel = 'Read Aloud',
  speakingLabel = 'Stop Reading',
  doc = typeof document !== 'undefined' ? document : null
} = {}) {
  if (!button) return;
  const label = speaking ? speakingLabel : idleLabel;
  const iconKind = speaking ? 'stop' : 'speaker';

  if (button.classList && typeof button.classList.toggle === 'function') {
    button.classList.toggle('speaking', Boolean(speaking));
  }
  if (typeof button.setAttribute === 'function') {
    button.setAttribute('aria-pressed', speaking ? 'true' : 'false');
    button.setAttribute('data-speech-state', speaking ? 'speaking' : 'idle');
  }

  if (doc && typeof doc.createElement === 'function') {
    const icon = buildSpeechIconNode(doc, iconKind);
    const labelSpan = doc.createElement('span');
    labelSpan.className = 'speech-label';
    labelSpan.textContent = label;
    if (typeof button.replaceChildren === 'function') {
      button.replaceChildren(icon, labelSpan);
    } else {
      button.textContent = '';
      if (typeof button.appendChild === 'function') {
        button.appendChild(icon);
        button.appendChild(labelSpan);
      } else {
        button.textContent = label;
      }
    }
  } else {
    button.textContent = label;
  }
}

function createSpeechController(deps = {}) {
  const getWindow = () => (deps.window !== undefined ? deps.window : (typeof window !== 'undefined' ? window : undefined));
  const getDocument = () => (deps.document !== undefined ? deps.document : (typeof document !== 'undefined' ? document : undefined));
  const getUtteranceCtor = () => {
    if (deps.SpeechSynthesisUtterance !== undefined) return deps.SpeechSynthesisUtterance;
    const win = getWindow();
    if (win && typeof win.SpeechSynthesisUtterance === 'function') return win.SpeechSynthesisUtterance;
    if (typeof SpeechSynthesisUtterance === 'function') return SpeechSynthesisUtterance;
    return null;
  };
  const getSynth = () => {
    if (deps.speechSynthesis !== undefined) return deps.speechSynthesis;
    const win = getWindow();
    if (win && 'speechSynthesis' in win && win.speechSynthesis) return win.speechSynthesis;
    return null;
  };

  let isSpeaking = false;
  let activeToken = 0;
  let activeButton = null;
  let activeConfig = null;
  let activeObservers = [];

  function disconnectObservers() {
    for (const observer of activeObservers) {
      if (observer && typeof observer.disconnect === 'function') {
        try { observer.disconnect(); } catch { }
      }
    }
    activeObservers = [];
  }

  function showStatusMessage(statusEl, msg, onMessage) {
    if (statusEl) {
      statusEl.textContent = msg || '';
      if ('hidden' in statusEl) statusEl.hidden = !msg;
    }
    if (typeof onMessage === 'function' && msg) {
      onMessage(msg);
    }
  }

  function resetActiveUI() {
    disconnectObservers();
    if (activeButton) {
      setSpeechButtonUI(activeButton, {
        speaking: false,
        idleLabel: activeConfig?.idleLabel || 'Read Aloud',
        speakingLabel: activeConfig?.speakingLabel || 'Stop Reading',
        doc: getDocument()
      });
    }
    isSpeaking = false;
    activeButton = null;
    activeConfig = null;
  }

  function isSupported() {
    const synth = getSynth();
    const UtteranceCtor = getUtteranceCtor();
    return Boolean(
      synth &&
      typeof synth.speak === 'function' &&
      typeof synth.cancel === 'function' &&
      typeof UtteranceCtor === 'function'
    );
  }

  function selectVoice(synth, lang) {
    if (!synth || typeof synth.getVoices !== 'function' || !lang) return null;
    try {
      const voices = synth.getVoices();
      if (!Array.isArray(voices) || voices.length === 0) return null;
      const normalized = lang.toLowerCase();
      const base = normalized.split('-')[0];
      return (
        voices.find(v => typeof v?.lang === 'string' && v.lang.toLowerCase() === normalized) ||
        voices.find(v => typeof v?.lang === 'string' && v.lang.toLowerCase().startsWith(`${base}-`)) ||
        voices.find(v => typeof v?.lang === 'string' && v.lang.toLowerCase() === base) ||
        null
      );
    } catch {
      return null;
    }
  }

  function attachRemovalObservers(button, container) {
    const win = getWindow();
    const ObserverCtor = deps.MutationObserver || (win && win.MutationObserver) || (typeof MutationObserver === 'function' ? MutationObserver : null);
    if (typeof ObserverCtor !== 'function' || !container) return;

    const checkLifecycle = () => {
      if (!isSpeaking) return;
      const hidden = Boolean(container.hidden);
      const containerDisconnected = 'isConnected' in container && container.isConnected === false;
      const disconnected = button && 'isConnected' in button && button.isConnected === false;
      const removedFromContainer = button && typeof container.contains === 'function' && !container.contains(button);
      if (hidden || containerDisconnected || disconnected || removedFromContainer) {
        stop();
      }
    };

    try {
      const containerObserver = new ObserverCtor(checkLifecycle);
      containerObserver.observe(container, { childList: true, subtree: true, attributes: true, attributeFilter: ['hidden'] });
      activeObservers.push(containerObserver);

      if (container.parentNode && typeof container.parentNode === 'object') {
        const parentObserver = new ObserverCtor(checkLifecycle);
        parentObserver.observe(container.parentNode, { childList: true, subtree: false });
        activeObservers.push(parentObserver);
      }
    } catch {
      // Ignore observer errors in non-standard environments
    }
  }

  function stop() {
    const synth = getSynth();
    activeToken += 1;
    const wasSpeaking = isSpeaking;
    resetActiveUI();
    if (wasSpeaking && synth && typeof synth.cancel === 'function') {
      try { synth.cancel(); } catch { }
    }
    return wasSpeaking;
  }

  function start(text, options = {}) {
    const {
      button = null,
      container = null,
      statusEl = null,
      lang = 'en-IN',
      rate = 1,
      idleLabel = 'Read Aloud',
      speakingLabel = 'Stop Reading',
      onError = null
    } = options;

    if (!isSupported()) {
      stop();
      if (button) {
        setSpeechButtonUI(button, { speaking: false, idleLabel, speakingLabel, doc: getDocument() });
      }
      showStatusMessage(statusEl, 'Read Aloud is not supported in this browser.', onError);
      return false;
    }

    const cleanText = typeof text === 'string' ? text.trim() : String(text || '').trim();
    if (!cleanText) {
      stop();
      if (button) {
        setSpeechButtonUI(button, { speaking: false, idleLabel, speakingLabel, doc: getDocument() });
      }
      showStatusMessage(statusEl, 'Nothing available to read aloud.', onError);
      return false;
    }

    const synth = getSynth();
    const UtteranceCtor = getUtteranceCtor();

    // Prevent simultaneous speech utterances: invalidate stale callbacks and cancel active speech first.
    activeToken += 1;
    resetActiveUI();
    try { synth.cancel(); } catch { }

    showStatusMessage(statusEl, '', null);

    const token = activeToken;
    activeButton = button;
    activeConfig = { idleLabel, speakingLabel, statusEl };
    isSpeaking = true;

    if (button) {
      setSpeechButtonUI(button, { speaking: true, idleLabel, speakingLabel, doc: getDocument() });
    }
    if (button && container) {
      attachRemovalObservers(button, container);
    }

    const utterance = new UtteranceCtor(cleanText);
    utterance.lang = lang || 'en-IN';
    const numericRate = Number(rate);
    utterance.rate = Number.isFinite(numericRate) && numericRate > 0 ? Math.min(2, Math.max(0.5, numericRate)) : 1;

    const matchedVoice = selectVoice(synth, utterance.lang);
    if (matchedVoice) {
      try { utterance.voice = matchedVoice; } catch { }
    }

    utterance.onend = () => {
      if (token !== activeToken) return;
      resetActiveUI();
    };

    utterance.onerror = event => {
      if (token !== activeToken) return;
      resetActiveUI();
      const errCode = event && event.error;
      if (errCode && errCode !== 'canceled' && errCode !== 'interrupted') {
        showStatusMessage(statusEl, 'Could not play audio readout in this browser.', onError);
      }
    };

    try {
      synth.speak(utterance);
      return true;
    } catch {
      if (token === activeToken) {
        resetActiveUI();
      }
      showStatusMessage(statusEl, 'Could not start Read Aloud in this browser.', onError);
      return false;
    }
  }

  function toggle(text, options = {}) {
    const targetButton = options.button || null;
    if (isSpeaking && (!targetButton || activeButton === targetButton)) {
      stop();
      return false;
    }
    return start(text, options);
  }

  return {
    isSupported,
    isSpeaking: () => isSpeaking,
    getActiveButton: () => activeButton,
    start,
    stop,
    toggle
  };
}

const speechController = createSpeechController();
if (typeof globalThis !== 'undefined') {
  globalThis.createSpeechController = createSpeechController;
  globalThis.resolveSpeechLanguage = resolveSpeechLanguage;
  globalThis.setSpeechButtonUI = setSpeechButtonUI;
}
if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
  window.addEventListener('pagehide', () => speechController.stop());
}

function showResult(r) {
  speechController.stop();
  currentScanResult = r;
  const box = $('result');
  box.replaceChildren();

  const head = element('div', undefined, 'result-header');
  const badgeText = formatRiskScoreDisplay(r, (r.isDemo || isDemoMode) ? ' · Demo Example' : '');
  const scoreBadge = element('div', badgeText, `score-pill ${r.riskLevel === 'HIGH_RISK' ? 'high' : r.riskLevel === 'SUSPICIOUS' ? 'suspicious' : ''}`);

  const titleMeta = element('div', undefined, 'result-title-meta');
  const labelMap = { LOW: 'LOW INDICATORS', SUSPICIOUS: 'SUSPICIOUS INDICATORS', HIGH_RISK: 'HIGH RISK DETECTED', UNABLE: 'UNABLE TO ASSESS' };
  const engineBase = r.analysisEngine || 'ScamShield Engine';
  const engineLabel = r.model && !engineBase.includes(r.model) ? `${engineBase} · ${r.model}` : engineBase;
  titleMeta.append(
    element('div', labelMap[r.riskLevel] || 'ASSESSMENT', 'result-label'),
    element('p', engineLabel, 'engine-tag')
  );
  head.append(scoreBadge, titleMeta);
  box.append(head);

  if (r.scoreReason) {
    const reasonCard = element('div', undefined, 'result-reason-card');
    reasonCard.append(
      element('strong', 'Scoring Reason: '),
      element('span', r.scoreReason)
    );
    box.append(reasonCard);
  }

  box.append(element('p', r.explanation, 'result-explanation'));

  if (r.notice) {
    box.append(element('p', r.notice, 'result-notice'));
  }

  if (r.technicalDetails && typeof r.technicalDetails === 'object' && Object.keys(r.technicalDetails).length > 0) {
    const techCard = element('div', undefined, 'result-tech-card');
    techCard.append(element('h4', 'Technical Analysis Details', 'tech-details-title'));
    const techList = element('dl', undefined, 'tech-details-list');
    for (const [key, val] of Object.entries(r.technicalDetails)) {
      if (val === undefined || val === null || val === '') continue;
      const label = key.replace(/([A-Z])/g, ' $1').replace(/^./, s => s.toUpperCase());
      const dt = element('dt', label);
      const dd = element('dd', typeof val === 'object' ? JSON.stringify(val) : String(val));
      techList.append(dt, dd);
    }
    techCard.append(techList);
    box.append(techCard);
  }

  if (r.highlightedPhrases && Array.isArray(r.highlightedPhrases) && r.highlightedPhrases.length > 0) {
    const phrasesCard = element('div', undefined, 'result-phrases-card');
    phrasesCard.append(element('h4', 'Suspicious Phrases & Indicators Detected', 'phrases-title'));
    const phraseChips = element('div', undefined, 'phrase-chips-container');
    for (const phrase of r.highlightedPhrases) {
      phraseChips.append(element('span', `⚠ ${phrase}`, 'threat-highlight-chip'));
    }
    phrasesCard.append(phraseChips);
    box.append(phrasesCard);
  }

  const disclaimerCard = element('div', undefined, 'result-disclaimer-box');
  disclaimerCard.append(
    element(
      'p',
      'Automated assessment only. Results may be incorrect or incomplete. Verify independently before acting. A low score does not guarantee safety.',
      'result-disclaimer-text'
    )
  );
  const termsBtn = element('button', 'Terms of Use & Analysis Disclaimer', 'result-terms-btn');
  termsBtn.type = 'button';
  termsBtn.setAttribute('aria-label', 'Open Terms of Use & Analysis Disclaimer');
  termsBtn.onclick = () => openTermsModal();
  disclaimerCard.append(termsBtn);
  box.append(disclaimerCard);

  const rubricGuide = element('details', undefined, 'rubric-explanation-box');
  const rubricSummary = element('summary', 'What does my score mean?', 'rubric-summary');
  rubricGuide.append(rubricSummary);

  const rubricContent = element('div', undefined, 'rubric-content');
  rubricContent.append(
    element('h4', 'Explainable 0–5 Threat Scale Guide', 'rubric-title')
  );
  const levelsList = element('ul', undefined, 'rubric-levels-list');
  const rubricLevels = [
    { lvl: '0/5', desc: 'No configured warning indicators detected. Baseline content; does not independently verify sender identity, TLS certificates, domain ownership, reputation, or destination.' },
    { lvl: '1/5', desc: 'Exactly one weak indicator (e.g., urgency, unencrypted HTTP, encoded Punycode domain, or a shortened link) without stronger indicators. Punycode supports internationalized domains and does not prove lookalike spoofing.' },
    { lvl: '2/5', desc: 'Multiple distinct weak indicators OR one meaningful suspicious indicator (e.g., numeric IP host, misleading URL credentials, sensitive action domain). Two unrelated suspicious indicators without qualifying pressure or coercion do not qualify for level 3.' },
    { lvl: '3/5', desc: 'Advance-payment demand to receive a prize, refund, or job; OR a distinct meaningful suspicious indicator plus urgency, threat/coercion, or authority impersonation.' },
    { lvl: '4/5', desc: 'Direct request to disclose sensitive credentials (OTP, PIN, password, CVV) to another party, OR to grant remote device control.' },
    { lvl: '5/5', desc: 'Level-4 indicator combined with urgency, threat, impersonation, or a second distinct level-4 indicator.' }
  ];
  for (const rl of rubricLevels) {
    const li = element('li');
    li.append(element('strong', `${rl.lvl}: `), element('span', rl.desc));
    levelsList.append(li);
  }
  rubricContent.append(levelsList);
  rubricContent.append(element('p', 'Quoted evidence demonstrates its location within the supplied input, not that its threat classification is independently verified.', 'rubric-note'));
  rubricGuide.append(rubricContent);
  box.append(rubricGuide);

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

  if (r.limitations && Array.isArray(r.limitations) && r.limitations.length > 0) {
    const limitsBox = element('div', undefined, 'result-limitations-box');
    limitsBox.append(element('h4', 'Analysis Scope & Limitations', 'limitations-title'));
    const limitsList = element('ul', undefined, 'limitations-list');
    for (const lim of r.limitations) {
      limitsList.append(element('li', lim));
    }
    limitsBox.append(limitsList);
    box.append(limitsBox);
  }

  const actions = element('div', undefined, 'result-actions');
  const download = element('button', 'Download Report', 'btn-secondary');
  download.type = 'button';
  download.onclick = () => downloadJSON(r, 'scamshield-report.json');
  actions.append(download);

  const speak = element('button', undefined, 'btn-secondary btn-read-aloud');
  speak.type = 'button';
  setSpeechButtonUI(speak, { speaking: false });

  const speechStatus = element('p', '', 'speech-status');
  speechStatus.setAttribute('role', 'status');
  speechStatus.setAttribute('aria-live', 'polite');
  speechStatus.hidden = true;

  const speechText = [r.explanation, ...(Array.isArray(r.recommendations) ? r.recommendations : [])]
    .filter(part => typeof part === 'string' && part.trim().length > 0)
    .join('. ');

  speak.onclick = () => {
    speechController.toggle(speechText, {
      button: speak,
      container: box,
      statusEl: speechStatus,
      lang: resolveSpeechLanguage(prefs.reportLanguage || prefs.language),
      rate: prefs.speechRate || 1,
      idleLabel: 'Read Aloud',
      speakingLabel: 'Stop Reading',
      onError: msg => {
        if ($('error') && !speechStatus.isConnected) $('error').textContent = msg;
      }
    });
  };
  actions.append(speak);

  const reportBtn = element('button', 'Report suspected scam', 'btn-secondary btn-report-scam');
  reportBtn.type = 'button';
  reportBtn.setAttribute('aria-label', 'Report suspected scam to official Indian authorities');
  reportBtn.onclick = () => openReportModal(r);
  actions.append(reportBtn);

  box.append(actions, speechStatus);

  box.hidden = false;
  box.focus();
  box.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

function maskSensitiveNumbers(text) {
  if (typeof text !== 'string') return '';
  return text.replace(/\b(?:\d[ -]*?){13,19}\b/g, m => {
    const compact = m.replace(/[ -]/g, '');
    return `${compact.slice(0, 4)} •••• •••• ${compact.slice(-4)}`;
  });
}

function sanitizeHistoryEntry(result, rawPreview, isDemo = false) {
  const safeResult = { ...(result || {}) };
  delete safeResult.image;
  delete safeResult.imageBase64;
  delete safeResult.imageData;
  delete safeResult.imagePreviewUrl;
  delete safeResult.fullInput;

  const previewSource = typeof rawPreview === 'string' && rawPreview.trim()
    ? rawPreview
    : (typeof safeResult.inputPreview === 'string' ? safeResult.inputPreview : '');

  safeResult.inputPreview = maskSensitiveNumbers(previewSource).slice(0, 160);
  if (Array.isArray(safeResult.signals)) {
    safeResult.signals = safeResult.signals.map(sig => (
      sig && typeof sig === 'object'
        ? { ...sig, evidence: typeof sig.evidence === 'string' ? maskSensitiveNumbers(sig.evidence) : sig.evidence }
        : sig
    ));
  }
  if (Array.isArray(safeResult.highlightedPhrases)) {
    safeResult.highlightedPhrases = safeResult.highlightedPhrases.map(p => (
      typeof p === 'string' ? maskSensitiveNumbers(p) : p
    ));
  }
  safeResult.isDemo = Boolean(isDemo);
  return safeResult;
}
if (typeof globalThis !== 'undefined') {
  globalThis.maskSensitiveNumbers = maskSensitiveNumbers;
  globalThis.sanitizeHistoryEntry = sanitizeHistoryEntry;
}

const interactiveSelectors = '[data-type],#content,#image,#gallery-input,#camera-fallback-input,#remove-image,#btn-take-photo,#btn-open-gallery,#btn-retake,#sample,#ai,#voice,.scanner-card,#btn-copy-qr-text,.upi-seg-btn,#btn-upi-receipt-file,#btn-remove-receipt,#url-main-input,#msg-chat-input,#btn-clear-msg,#btn-image-browse,#btn-image-camera,#btn-qr-mode-camera,#btn-qr-mode-upload';

on('scanform', 'submit', async event => {
  event.preventDefault();
  if (busy) return;
  if ($('error')) $('error').textContent = '';

  // Synchronize dedicated module inputs into content or image
  if (type === 'PAYMENT') {
    if (currentUpiMode === 'VPA' && $('upi-vpa-input')) {
      if ($('content')) $('content').value = $('upi-vpa-input').value.trim();
      image = null;
    } else if (currentUpiMode === 'URI' && $('upi-uri-input')) {
      if ($('content')) $('content').value = $('upi-uri-input').value.trim();
      image = null;
    } else if (currentUpiMode === 'RECEIPT') {
      if (!image) {
        if ($('error')) $('error').textContent = 'Please upload a payment receipt screenshot (PNG, JPEG or WebP up to 5 MB).';
        return;
      }
      if ($('content')) $('content').value = 'Payment receipt image upload';
    }
  } else if (type === 'URL' && $('url-main-input')) {
    if ($('content')) $('content').value = $('url-main-input').value.trim();
  } else if (type === 'MESSAGE' && $('msg-chat-input')) {
    if ($('content')) $('content').value = $('msg-chat-input').value.trim();
  } else if (type === 'IMAGE' && $('image-context-input')) {
    if ($('content')) $('content').value = $('image-context-input').value.trim();
  }

  const content = $('content') ? $('content').value.trim() : '';

  // Module-specific frontend input validation
  if (type === 'QR_CODE') {
    if (!content) {
      if ($('error')) $('error').textContent = image ? 'Couldn’t read this QR code. Try a clearer image.' : 'Upload or scan a QR code, or paste its contents.';
      return;
    }
  } else if (type === 'URL') {
    if (!content) {
      if ($('error')) $('error').textContent = 'Enter a website URL to analyze.';
      return;
    }
    // Reject non-http/https, UPI, or spaces while allowing valid domains and public IPv4 URLs
    const looksLikeDomainOrIp = /^(https?:\/\/|[a-zA-Z0-9.\-_]+\.[a-z]{2,}|\d{1,3}(?:\.\d{1,3}){3}(?:[:/?#]|$))/i.test(content);
    if (!looksLikeDomainOrIp || content.includes(' ') || /^(javascript|data|file):/i.test(content)) {
      if ($('error')) $('error').textContent = 'Enter a valid HTTP or HTTPS website URL (e.g., https://example.com).';
      return;
    }
  } else if (type === 'PAYMENT' && !image) {
    if (!content) {
      if ($('error')) $('error').textContent = 'Enter a UPI address, payment link, or upload a payment receipt.';
      return;
    }
    if (!content.includes('@') && !/^upi:\/\//i.test(content)) {
      if ($('error')) $('error').textContent = 'Enter a valid UPI address such as merchant@bank, or a upi://pay URI.';
      return;
    }
  } else if (type === 'MESSAGE') {
    if (!content) {
      if ($('error')) $('error').textContent = 'Paste or type a message to analyze.';
      return;
    }
  } else if (type === 'IMAGE' && !image) {
    if ($('error')) $('error').textContent = 'Upload an image or take a photo, or use the message scanner for text.';
    return;
  }

  if (!content && !image) {
    if ($('error')) $('error').textContent = 'Add content or a photo to check.';
    return;
  }

  speechController.stop();
  busy = true;
  if ($('analyze')) {
    $('analyze').disabled = true;
    const labelSpan = $('analyze').querySelector?.('span');
    if (labelSpan) labelSpan.textContent = 'Reviewing indicators…';
    else $('analyze').textContent = 'Reviewing indicators…';
  }
  document.querySelectorAll(interactiveSelectors).forEach(el => el.disabled = true);

  try {
    const useAI = $('ai') ? $('ai').checked : false;
    // For QR_CODE: content was decoded locally, do not send image to prevent Gemini guessing pixels
    const imagePayload = (type === 'QR_CODE') ? undefined : image;
    let res;
    let targetEndpoint = ANALYZE_ENDPOINT;
    try {
      const apiCall = await fetchApi('/api/analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          type,
          scanType: type,
          content,
          text: content,
          image: imagePayload,
          useAI,
          language: prefs.reportLanguage || prefs.language
        }),
        signal: AbortSignal.timeout(45000)
      });
      res = apiCall.res;
      targetEndpoint = apiCall.endpoint;
    } catch (fetchErr) {
      const failedUrl = fetchErr?.endpoint || ANALYZE_ENDPOINT;
      const errDetail = fetchErr?.message ? ` (${fetchErr.message})` : '';
      if (fetchErr.name === 'TimeoutError' || fetchErr.name === 'AbortError') {
        throw new Error(`Request Timeout: The analysis server at ${failedUrl} took longer than 45 seconds to respond${errDetail}.`);
      }
      if (typeof navigator !== 'undefined' && !navigator.onLine) {
        throw new Error(`Network Connection Failure: Offline while requesting ${failedUrl}${errDetail}. Check your internet connection.`);
      }
      throw new Error(`Network Connection Failure: Unable to reach ${failedUrl}${errDetail}.`);
    }

    if (!res.ok) {
      let serverErrorMsg = '';
      try {
        const errJson = await res.json();
        serverErrorMsg = errJson.error || errJson.message || '';
      } catch {
        try {
          serverErrorMsg = (await res.text()).slice(0, 300).trim();
        } catch { }
      }

      const statusPrefix = `HTTP ${res.status}${res.statusText ? ' ' + res.statusText : ''}`;
      if (res.status === 400) {
        throw new Error(serverErrorMsg ? `${statusPrefix}: ${serverErrorMsg}` : `${statusPrefix}: Validation Error — the submitted content or image format is invalid.`);
      }
      if (res.status === 403) {
        throw new Error(serverErrorMsg ? `${statusPrefix}: ${serverErrorMsg}` : `${statusPrefix}: Access Forbidden — request was rejected by server origin policy.`);
      }
      if (res.status === 413) {
        throw new Error(serverErrorMsg ? `${statusPrefix}: ${serverErrorMsg}` : `${statusPrefix}: File Too Large — the image or request payload exceeds the maximum 5 MB limit.`);
      }
      if (res.status === 415) {
        throw new Error(serverErrorMsg ? `${statusPrefix}: ${serverErrorMsg}` : `${statusPrefix}: Unsupported Media — server requires application/json content.`);
      }
      if (res.status === 429) {
        throw new Error(serverErrorMsg ? `${statusPrefix}: ${serverErrorMsg}` : `${statusPrefix}: Rate Limited — too many scan requests from your IP. Please wait a minute before scanning again.`);
      }
      if (res.status === 502 || res.status === 504) {
        throw new Error(`${statusPrefix}: Gateway Error — backend service at ${targetEndpoint} is waking up, unreachable, or timed out.`);
      }
      if (res.status >= 500) {
        throw new Error(serverErrorMsg ? `${statusPrefix}: ${serverErrorMsg}` : `${statusPrefix}: Internal server error during analysis at ${targetEndpoint}.`);
      }
      throw new Error(serverErrorMsg ? `${statusPrefix}: ${serverErrorMsg}` : `${statusPrefix} Analysis Error from ${targetEndpoint}`);
    }

    let r;
    try {
      r = await res.json();
    } catch {
      throw new Error('Invalid Server Response: Received malformed JSON from analysis API.');
    }

    if (prefs.history !== false) {
      const rawPreview = (type === 'QR_CODE') ? (content.slice(0, 160) || 'Decoded QR code') : (image ? (imageSource === 'camera' ? 'Captured photo' : 'Uploaded image') : (content.slice(0, 160) || `${type} scan`));
      const saved = sanitizeHistoryEntry(r, rawPreview, isDemoMode);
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
      $('error').textContent = e.message || 'An unexpected error occurred during scan.';
    }
  } finally {
    busy = false;
    if ($('analyze')) {
      $('analyze').disabled = false;
      const labelSpan = $('analyze').querySelector?.('span');
      if (labelSpan) labelSpan.textContent = 'Check for scam indicators';
      else $('analyze').textContent = 'Check for scam indicators →';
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
    const brandIcon = element('img', undefined, 'empty-state-shield');
    brandIcon.src = '/assets/branding/logo-symbol-transparent-64.png';
    brandIcon.alt = 'ScamShield AI';
    emptyBox.append(
      brandIcon,
      element('p', 'No scans saved yet on this browser.'),
      element(
        'small',
        prefs.history === false && !isDemoMode
          ? 'History saving is currently paused in Privacy & Security settings.'
          : 'Checks you perform with history enabled will appear here.'
      )
    );
    list.append(emptyBox);
    return;
  }

  const filtered = getFilteredHistory();
  if (!filtered.length) {
    const noMatchBox = element('div', undefined, 'empty-history-box');
    const brandIcon = element('img', undefined, 'empty-state-shield');
    brandIcon.src = '/assets/branding/logo-symbol-transparent-64.png';
    brandIcon.alt = 'ScamShield AI';
    noMatchBox.append(
      brandIcon,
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
    const histScoreText = formatRiskScoreDisplay(r, r.isDemo ? ' [Demo]' : '');
    right.append(
      element('span', histScoreText, `history-score-display ${scoreClass}`),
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

// API Server Status (handled via updateConnectivityStatus using STATUS_ENDPOINT)

let lastActiveElement = null;

function getModalFocusableElements() {
  const modal = $('settings-modal');
  if (!modal || typeof modal.querySelectorAll !== 'function') return [];
  return [...modal.querySelectorAll('button:not([disabled]), input:not([disabled]):not([type="hidden"]), select:not([disabled]), textarea:not([disabled]), a[href], [tabindex]:not([tabindex="-1"])')];
}

// SETTINGS MODALS (Seventh Screenshot Navigation Rows)
function openModal(title, contentElement) {
  lastActiveElement = document.activeElement;
  $('modal-title').textContent = title;
  const body = $('modal-body');
  body.replaceChildren(contentElement);
  $('settings-modal').hidden = false;
  if ($('app-shell')) {
    $('app-shell').setAttribute?.('aria-hidden', 'true');
    if ('inert' in $('app-shell')) $('app-shell').inert = true;
  }
  document.body.style.overflow = 'hidden';
  const firstFocusable = $('settings-modal').querySelector('input, select, button, [tabindex]:not([tabindex="-1"])');
  if (firstFocusable) firstFocusable.focus();
}

function closeModal() {
  const activeSpeechBtn = speechController.getActiveButton();
  if (activeSpeechBtn && $('settings-modal') && typeof $('settings-modal').contains === 'function' && $('settings-modal').contains(activeSpeechBtn)) {
    speechController.stop();
  }
  $('settings-modal').hidden = true;
  if ($('app-shell')) {
    $('app-shell').removeAttribute?.('aria-hidden');
    if ('inert' in $('app-shell')) $('app-shell').inert = false;
  }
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
  const modal = $('settings-modal');
  if (!modal || modal.hidden) return;
  if (e.key === 'Escape') {
    closeModal();
    return;
  }
  if (e.key === 'Tab') {
    const focusables = getModalFocusableElements();
    if (!focusables.length) return;
    const first = focusables[0];
    const last = focusables[focusables.length - 1];
    if (e.shiftKey && document.activeElement === first) {
      e.preventDefault();
      last.focus();
    } else if (!e.shiftKey && document.activeElement === last) {
      e.preventDefault();
      first.focus();
    }
  }
});

// 1. Edit Profile Panel
function getEditProfilePanel() {
  const wrap = element('div');

  // Device-Local Profile Notice
  const notice = element('div', undefined, 'local-profile-badge-banner');
  notice.append(
    element('span', 'ℹ️'),
    element('span', 'Device-Local Profile: Stored on this device only. No account login, cloud sync, or server retention.')
  );
  wrap.append(notice);

  // Avatar Picker
  let pendingAvatar = prefs.avatar;
  const avatarWrap = element('div', undefined, 'avatar-picker-wrap');
  const avatarCircle = element('div', undefined, 'avatar-preview-circle');
  const avatarImg = element('img');
  const avatarInitials = element('span');

  function updateAvatarPreview() {
    if (pendingAvatar) {
      avatarImg.src = pendingAvatar;
      avatarImg.hidden = false;
      avatarInitials.hidden = true;
    } else {
      avatarImg.hidden = true;
      avatarImg.removeAttribute('src');
      const dName = nameInput ? nameInput.value.trim() : (prefs.name || 'Local User');
      const parts = dName.split(' ').filter(Boolean);
      avatarInitials.textContent = parts.length > 1 ? (parts[0][0] + parts[1][0]).toUpperCase() : (dName.slice(0, 2).toUpperCase() || 'U');
      avatarInitials.hidden = false;
    }
  }

  avatarCircle.append(avatarImg, avatarInitials);

  const avatarControls = element('div', undefined, 'avatar-controls');
  const fileInput = element('input');
  fileInput.type = 'file';
  fileInput.accept = 'image/png,image/jpeg,image/webp';
  fileInput.style.display = 'none';

  const uploadBtn = element('button', 'Choose Avatar Photo', 'btn-secondary small');
  uploadBtn.type = 'button';
  uploadBtn.onclick = () => fileInput.click();

  const removeAvatarBtn = element('button', 'Remove Avatar', 'btn-text small');
  removeAvatarBtn.type = 'button';
  removeAvatarBtn.style.color = '#F87171';
  removeAvatarBtn.onclick = () => {
    pendingAvatar = null;
    fileInput.value = '';
    avatarError.textContent = '';
    updateAvatarPreview();
  };

  const avatarError = element('p', '', 'field-hint');
  avatarError.style.color = '#F87171';
  avatarError.style.marginTop = '4px';

  fileInput.onchange = () => {
    avatarError.textContent = '';
    const file = fileInput.files && fileInput.files[0];
    if (!file) return;
    const allowed = ['image/png', 'image/jpeg', 'image/webp'];
    if (!allowed.includes(file.type)) {
      avatarError.textContent = 'Invalid file type. Please choose a JPEG, PNG, or WebP image.';
      fileInput.value = '';
      return;
    }
    if (file.size > 2 * 1024 * 1024) {
      avatarError.textContent = 'Image exceeds 2 MB limit. Please select a smaller photo.';
      fileInput.value = '';
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      pendingAvatar = reader.result;
      updateAvatarPreview();
    };
    reader.onerror = () => {
      avatarError.textContent = 'Could not load image file.';
    };
    reader.readAsDataURL(file);
  };

  const btnRow = element('div');
  btnRow.style.display = 'flex';
  btnRow.style.gap = '8px';
  btnRow.style.alignItems = 'center';
  btnRow.append(uploadBtn, removeAvatarBtn);

  avatarControls.append(
    element('label', 'Profile Avatar (PNG/JPEG/WebP, max 2MB)'),
    btnRow,
    avatarError,
    fileInput
  );
  avatarWrap.append(avatarCircle, avatarControls);
  wrap.append(avatarWrap);

  // Display Name
  const group1 = element('div', undefined, 'modal-field-group');
  group1.append(element('label', 'Display Name'));
  const nameInput = element('input');
  nameInput.type = 'text';
  nameInput.value = prefs.name || '';
  nameInput.placeholder = 'e.g. Alex Doe';
  nameInput.maxLength = 60;
  nameInput.oninput = () => updateAvatarPreview();
  group1.append(nameInput);

  // Email (Optional)
  const group2 = element('div', undefined, 'modal-field-group');
  group2.append(element('label', 'Contact / Report Email (Optional)'));
  const emailInput = element('input');
  emailInput.type = 'text';
  emailInput.value = prefs.email || '';
  emailInput.placeholder = 'e.g. user@example.com';
  emailInput.maxLength = 80;
  const hint = element('p', 'Displayed on exported PDF/JSON reports. Stored device-locally only.', 'field-hint');
  group2.append(emailInput, hint);

  // Preferred Language
  const group3 = element('div', undefined, 'modal-field-group');
  group3.append(element('label', 'Preferred AI Report Language'));
  const langSel = element('select');
  for (const l of REPORT_LANGUAGES) {
    const opt = element('option', `${l.name} (${l.native})`);
    opt.value = l.name;
    if (l.name === (prefs.reportLanguage || prefs.language || 'English')) opt.selected = true;
    langSel.append(opt);
  }
  group3.append(langSel);

  updateAvatarPreview();

  const saveBtn = element('button', 'Save Profile', 'btn-primary full-width');
  saveBtn.type = 'button';
  saveBtn.onclick = () => {
    prefs.name = nameInput.value.trim();
    prefs.email = emailInput.value.trim();
    prefs.avatar = pendingAvatar;
    prefs.reportLanguage = langSel.value;
    prefs.language = langSel.value;
    if ($('name')) $('name').value = prefs.name;
    if ($('language')) $('language').value = prefs.language;
    write('ss-preferences', prefs);
    updateAllStats();
    closeModal();
  };
  wrap.append(group1, group2, group3, saveBtn);
  return wrap;
}

// 2. Language Panel (Searchable 50+ languages & Interface Language)
function getLanguagePanel() {
  const wrap = element('div');

  // Interface Language
  const groupUI = element('div', undefined, 'modal-field-group');
  groupUI.append(element('label', 'App Interface Language'));
  const uiSel = element('select');
  const uiOptions = [
    { code: 'en', name: 'English (Full Translation)' },
    { code: 'te', name: 'తెలుగు — Telugu (Full Translation)' },
    { code: 'hi', name: 'हिन्दी — Hindi (Full Translation)' },
    { code: 'ur', name: 'اردو — Urdu (RTL Translation)' }
  ];
  for (const opt of uiOptions) {
    const o = element('option', opt.name);
    o.value = opt.code;
    if (opt.code === (prefs.interfaceLanguage || 'en')) o.selected = true;
    uiSel.append(o);
  }
  const uiNote = element('p', 'Settings and Profile are translated into English, Telugu, Hindi, and Urdu. Other app sections and untranslated interface choices display in English.', 'field-hint');
  groupUI.append(uiSel, uiNote);
  wrap.append(groupUI);

  // AI Report Language (Searchable 50+ languages)
  const groupReport = element('div', undefined, 'modal-field-group');
  groupReport.append(element('label', 'AI Threat Explanation Language (50+ Supported)'));

  const searchBox = element('div', undefined, 'lang-search-box');
  const searchInput = element('input', undefined, 'lang-search-input');
  searchInput.type = 'search';
  searchInput.placeholder = 'Search 50+ languages (e.g. Telugu, हिन्दी, Tamil, Urdu, Odia)…';
  searchBox.append(searchInput);

  const listContainer = element('div', undefined, 'lang-list-container');
  let selectedLang = prefs.reportLanguage || prefs.language || 'English';

  function renderList(query = '') {
    listContainer.replaceChildren();
    const q = query.trim().toLowerCase();
    const filtered = REPORT_LANGUAGES.filter(l => 
      l.name.toLowerCase().includes(q) || 
      l.native.toLowerCase().includes(q) ||
      l.code.toLowerCase().includes(q)
    );

    if (filtered.length === 0) {
      const empty = element('div', 'No matching languages found.', 'empty-history-box');
      empty.style.padding = '12px';
      listContainer.append(empty);
      return;
    }

    for (const l of filtered) {
      const btn = element('button', undefined, `lang-item-btn ${selectedLang === l.name ? 'selected' : ''}`);
      btn.type = 'button';
      const nameSpan = element('span', l.name);
      const nativeSpan = element('span', l.native, 'lang-native-name');
      btn.append(nameSpan, nativeSpan);
      btn.onclick = () => {
        selectedLang = l.name;
        renderList(searchInput.value);
      };
      listContainer.append(btn);
    }
  }

  searchInput.oninput = () => renderList(searchInput.value);
  renderList();

  const reportNote = element('p', 'Gemini AI evaluates threats and responds with explanations and recommendations in your selected language. If offline or using local heuristics fallback, rule descriptions remain in English.', 'field-hint');

  groupReport.append(searchBox, listContainer, reportNote);
  wrap.append(groupReport);

  const saveBtn = element('button', 'Apply Language Settings', 'btn-primary full-width');
  saveBtn.type = 'button';
  saveBtn.onclick = () => {
    prefs.interfaceLanguage = uiSel.value;
    prefs.reportLanguage = selectedLang;
    prefs.language = selectedLang;
    if ($('language')) $('language').value = selectedLang;
    write('ss-preferences', prefs);
    applyInterfaceLanguage(prefs.interfaceLanguage);
    updateAllStats();
    closeModal();
  };
  wrap.append(saveBtn);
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
    element('small', 'Saves input previews and risk scores on this browser. When unchecked, no new scans will be saved to your local history.')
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
    element('small', 'Controls default AI consent checkbox on scanner pages. Disabling ensures scans stay offline by default.')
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
      currentScanResult = null;
      if ($('result')) $('result').hidden = true;
      updateAllStats();
      renderHistory();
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

// 5. Accessibility & Display Panel
function getAccessibilityPanel() {
  const wrap = element('div');
  const desc = element('p', 'Adjust text scaling and visual motion preferences for comfortable viewing.', 'card-desc');
  wrap.append(desc);

  // Text Scaling
  const groupText = element('div', undefined, 'modal-field-group');
  groupText.append(element('label', 'Text Scaling'));
  const textGrid = element('div', undefined, 'modal-theme-options');
  const textSizes = [
    { id: 'normal', label: 'Normal (100%)' },
    { id: 'large', label: 'Large (115%)' },
    { id: 'xlarge', label: 'Extra Large (130%)' }
  ];
  let chosenText = prefs.textSize || 'normal';
  const textBtns = [];
  for (const s of textSizes) {
    const btn = element('button', s.label, `theme-option-btn ${chosenText === s.id ? 'active' : ''}`);
    btn.type = 'button';
    btn.onclick = () => {
      chosenText = s.id;
      textBtns.forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      applyTextSize(chosenText);
    };
    textBtns.push(btn);
    textGrid.append(btn);
  }
  groupText.append(textGrid);
  wrap.append(groupText);

  // Motion Preferences
  const groupMotion = element('div', undefined, 'modal-field-group');
  groupMotion.append(element('label', 'Motion & Transitions'));
  const motionGrid = element('div', undefined, 'modal-theme-options');
  const motions = [
    { id: 'system', label: 'System Match' },
    { id: 'reduce', label: 'Reduce Motion' },
    { id: 'no-preference', label: 'Allow Motion' }
  ];
  let chosenMotion = prefs.reducedMotion || 'system';
  const motionBtns = [];
  for (const m of motions) {
    const btn = element('button', m.label, `theme-option-btn ${chosenMotion === m.id ? 'active' : ''}`);
    btn.type = 'button';
    btn.onclick = () => {
      chosenMotion = m.id;
      motionBtns.forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      applyReducedMotion(chosenMotion);
    };
    motionBtns.push(btn);
    motionGrid.append(btn);
  }
  groupMotion.append(motionGrid);
  wrap.append(groupMotion);

  const saveBtn = element('button', 'Save Accessibility Settings', 'btn-primary full-width');
  saveBtn.type = 'button';
  saveBtn.style.marginTop = '16px';
  saveBtn.onclick = () => {
    prefs.textSize = chosenText;
    prefs.reducedMotion = chosenMotion;
    write('ss-preferences', prefs);
    updateAllStats();
    closeModal();
  };
  wrap.append(saveBtn);
  return wrap;
}

// 6. Browser Notifications Panel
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

// 7. Hardware Permissions Panel
function getPermissionsPanel() {
  const wrap = element('div');
  const desc = element('p', 'Hardware permissions are controlled directly by your browser and device operating system. ScamShield never creates fake toggles and only accesses hardware upon explicit user clicks (such as clicking "Take photo" or "Dictate").', 'card-desc');

  const infoGrid = element('div', undefined, 'form-group-checkbox');
  const secureStatus = window.isSecureContext || ['localhost', '127.0.0.1'].includes(location.hostname) || location.protocol === 'https:';

  const statusWrap = element('div');
  statusWrap.innerHTML = `
    <p><strong>Connection Context:</strong> ${secureStatus ? '<span style="color:#34D399">Secure Origin (HTTPS / Localhost)</span>' : '<span style="color:#F87171">Insecure (HTTP)</span>'}</p>
    <p style="margin-top:6px"><strong>Camera Hardware:</strong> ${navigator.mediaDevices?.getUserMedia ? '<span style="color:#34D399">Available on demand</span>' : '<span style="color:#F87171">Not Available</span>'} <span id="perm-camera-state" style="font-weight:600;margin-left:4px;"></span></p>
    <p style="margin-top:6px"><strong>Microphone API:</strong> ${SpeechAPI ? '<span style="color:#34D399">Speech Recognition Ready</span>' : '<span style="color:#FBBF24">TTS Only</span>'} <span id="perm-mic-state" style="font-weight:600;margin-left:4px;"></span></p>
  `;
  infoGrid.append(statusWrap);

  if (navigator.permissions && navigator.permissions.query) {
    try {
      navigator.permissions.query({ name: 'camera' }).then(p => {
        const el = statusWrap.querySelector('#perm-camera-state');
        if (el) {
          const colors = { granted: '#34D399', denied: '#F87171', prompt: '#FBBF24' };
          el.innerHTML = `[Status: <span style="color:${colors[p.state] || '#60A5FA'}">${p.state.toUpperCase()}</span>]`;
        }
      }).catch(() => {});
      navigator.permissions.query({ name: 'microphone' }).then(p => {
        const el = statusWrap.querySelector('#perm-mic-state');
        if (el) {
          const colors = { granted: '#34D399', denied: '#F87171', prompt: '#FBBF24' };
          el.innerHTML = `[Status: <span style="color:${colors[p.state] || '#60A5FA'}">${p.state.toUpperCase()}</span>]`;
        }
      }).catch(() => {});
    } catch {}
  }

  const howTo = element('div', undefined, 'field-hint');
  howTo.style.marginTop = '10px';
  howTo.style.lineHeight = '1.5';
  howTo.innerHTML = `
    <strong>How to Manage Permissions in Your Browser:</strong><br>
    Click the padlock or site settings icon (🔒 or ⚙️) next to the web address in your browser toolbar, then set Camera or Microphone to <em>Allow</em> or <em>Block</em>. Web applications cannot silently override these browser-level security controls.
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
  wrap.append(desc, infoGrid, howTo, btnRow);
  return wrap;
}

// 8. Voice Assistant Panel
function getVoicePanel() {
  const wrap = element('div');
  const desc = element('p', 'Configure text-to-speech report readout and voice dictation settings.', 'card-desc');

  const testBtn = element('button', undefined, 'btn-primary full-width');
  testBtn.type = 'button';
  setSpeechButtonUI(testBtn, { speaking: false, idleLabel: 'Play Voice Sample (Read Aloud)' });

  const statusMsg = element('p', '', 'speech-status');
  statusMsg.setAttribute('role', 'status');
  statusMsg.setAttribute('aria-live', 'polite');
  statusMsg.hidden = true;

  testBtn.onclick = () => {
    speechController.toggle(
      'ScamShield AI speech assistant is ready. I can read scan assessments and safety recommendations aloud.',
      {
        button: testBtn,
        container: wrap,
        statusEl: statusMsg,
        lang: resolveSpeechLanguage(prefs.reportLanguage || prefs.language),
        rate: prefs.speechRate || 1,
        idleLabel: 'Play Voice Sample (Read Aloud)',
        speakingLabel: 'Stop Reading'
      }
    );
  };
  wrap.append(desc, testBtn, statusMsg);
  return wrap;
}

// 9. Reset Profile Panel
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
      currentScanResult = null;
      historySearchQuery = '';
      historyTypeFilter = 'ALL';
      historyRiskFilter = 'ALL';
      if ($('history-search')) $('history-search').value = '';
      if ($('btn-clear-search')) $('btn-clear-search').hidden = true;
      if ($('result')) $('result').hidden = true;
      prefs = { name: '', email: '', avatar: null, history: true, language: 'English', reportLanguage: 'English', interfaceLanguage: 'en', theme: 'dark', textSize: 'normal', reducedMotion: 'system', welcomeSeen: false, aiConsentDefault: true };
      applyTheme('dark');
      applyTextSize('normal');
      applyReducedMotion('system');
      applyInterfaceLanguage('en');
      updateAllStats();
      renderHistory();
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
    else if (target === 'language') openModal('Language & Translation', getLanguagePanel());
    else if (target === 'privacy') openModal('Privacy & Security', getPrivacyPanel());
    else if (target === 'appearance') openModal('Appearance & Theme', getAppearancePanel());
    else if (target === 'accessibility') openModal('Accessibility & Display', getAccessibilityPanel());
    else if (target === 'notifications') openModal('Browser Notifications', getNotificationsPanel());
    else if (target === 'permissions') openModal('Hardware & Permissions', getPermissionsPanel());
    else if (target === 'voice') openModal('Voice & Speech Tools', getVoicePanel());
    else if (target === 'terms') openTermsModal();
    else if (target === 'reset-profile') openModal('Reset Local Profile', getResetPanel());
  };
});

// 10. Terms of Use & Analysis Disclaimer Panel
function openTermsModal() {
  openModal('Terms of Use & Analysis Disclaimer', getTermsPanel());
}

function getTermsPanel() {
  const wrap = element('div', undefined, 'terms-modal-panel');

  const metaTag = element('p', 'Version 1.0.0 · Last Updated: October 15, 2026', 'terms-meta-tag');
  wrap.append(metaTag);

  const banner = element('div', undefined, 'terms-core-banner');
  banner.append(
    element('strong', 'Core Disclaimer: '),
    element(
      'span',
      'Automated assessment only. Results may be incorrect or incomplete. Verify independently before acting. A low score does not guarantee safety.'
    )
  );
  wrap.append(banner);

  const list = element('ul', undefined, 'terms-clause-list');
  const clauses = [
    {
      title: 'Automated Informational Assessments',
      body: 'ScamShield provides automated informational assessments, not confirmed fraud findings or professional advice.'
    },
    {
      title: 'Potential for Errors',
      body: 'Analysis can miss scams or incorrectly flag legitimate content.'
    },
    {
      title: 'Score Interpretation (Levels 0–5 & UNABLE)',
      body: 'Scores 0–5 represent detected warning indicators, not fraud probabilities. 0 does not guarantee safety; 5 does not prove fraud; UNABLE means insufficient assessment.'
    },
    {
      title: 'User Responsibility & Independent Verification',
      body: 'Users should independently verify information before paying, sharing information, installing software, or accusing anyone. Final decisions remain theirs.'
    },
    {
      title: 'No Guarantee of Prevention or Recovery',
      body: 'ScamShield cannot guarantee prevention of loss, recovery of funds, or uninterrupted service.'
    },
    {
      title: 'Official External Services',
      body: 'Reporting links open external official services; ScamShield does not submit complaints.'
    },
    {
      title: 'Statutory Consumer Rights',
      body: 'Nothing in these terms excludes rights or liabilities that cannot legally be excluded.'
    }
  ];

  for (const c of clauses) {
    const li = element('li');
    li.append(
      element('strong', `${c.title}: `),
      element('span', c.body)
    );
    list.append(li);
  }
  wrap.append(list);

  const closeBtn = element('button', 'Close', 'btn-secondary modal-close-action');
  closeBtn.type = 'button';
  closeBtn.onclick = closeModal;
  wrap.append(closeBtn);

  return wrap;
}

// 11. Report Suspected Scam Panel
function openReportModal(scanResult = currentScanResult) {
  openModal('Report Suspected Scam', getReportScamPanel(scanResult));
}

function getReportScamPanel(scanResult) {
  const wrap = element('div', undefined, 'report-scam-panel');

  // Official Indian Reporting Options Banner
  const banner = element('div', undefined, 'official-reporting-banner');
  const badge = element('span', 'Official Indian reporting options', 'report-gov-badge');
  const disclaimer = element(
    'p',
    'You will complete your report on the official website. ScamShield does not submit it.',
    'report-disclaimer-text'
  );
  const note = element(
    'p',
    'Keep reporting accessible at every score, including UNABLE; a score is not proof of fraud.',
    'report-score-note'
  );
  banner.append(badge, disclaimer, note);
  wrap.append(banner);

  // 1. “I lost money”
  const lostMoneyCard = element('div', undefined, 'report-option-card financial-card');
  const head1 = element('div', undefined, 'report-option-head');
  head1.append(
    element('span', '🚨', 'report-icon'),
    element('h4', 'I lost money', 'report-option-title')
  );
  const desc1 = element(
    'p',
    'If you lost money, call 1930 immediately and report at cybercrime.gov.in. Prompt reporting may help authorities act, but recovery is not guaranteed.',
    'report-option-desc'
  );
  const btns1 = element('div', undefined, 'report-btn-group');
  const callBtn = element('a', 'Call 1930', 'report-call-btn');
  callBtn.href = 'tel:1930';
  callBtn.setAttribute('aria-label', 'Call 1930 National Cyber Financial Fraud Helpline');

  const portalBtn = element('a', 'https://cybercrime.gov.in/', 'report-link-btn');
  portalBtn.href = 'https://cybercrime.gov.in/';
  portalBtn.target = '_blank';
  portalBtn.rel = 'noopener noreferrer';
  portalBtn.setAttribute('aria-label', 'Visit National Cyber Crime Reporting Portal');

  btns1.append(callBtn, portalBtn);
  lostMoneyCard.append(head1, desc1, btns1);
  wrap.append(lostMoneyCard);

  // 2. “Suspicious call, SMS or WhatsApp”
  const commCard = element('div', undefined, 'report-option-card comm-card');
  const head2 = element('div', undefined, 'report-option-head');
  head2.append(
    element('span', '📱', 'report-icon'),
    element('h4', 'Suspicious call, SMS or WhatsApp', 'report-option-title')
  );
  const desc2 = element(
    'p',
    'Report suspected fraudulent or harassing calls, SMS, and WhatsApp messages directly to the Department of Telecommunications (DoT) via the official Chakshu facility.',
    'report-option-desc'
  );
  const btns2 = element('div', undefined, 'report-btn-group');
  const chakshuBtn = element('a', 'https://sancharsaathi.gov.in/sfc/', 'report-link-btn');
  chakshuBtn.href = 'https://sancharsaathi.gov.in/sfc/';
  chakshuBtn.target = '_blank';
  chakshuBtn.rel = 'noopener noreferrer';
  chakshuBtn.setAttribute('aria-label', 'Visit Sanchar Saathi Chakshu reporting facility');

  btns2.append(chakshuBtn);
  commCard.append(head2, desc2, btns2);
  wrap.append(commCard);

  // 3. “Suspicious website or other cybercrime”
  const webCard = element('div', undefined, 'report-option-card web-card');
  const head3 = element('div', undefined, 'report-option-head');
  head3.append(
    element('span', '🌐', 'report-icon'),
    element('h4', 'Suspicious website or other cybercrime', 'report-option-title')
  );
  const desc3 = element(
    'p',
    'For malicious websites, fake profiles, blackmail, phishing links, or general cyber fraud. On the portal, choose the appropriate reporting option (such as "Report Other Cyber Crime").',
    'report-option-desc'
  );
  const btns3 = element('div', undefined, 'report-btn-group');
  const otherCrimeBtn = element('a', 'https://cybercrime.gov.in/', 'report-link-btn');
  otherCrimeBtn.href = 'https://cybercrime.gov.in/';
  otherCrimeBtn.target = '_blank';
  otherCrimeBtn.rel = 'noopener noreferrer';
  otherCrimeBtn.setAttribute('aria-label', 'Visit National Cyber Crime Reporting Portal for other cybercrimes');

  btns3.append(otherCrimeBtn);
  webCard.append(head3, desc3, btns3);
  wrap.append(webCard);

  // Optional editable incident-summary draft with Copy
  const draftSection = element('div', undefined, 'report-draft-section');
  const draftHeader = element('div', undefined, 'report-draft-header');
  draftHeader.append(
    element('h4', 'Incident Summary Draft (Optional)', 'report-draft-title'),
    element('span', 'ScamShield assessment—not official evidence of fraud.', 'report-draft-badge')
  );

  const privacyNotice = element(
    'p',
    'Privacy Notice: This draft contains only scan metadata and warning signs. Original messages, images, profile details, OTPs, passwords, or payment credentials are never automatically included. ScamShield does not send scan data in external URLs or submit reports automatically.',
    'report-privacy-notice'
  );

  // Determine scan date, type, warning signs
  const scanDate = scanResult?.timestamp
    ? new Date(scanResult.timestamp).toLocaleString()
    : new Date().toLocaleString();
  const scanType = scanResult?.scanType || (typeof type !== 'undefined' ? type : 'General');

  let warningSigns = 'None detected';
  if (scanResult) {
    if (scanResult.riskLevel === 'UNABLE') {
      warningSigns = 'Unable to assess (Automated scoring unavailable)';
    } else if (Array.isArray(scanResult.signals) && scanResult.signals.length > 0) {
      // Titles only - NEVER include quoted evidence substrings
      warningSigns = scanResult.signals
        .map(s => s.title || s.code)
        .filter(Boolean)
        .join(', ');
    } else {
      warningSigns = 'No configured warning indicators detected';
    }
  } else {
    warningSigns = 'No scan attached';
  }

  function formatDraft(userNotes = '') {
    return [
      'ScamShield assessment—not official evidence of fraud.',
      '--------------------------------------------------',
      `Scan Date: ${scanDate}`,
      `Scan Type: ${scanType}`,
      `Warning Signs: ${warningSigns}`,
      `User-Entered Incident Details: ${userNotes.trim() ? userNotes.trim() : '[None provided]'}`
    ].join('\n');
  }

  const notesLabel = element('label', 'User-Entered Incident Details (Optional):', 'report-field-label');
  const notesInput = element('textarea', undefined, 'report-notes-input');
  notesInput.rows = 2;
  notesInput.placeholder = 'Enter what happened (e.g., caller claimed to be bank manager, received unexpected link)...';

  const draftLabel = element('label', 'Editable Draft to Copy:', 'report-field-label');
  const draftTextarea = element('textarea', undefined, 'report-draft-textarea');
  draftTextarea.rows = 6;
  draftTextarea.value = formatDraft('');
  draftTextarea.setAttribute('aria-label', 'Editable incident summary draft');

  notesInput.oninput = () => {
    draftTextarea.value = formatDraft(notesInput.value);
  };

  const copyBtn = element('button', 'Copy incident summary', 'btn-secondary report-copy-btn');
  copyBtn.type = 'button';
  copyBtn.onclick = async () => {
    const textToCopy = draftTextarea.value;
    let copied = false;
    if (navigator?.clipboard?.writeText) {
      try {
        await navigator.clipboard.writeText(textToCopy);
        copied = true;
      } catch { }
    }
    if (!copied) {
      draftTextarea.select();
      try {
        copied = document.execCommand('copy');
      } catch { }
    }
    if (copied) {
      copyBtn.textContent = '✓ Copied!';
      setTimeout(() => {
        copyBtn.textContent = 'Copy incident summary';
      }, 2000);
    }
  };

  draftSection.append(draftHeader, privacyNotice, notesLabel, notesInput, draftLabel, draftTextarea, copyBtn);
  wrap.append(draftSection);

  return wrap;
}

if ($('btn-open-edit-profile')) {
  $('btn-open-edit-profile').onclick = () => openModal('Edit Local Profile', getEditProfilePanel());
}

if ($('btn-safety-report')) {
  $('btn-safety-report').onclick = () => openReportModal();
}

// Receipt Image Processing Helper
function processReceiptFile(file) {
  if (!file) return;
  if (!['image/png', 'image/jpeg', 'image/webp'].includes(file.type)) {
    if ($('error')) $('error').textContent = 'Please upload a PNG, JPEG or WebP image receipt.';
    return;
  }
  if (file.size > 5_000_000) {
    if ($('error')) $('error').textContent = 'Receipt image size exceeds maximum 5 MB limit.';
    return;
  }
  const reader = new FileReader();
  reader.onload = (e) => {
    image = e.target.result;
    imageSource = 'receipt';
    if ($('upi-receipt-preview')) $('upi-receipt-preview').src = image;
    if ($('upi-receipt-preview-wrap')) $('upi-receipt-preview-wrap').hidden = false;
    if ($('upi-receipt-dropzone')) $('upi-receipt-dropzone').hidden = true;
    if ($('content')) $('content').value = 'Payment receipt image upload';
    if ($('error')) $('error').textContent = '';
  };
  reader.readAsDataURL(file);
}

function clearReceipt() {
  image = null;
  imageSource = null;
  if ($('upi-receipt-preview')) $('upi-receipt-preview').removeAttribute('src');
  if ($('upi-receipt-preview-wrap')) $('upi-receipt-preview-wrap').hidden = true;
  if ($('upi-receipt-dropzone')) $('upi-receipt-dropzone').hidden = false;
  if ($('upi-receipt-file-input')) $('upi-receipt-file-input').value = '';
  if ($('content')) $('content').value = '';
}

// Module Interactions & Event Listeners
function initModuleInteractions() {
  // 1. UPI Mode Switchers
  document.querySelectorAll('.upi-seg-btn').forEach(btn => {
    btn.onclick = () => switchUpiMode(btn.dataset.upiMode);
  });

  // UPI VPA Input
  if ($('upi-vpa-input')) {
    $('upi-vpa-input').oninput = () => {
      const v = $('upi-vpa-input').value.trim();
      if ($('content')) $('content').value = v;
      if ($('upi-vpa-feedback')) {
        if (!v) {
          $('upi-vpa-feedback').hidden = true;
        } else if (/^[a-zA-Z0-9.\-_]{2,256}@[a-zA-Z0-9.\-_]{2,64}$/.test(v)) {
          $('upi-vpa-feedback').hidden = false;
          $('upi-vpa-feedback').className = 'vpa-validation-pill valid';
          $('upi-vpa-feedback').textContent = '✓ Structurally Valid Format';
        } else if (v.length >= 3) {
          $('upi-vpa-feedback').hidden = false;
          $('upi-vpa-feedback').className = 'vpa-validation-pill invalid';
          $('upi-vpa-feedback').textContent = '⚠ Incomplete or invalid UPI format (user@bank)';
        } else {
          $('upi-vpa-feedback').hidden = true;
        }
      }
    };
  }

  // UPI Handle Suggestions
  document.querySelectorAll('.handle-pill-btn').forEach(btn => {
    btn.onclick = () => {
      const h = btn.dataset.handle;
      if ($('upi-vpa-input')) {
        let cur = $('upi-vpa-input').value.trim();
        if (cur.includes('@')) cur = cur.split('@')[0];
        if (!cur) cur = 'merchant';
        $('upi-vpa-input').value = `${cur}@${h}`;
        $('upi-vpa-input').dispatchEvent(new Event('input'));
        $('upi-vpa-input').focus();
      }
    };
  });

  // UPI Payment URI Input
  if ($('upi-uri-input')) {
    $('upi-uri-input').oninput = () => {
      const val = $('upi-uri-input').value.trim();
      if ($('content')) $('content').value = val;
      if (val.startsWith('upi://')) {
        try {
          const parsed = new URL(val);
          if ($('upi-uri-params-box')) $('upi-uri-params-box').hidden = false;
          if ($('upi-param-pa')) $('upi-param-pa').textContent = parsed.searchParams.get('pa') || '—';
          if ($('upi-param-pn')) $('upi-param-pn').textContent = parsed.searchParams.get('pn') || '—';
          if ($('upi-param-am')) $('upi-param-am').textContent = parsed.searchParams.get('am') ? `₹${parsed.searchParams.get('am')}` : '—';
          if ($('upi-param-cu')) $('upi-param-cu').textContent = parsed.searchParams.get('cu') || 'INR';
        } catch {
          if ($('upi-uri-params-box')) $('upi-uri-params-box').hidden = true;
        }
      } else {
        if ($('upi-uri-params-box')) $('upi-uri-params-box').hidden = true;
      }
    };
  }

  // Receipt File Selection & Drop
  if ($('btn-upi-receipt-file') && $('upi-receipt-file-input')) {
    $('btn-upi-receipt-file').onclick = () => $('upi-receipt-file-input').click();
    $('upi-receipt-file-input').onchange = (e) => {
      processReceiptFile(e.target.files?.[0]);
    };
  }

  if ($('upi-receipt-dropzone')) {
    $('upi-receipt-dropzone').ondragover = (e) => { e.preventDefault(); };
    $('upi-receipt-dropzone').ondrop = (e) => {
      e.preventDefault();
      processReceiptFile(e.dataTransfer?.files?.[0]);
    };
  }

  if ($('btn-remove-receipt')) {
    $('btn-remove-receipt').onclick = () => clearReceipt();
  }

  // 2. URL Module
  if ($('url-main-input')) {
    $('url-main-input').oninput = () => {
      const raw = $('url-main-input').value.trim();
      if ($('content')) $('content').value = raw;
      if (raw) {
        if ($('url-parser-card')) $('url-parser-card').hidden = false;
        try {
          const u = new URL(/^https?:\/\//i.test(raw) ? raw : `https://${raw}`);
          if ($('url-parsed-host')) $('url-parsed-host').textContent = u.hostname || '—';
          if ($('url-parsed-proto')) $('url-parsed-proto').textContent = u.protocol.toUpperCase().replace(':', '');
          if ($('url-parsed-path')) $('url-parsed-path').textContent = u.pathname || '/';
          const isIp = /^\d+\.\d+\.\d+\.\d+$/.test(u.hostname);
          const isBlocked = isIp && (u.hostname.startsWith('127.') || u.hostname.startsWith('10.') || u.hostname.startsWith('192.168.') || u.hostname.startsWith('169.254.'));
          if ($('url-parsed-ssrf')) {
            $('url-parsed-ssrf').textContent = isBlocked ? 'Restricted Destination Blocked' : 'Protected (Private IPs Blocked)';
            $('url-parsed-ssrf').className = isBlocked ? 'safe-badge-pill warn' : 'safe-badge-pill';
          }
        } catch {
          if ($('url-parsed-host')) $('url-parsed-host').textContent = 'Invalid format';
        }
      } else {
        if ($('url-parser-card')) $('url-parser-card').hidden = true;
      }
    };
  }

  document.querySelectorAll('.scenario-link-chip').forEach(btn => {
    btn.onclick = () => {
      if ($('url-main-input')) {
        $('url-main-input').value = btn.dataset.sample;
        $('url-main-input').dispatchEvent(new Event('input'));
      }
    };
  });

  // 3. SMS & Message Module
  if ($('msg-chat-input')) {
    $('msg-chat-input').oninput = () => {
      const text = $('msg-chat-input').value;
      if ($('content')) $('content').value = text;
      const words = text.trim() ? text.trim().split(/\s+/).length : 0;
      if ($('msg-char-counter')) {
        $('msg-char-counter').textContent = `${text.length} / 15,000 characters (${words} words)`;
      }
    };
  }

  if ($('btn-clear-msg')) {
    $('btn-clear-msg').onclick = () => {
      if ($('msg-chat-input')) {
        $('msg-chat-input').value = '';
        $('msg-chat-input').dispatchEvent(new Event('input'));
      }
    };
  }

  document.querySelectorAll('.msg-chip-btn').forEach(btn => {
    btn.onclick = () => {
      if ($('msg-chat-input')) {
        $('msg-chat-input').value = btn.dataset.text;
        $('msg-chat-input').dispatchEvent(new Event('input'));
      }
    };
  });

  // 4. Screenshot & Image Module
  if ($('image-context-input')) {
    $('image-context-input').oninput = () => {
      if ($('content')) $('content').value = $('image-context-input').value.trim();
    };
  }
  if ($('btn-image-browse') && $('gallery-input')) {
    $('btn-image-browse').onclick = () => $('gallery-input').click();
  }

  if ($('btn-image-camera')) {
    $('btn-image-camera').onclick = () => {
      if (typeof startCamera === 'function') {
        startCamera();
      } else if ($('camera-fallback-input')) {
        $('camera-fallback-input').click();
      }
    };
  }

  if ($('image-main-dropzone')) {
    $('image-main-dropzone').ondragover = (e) => {
      e.preventDefault();
      $('image-main-dropzone').classList.add('drag-over');
    };
    $('image-main-dropzone').ondragleave = () => {
      $('image-main-dropzone').classList.remove('drag-over');
    };
    $('image-main-dropzone').ondrop = (e) => {
      e.preventDefault();
      $('image-main-dropzone').classList.remove('drag-over');
      const f = e.dataTransfer?.files?.[0];
      if (f && typeof handleImageFile === 'function') {
        handleImageFile(f);
      }
    };
  }

  // 5. QR Code Module Mode Toggles
  if ($('btn-qr-mode-camera')) {
    $('btn-qr-mode-camera').onclick = () => {
      $('btn-qr-mode-camera').classList.add('active');
      if ($('btn-qr-mode-upload')) $('btn-qr-mode-upload').classList.remove('active');
      if (typeof startCamera === 'function') startCamera();
    };
  }

  if ($('btn-qr-mode-upload')) {
    $('btn-qr-mode-upload').onclick = () => {
      $('btn-qr-mode-upload').classList.add('active');
      if ($('btn-qr-mode-camera')) $('btn-qr-mode-camera').classList.remove('active');
      if (typeof stopCamera === 'function') stopCamera();
      if ($('gallery-input')) $('gallery-input').click();
    };
  }
}

// System Connectivity Monitor
let connectivityCheckSeq = 0;

function setConnectivityPopoverOpen(open) {
  if ($('connectivity-popover')) $('connectivity-popover').hidden = !open;
  if ($('ai-status') && typeof $('ai-status').setAttribute === 'function') {
    $('ai-status').setAttribute('aria-expanded', open ? 'true' : 'false');
  }
}

async function updateConnectivityStatus() {
  const reqSeq = ++connectivityCheckSeq;
  const isOnline = typeof navigator !== 'undefined' ? navigator.onLine : true;
  if ($('status-net-val')) {
    $('status-net-val').textContent = isOnline ? 'Online' : 'Offline';
    $('status-net-val').style.color = isOnline ? '#10B981' : '#EF4444';
  }
  if ($('status-loc-val')) {
    $('status-loc-val').textContent = 'Ready (Local Rules)';
    $('status-loc-val').style.color = '#06B6D4';
  }

  try {
    const fetchOpts = typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function'
      ? { signal: AbortSignal.timeout(6000) }
      : {};
    const { res } = await fetchApi('/api/status', fetchOpts);
    if (!res.ok) {
      throw new Error(`HTTP ${res.status}`);
    }
    const data = await res.json();
    if (reqSeq !== connectivityCheckSeq) return;

    const aiReady = Boolean(data.aiConfigured) && data.aiStatus !== 'degraded';
    const aiDegraded = Boolean(data.aiConfigured) && data.aiStatus === 'degraded';

    if ($('status-srv-val')) {
      $('status-srv-val').textContent = 'Connected';
      $('status-srv-val').style.color = '#10B981';
    }
    if ($('status-ai-val')) {
      const aiText = aiReady
        ? `Active (${data.model || 'gemini-3.8-flash'})`
        : aiDegraded
        ? data.aiErrorCause === 'model_availability'
          ? `Model Unavailable (${data.model || 'check config'})`
          : `Degraded (${data.aiErrorCause || 'provider error'})`
        : 'Not Configured';
      $('status-ai-val').textContent = aiText;
      $('status-ai-val').style.color = aiReady ? '#8B5CF6' : aiDegraded ? '#F59E0B' : '#94A3B8';
    }
    if ($('status-loc-val')) {
      $('status-loc-val').textContent = 'Ready (Local Rules)';
      $('status-loc-val').style.color = '#06B6D4';
    }
    if ($('ai-status')) {
      $('ai-status').className = `status-pill ${aiReady ? 'status-ready' : 'status-local'}`;
    }
    if ($('ai-status-text')) {
      $('ai-status-text').textContent = aiReady ? 'AI Ready' : aiDegraded ? 'AI Degraded (Local Rules)' : 'Local Rules Only';
    } else if ($('ai-status')) {
      $('ai-status').textContent = aiReady ? '● AI Ready' : aiDegraded ? '● AI Degraded' : '● Local Rules Only';
    }
    if ($('tool-gemini-status')) {
      $('tool-gemini-status').textContent = aiReady
        ? '● Configured (Optional)'
        : aiDegraded
        ? '● Degraded (Fallback Active)'
        : '● Not Configured';
      $('tool-gemini-status').className = `tool-state ${aiReady ? 'active' : ''}`;
    }
  } catch (statusErr) {
    if (reqSeq !== connectivityCheckSeq) return;
    if ($('status-srv-val')) {
      $('status-srv-val').textContent = statusErr?.message ? `Unreachable (${statusErr.message})` : 'Offline / Local Only';
      $('status-srv-val').style.color = '#F59E0B';
    }
    if ($('status-ai-val')) {
      $('status-ai-val').textContent = 'Unavailable';
      $('status-ai-val').style.color = '#94A3B8';
    }
    if ($('ai-status')) {
      $('ai-status').className = 'status-pill status-local';
    }
    if ($('ai-status-text')) {
      $('ai-status-text').textContent = isOnline ? 'Local Engine' : 'Offline';
    } else if ($('ai-status')) {
      $('ai-status').textContent = isOnline ? '● Local Engine' : '● Offline';
    }
    if ($('tool-gemini-status')) {
      $('tool-gemini-status').textContent = '● Unavailable';
      $('tool-gemini-status').className = 'tool-state';
    }
  }
}

function initConnectivityMonitor() {
  updateConnectivityStatus();
  window.addEventListener('online', updateConnectivityStatus);
  window.addEventListener('offline', updateConnectivityStatus);

  if ($('connectivity-bar')) {
    $('connectivity-bar').onclick = (e) => {
      e.stopPropagation();
      if ($('connectivity-popover')) {
        setConnectivityPopoverOpen($('connectivity-popover').hidden);
      }
    };
    $('connectivity-bar').onkeydown = (e) => {
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        e.stopPropagation();
        if ($('connectivity-popover')) {
          setConnectivityPopoverOpen($('connectivity-popover').hidden);
        }
      } else if (e.key === 'Escape' && $('connectivity-popover') && !$('connectivity-popover').hidden) {
        setConnectivityPopoverOpen(false);
      }
    };
  }

  document.addEventListener('click', (e) => {
    if ($('connectivity-popover') && !$('connectivity-popover').hidden) {
      if (!$('connectivity-bar').contains(e.target)) {
        setConnectivityPopoverOpen(false);
      }
    }
  });
}

function dismissSplash() {
  const splash = $('app-splash');
  if (!splash) return;
  setTimeout(() => {
    splash.classList.add('fade-out');
    setTimeout(() => {
      splash.hidden = true;
    }, 450);
  }, 350);
}

// App Initialization — parse initial hash (supports #scan/TYPE for direct links and refresh)
initModuleInteractions();
initConnectivityMonitor();
navigateFromHash();
updateAllStats();
dismissSplash();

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

if ('serviceWorker' in navigator && (window.location?.protocol === 'http:' || window.location?.protocol === 'https:')) {
  navigator.serviceWorker.register('/sw.js', { updateViaCache: 'none' }).then(reg => {
    reg.update().catch(() => {});
  }).catch(() => {});
}
