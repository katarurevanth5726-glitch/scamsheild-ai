import { SupportedLanguage } from '../types';

export interface TranslationDictionary {
  // Brand & Core
  appName: string;
  tagline: string;
  shieldStatusActive: string;
  threatEngineLabel: string;
  liveStatus: string;
  disclaimerShort: string;
  
  // Navigation
  navHome: string;
  navScan: string;
  navHistory: string;
  navSafety: string;
  navSettings: string;

  // Home View
  heroTitle: string;
  heroSubtitle: string;
  ctaScanNow: string;
  quickAnalyzersTitle: string;
  statTotalScans: string;
  statSafe: string;
  statSuspicious: string;
  statHighRisk: string;
  howItWorksTitle: string;
  howItWorks1: string;
  howItWorks2: string;
  howItWorks3: string;
  limitationNoticeTitle: string;
  limitationNoticeDesc: string;
  recentScansTitle: string;
  viewAllHistory: string;

  // Scan View
  scanHeading: string;
  scanSubheading: string;
  tabUrl: string;
  tabMessage: string;
  tabImage: string;
  tabQr: string;
  tabPayment: string;
  
  urlInputPlaceholder: string;
  messageInputPlaceholder: string;
  paymentInputPlaceholder: string;
  qrInputPlaceholder: string;

  btnAnalyze: string;
  btnAnalyzing: string;
  btnCameraCapture: string;
  btnUploadScreenshot: string;
  btnPasteClipboard: string;
  btnTrySample: string;
  demoSamplesTitle: string;

  // Image Upload / Camera
  dragDropImage: string;
  orSelectFile: string;
  imageSizeLimit: string;
  removeImage: string;
  cameraModalTitle: string;
  takeSnapshot: string;
  switchCamera: string;
  closeCamera: string;
  cameraPermissionDenied: string;
  cameraError: string;

  // Result Card
  analysisResultTitle: string;
  riskScoreLabel: string;
  whatWasDetectedLabel: string;
  warningSignsLabel: string;
  recommendedStepsLabel: string;
  evidenceAssessmentLabel: string;
  technicalTelemetryLabel: string;
  btnCopyReport: string;
  btnReportCopied: string;
  btnSpeakExplanation: string;
  btnStopAudio: string;
  btnScanAnother: string;
  btnSaveToHistory: string;
  btnSavedToHistory: string;
  btnDeleteScan: string;
  btnRetryScan: string;
  safetyNoticeDisclaimer: string;

  // History View
  historyTitle: string;
  historySubtitle: string;
  searchHistoryPlaceholder: string;
  filterAll: string;
  filterLowRisk: string;
  filterSuspicious: string;
  filterHighRisk: string;
  btnClearAllHistory: string;
  confirmClearTitle: string;
  confirmClearMsg: string;
  noHistoryFound: string;
  historyTrackingDisabledNotice: string;
  localStorageNote: string;
  exportJson: string;

  // Safety Hub View
  safetyHubTitle: string;
  safetyHubSubtitle: string;
  emergencyHotlineIndia: string;
  emergencyHotlineDesc: string;
  phishingGuideTitle: string;
  upiSafetyGuideTitle: string;
  generalRulesTitle: string;
  goldenRule1Title: string;
  goldenRule1Desc: string;
  goldenRule2Title: string;
  goldenRule2Desc: string;
  goldenRule3Title: string;
  goldenRule3Desc: string;

  // Settings View
  settingsTitle: string;
  settingsSubtitle: string;
  languageSectionTitle: string;
  languageSectionDesc: string;
  themeSectionTitle: string;
  themeSectionDesc: string;
  themeLight: string;
  themeDark: string;
  themeSystem: string;
  privacySectionTitle: string;
  privacySectionDesc: string;
  enableHistoryToggle: string;
  enableHistoryDesc: string;
  storedScansCount: string;
  btnClearHistoryData: string;
  aboutSectionTitle: string;
  aboutSectionDesc: string;
  aboutModelLabel: string;
  aboutArchitectureDesc: string;
  legalDisclaimerTitle: string;
  legalDisclaimerDesc: string;
  cancel: string;
  delete: string;
  confirm: string;
}

export const translations: Record<SupportedLanguage, TranslationDictionary> = {
  en: {
    appName: "ScamShield AI",
    tagline: "Detect. Understand. Stay Safe.",
    shieldStatusActive: "Shield Active",
    threatEngineLabel: "Threat Intelligence Engine",
    liveStatus: "LIVE",
    disclaimerShort: "Analyses are advisory. Always verify critical requests through official channels.",

    navHome: "Home",
    navScan: "Scan",
    navHistory: "History",
    navSafety: "Safety Hub",
    navSettings: "Settings",

    heroTitle: "Stop Digital Scams Before They Strike",
    heroSubtitle: "Analyze suspicious links, fake utility notices, urgent bank alerts, QR codes, and payment requests with multi-signal Gemini AI threat intelligence.",
    ctaScanNow: "+ Scan Suspicious Content",
    quickAnalyzersTitle: "Quick Risk Analyzers",
    statTotalScans: "Total Scans",
    statSafe: "Low Risk",
    statSuspicious: "Suspicious",
    statHighRisk: "High Risk Threats",
    howItWorksTitle: "How ScamShield AI Protects You",
    howItWorks1: "Submit suspicious URLs, texts, UPI IDs, or upload screenshots.",
    howItWorks2: "Gemini AI analyzes threat signals, impersonation patterns, and urgency lures.",
    howItWorks3: "Receive immediate structured breakdown and actionable safety steps.",
    limitationNoticeTitle: "Manual Submission Privacy Model",
    limitationNoticeDesc: "ScamShield AI operates strictly on content you submit. It does not passively spy on your SMS, phone calls, or background apps.",
    recentScansTitle: "Recent Scan Assessments",
    viewAllHistory: "View All History →",

    scanHeading: "Multi-Signal Threat Scanner",
    scanSubheading: "Inspect links, texts, screenshots, or UPI handles for phishing and social engineering.",
    tabUrl: "URL / Website",
    tabMessage: "Message / SMS",
    tabImage: "Screenshot / Image",
    tabQr: "QR Code",
    tabPayment: "Payment / UPI",

    urlInputPlaceholder: "Paste suspicious link (e.g., https://secure-bank-login.xyz/auth)...",
    messageInputPlaceholder: "Paste suspicious SMS, email, WhatsApp message, or urgent alert text...",
    paymentInputPlaceholder: "Enter UPI ID or payment narrative (e.g., refund-desk@okhdfcbank)...",
    qrInputPlaceholder: "Paste decoded QR content (e.g., upi://pay?pa=... or URL)...",

    btnAnalyze: "Analyze with ScamShield AI",
    btnAnalyzing: "Analyzing Threat Signals...",
    btnCameraCapture: "Take Photo with Camera",
    btnUploadScreenshot: "Upload Screenshot",
    btnPasteClipboard: "Paste from Clipboard",
    btnTrySample: "Try Demo Scenario",
    demoSamplesTitle: "Or test with realistic scam scenarios:",

    dragDropImage: "Drag and drop scam screenshot or bill image here",
    orSelectFile: "or click to browse gallery files",
    imageSizeLimit: "Supports PNG, JPEG, WEBP up to 15MB",
    removeImage: "Remove Image",
    cameraModalTitle: "Live Camera Capture",
    takeSnapshot: "Capture Snapshot",
    switchCamera: "Switch Camera",
    closeCamera: "Cancel & Close",
    cameraPermissionDenied: "Camera access was denied. Please allow camera permissions in your browser settings or upload from gallery.",
    cameraError: "Unable to access camera. Please verify device camera support.",

    analysisResultTitle: "Threat Risk Assessment",
    riskScoreLabel: "Threat Score",
    whatWasDetectedLabel: "What Was Detected",
    warningSignsLabel: "Specific Warning Signs",
    recommendedStepsLabel: "Recommended Next Steps",
    evidenceAssessmentLabel: "Evidence & Clarity Assessment",
    technicalTelemetryLabel: "Technical Telemetry Signals",
    btnCopyReport: "Copy Full Report",
    btnReportCopied: "Report Copied!",
    btnSpeakExplanation: "Listen to Voice Summary",
    btnStopAudio: "Stop Voice",
    btnScanAnother: "Scan Another Item",
    btnSaveToHistory: "Save to History",
    btnSavedToHistory: "Saved in Local History",
    btnDeleteScan: "Delete Record",
    btnRetryScan: "Retry Analysis",
    safetyNoticeDisclaimer: "Notice: No AI security model can guarantee 100% safety. Treat instructions inside untrusted messages with extreme caution.",

    historyTitle: "Scan History",
    historySubtitle: "Securely stored on this device in your browser's local storage.",
    searchHistoryPlaceholder: "Search history by keyword, domain, or threat...",
    filterAll: "All Scans",
    filterLowRisk: "Low Risk",
    filterSuspicious: "Suspicious",
    filterHighRisk: "High Risk",
    btnClearAllHistory: "Clear All History",
    confirmClearTitle: "Clear All Scan History?",
    confirmClearMsg: "This will permanently delete all scan records saved on this device. This action cannot be undone.",
    noHistoryFound: "No scan records found matching your filters.",
    historyTrackingDisabledNotice: "Scan history saving is currently paused in Settings.",
    localStorageNote: "Data is stored on your device only and is never uploaded to any central tracking database.",
    exportJson: "Export Records (JSON)",

    safetyHubTitle: "Cybersecurity Defense Hub",
    safetyHubSubtitle: "Actionable defense playbooks, emergency helplines, and scam prevention essentials.",
    emergencyHotlineIndia: "National Cyber Crime Helpline (India): Dial 1930",
    emergencyHotlineDesc: "Report financial fraud immediately within the golden hour to freeze fraudulent transactions (cybercrime.gov.in).",
    phishingGuideTitle: "Phishing Link & Domain Traps",
    upiSafetyGuideTitle: "UPI & Digital Payment Fraud Rules",
    generalRulesTitle: "3 Golden Rules of Scam Defense",
    goldenRule1Title: "1. Receiving Money Never Requires Entering a UPI PIN",
    goldenRule1Desc: "If anyone tells you to enter your UPI PIN, scan a QR code, or click 'Approve Collect' to receive a refund or lottery, it is 100% a scam.",
    goldenRule2Title: "2. Official Utilities Never Threaten Disconnection Tonight",
    goldenRule2Desc: "Power stations, banks, and telecom providers send official paper notices and registered SMS headers. They never give personal WhatsApp numbers.",
    goldenRule3Title: "3. Never Download APK Files from SMS Links",
    goldenRule3Desc: "Scammers distribute malicious Android APKs under the pretext of 'KYC Update' or 'Reward Claim' to steal SMS OTPs silently.",

    settingsTitle: "Settings & Preferences",
    settingsSubtitle: "Customize language, theme, and local privacy preferences.",
    languageSectionTitle: "Display Language",
    languageSectionDesc: "Choose your preferred language for navigation and analysis summaries.",
    themeSectionTitle: "Visual Appearance",
    themeSectionDesc: "Select light or dark mode theme for day and night scanning.",
    themeLight: "Light Mode",
    themeDark: "Dark Mode",
    themeSystem: "System Default",
    privacySectionTitle: "Privacy & Storage Controls",
    privacySectionDesc: "Manage how your scan records are retained on your device.",
    enableHistoryToggle: "Save Scans in Local History",
    enableHistoryDesc: "Keep a record of your analyzed items in browser storage for quick review.",
    storedScansCount: "Locally Stored Scan Records",
    btnClearHistoryData: "Clear All Stored Records",
    aboutSectionTitle: "About ScamShield AI",
    aboutSectionDesc: "Architecture, threat engine details, and operational boundaries.",
    aboutModelLabel: "Threat Intelligence Engine: Gemini Multimodal AI",
    aboutArchitectureDesc: "Built with React, TypeScript, Tailwind CSS, Express backend, and Gemini 2.5/3.7 Flash with defensive prompt sandboxing.",
    legalDisclaimerTitle: "Legal & Advisory Disclaimer",
    legalDisclaimerDesc: "ScamShield AI provides probabilistic heuristic and AI threat analysis. It does not replace certified professional legal or cybersecurity counsel. Never execute financial transactions based solely on automated tools.",
    cancel: "Cancel",
    delete: "Delete",
    confirm: "Confirm",
  },

  hi: {
    appName: "स्कैमशील्ड एआई",
    tagline: "पहचानें। समझें। सुरक्षित रहें।",
    shieldStatusActive: "शील्ड सक्रिय",
    threatEngineLabel: "थ्रेट इंटेलिजेंस इंजन",
    liveStatus: "लाइव",
    disclaimerShort: "विश्लेषण केवल सलाहकारी है। महत्वपूर्ण अनुरोधों की आधिकारिक माध्यम से पुष्टि करें।",

    navHome: "होम",
    navScan: "स्कैन",
    navHistory: "इतिहास",
    navSafety: "सुरक्षा केंद्र",
    navSettings: "सेटिंग्स",

    heroTitle: "डिजिटल धोखाधड़ी से पहले ही खुद को बचाएं",
    heroSubtitle: "संदिग्ध लिंक, फर्जी बिजली बिल नोटिस, तत्काल बैंक अलर्ट, QR कोड और भुगतान अनुरोधों की जेमिनी एआई से जांच करें।",
    ctaScanNow: "+ संदिग्ध सामग्री स्कैन करें",
    quickAnalyzersTitle: "त्वरित जोखिम विश्लेषक",
    statTotalScans: "कुल स्कैन",
    statSafe: "कम जोखिम",
    statSuspicious: "संदिग्ध",
    statHighRisk: "उच्च जोखिम खतरे",
    howItWorksTitle: "स्कैमशील्ड एआई कैसे काम करता है",
    howItWorks1: "संदिग्ध URL, संदेश, UPI आईडी पेस्ट करें या स्क्रीनशॉट अपलोड करें।",
    howItWorks2: "जेमिनी एआई धमकी के संकेतों, फर्जी पहचान और सामाजिक दबाव की जांच करता है।",
    howItWorks3: "तुरंत संरचित परिणाम और सुरक्षा के कदम प्राप्त करें।",
    limitationNoticeTitle: "मैन्युअल सबमिशन गोपनीयता मॉडल",
    limitationNoticeDesc: "स्कैमशील्ड एआई केवल आपके द्वारा सबमिट की गई सामग्री का विश्लेषण करता है। यह आपके बैकग्राउंड एसएमएस या कॉल की निगरानी नहीं करता।",
    recentScansTitle: "हाल के स्कैन परिणाम",
    viewAllHistory: "सारा इतिहास देखें →",

    scanHeading: "मल्टी-सिग्नल खतरा स्कैनर",
    scanSubheading: "फ़िशिंग और ऑनलाइन धोखाधड़ी के लिए लिंक, संदेश, स्क्रीनशॉट या UPI आईडी की जांच करें।",
    tabUrl: "URL / वेबसाइट",
    tabMessage: "संदेश / SMS",
    tabImage: "स्क्रीनशॉट / छवि",
    tabQr: "QR कोड",
    tabPayment: "भुगतान / UPI",

    urlInputPlaceholder: "संदिग्ध लिंक पेस्ट करें (जैसे https://secure-bank-login.xyz/auth)...",
    messageInputPlaceholder: "संदिग्ध SMS, ईमेल, व्हाट्सएप संदेश या बैंक अलर्ट यहाँ पेस्ट करें...",
    paymentInputPlaceholder: "UPI आईडी या विवरण दर्ज करें (जैसे refund-desk@okhdfcbank)...",
    qrInputPlaceholder: "QR सामग्री पेस्ट करें (जैसे upi://pay?pa=...)...",

    btnAnalyze: "स्कैमशील्ड एआई से विश्लेषण करें",
    btnAnalyzing: "खतरे के संकेतों का विश्लेषण हो रहा है...",
    btnCameraCapture: "कैमरे से फोटो लें",
    btnUploadScreenshot: "स्क्रीनशॉट अपलोड करें",
    btnPasteClipboard: "क्लिपबोर्ड से पेस्ट करें",
    btnTrySample: "डेमो नमूना आज़माएं",
    demoSamplesTitle: "या वास्तविक स्कैम नमूनों से परीक्षण करें:",

    dragDropImage: "स्क्रीनशॉट या बिल की छवि यहाँ खींचें और छोड़ें",
    orSelectFile: "या गैलरी से फ़ाइल चुनें",
    imageSizeLimit: "PNG, JPEG, WEBP 15MB तक समर्थित",
    removeImage: "छवि हटाएं",
    cameraModalTitle: "लाइव कैमरा कैप्चर",
    takeSnapshot: "फोटो खींचें",
    switchCamera: "कैमरा बदलें",
    closeCamera: "बंद करें",
    cameraPermissionDenied: "कैमरा अनुमति अस्वीकृत है। कृपया ब्राउज़र सेटिंग्स में अनुमति दें।",
    cameraError: "कैमरा एक्सेस नहीं हो सका। कृपया जांचें।",

    analysisResultTitle: "धमकी जोखिम मूल्यांकन",
    riskScoreLabel: "जोखिम स्कोर",
    whatWasDetectedLabel: "क्या पाया गया",
    warningSignsLabel: "विशिष्ट चेतावनी संकेत",
    recommendedStepsLabel: "अनुशंसित सुरक्षा कदम",
    evidenceAssessmentLabel: "साक्ष्य एवं स्पष्टता मूल्यांकन",
    technicalTelemetryLabel: "तकनीकी संकेत",
    btnCopyReport: "पूरी रिपोर्ट कॉपी करें",
    btnReportCopied: "रिपोर्ट कॉपी हो गई!",
    btnSpeakExplanation: "वॉयस व्याख्या सुनें",
    btnStopAudio: "वॉयस बंद करें",
    btnScanAnother: "कुछ और स्कैन करें",
    btnSaveToHistory: "इतिहास में सहेजें",
    btnSavedToHistory: "इतिहास में सहेजा गया",
    btnDeleteScan: "रिकॉर्ड हटाएं",
    btnRetryScan: "पुनः प्रयास करें",
    safetyNoticeDisclaimer: "नोट: कोई भी एआई सुरक्षा 100% गारंटी नहीं दे सकती। अविश्वसनीय संदेशों से सावधान रहें।",

    historyTitle: "स्कैन इतिहास",
    historySubtitle: "यह डेटा आपके ब्राउज़र के स्थानीय स्टोरेज में सुरक्षित रूप से सहेजा गया है।",
    searchHistoryPlaceholder: "कीवर्ड, डोमेन या खतरे से खोजें...",
    filterAll: "सभी स्कैन",
    filterLowRisk: "कम जोखिम",
    filterSuspicious: "संदिग्ध",
    filterHighRisk: "उच्च जोखिम",
    btnClearAllHistory: "सारा इतिहास साफ़ करें",
    confirmClearTitle: "क्या सारा इतिहास हटाना चाहते हैं?",
    confirmClearMsg: "यह क्रिया आपके डिवाइस पर सहेजे गए सभी रिकॉर्ड हटा देगी। इसे पूर्ववत नहीं किया जा सकता।",
    noHistoryFound: "कोई स्कैन रिकॉर्ड नहीं मिला।",
    historyTrackingDisabledNotice: "इतिहास सहेजना सेटिंग्स में बंद है।",
    localStorageNote: "डेटा केवल आपके डिवाइस पर रहता है और किसी सर्वर पर अपलोड नहीं होता।",
    exportJson: "डेटा निर्यात करें (JSON)",

    safetyHubTitle: "साइबर सुरक्षा रक्षा केंद्र",
    safetyHubSubtitle: "धोखाधड़ी से बचाव के नियम, आपातकालीन हेल्पलाइन और सुरक्षा गाइड।",
    emergencyHotlineIndia: "राष्ट्रीय साइबर अपराध हेल्पलाइन (भारत): डायल करें 1930",
    emergencyHotlineDesc: "वित्तीय धोखाधड़ी होने पर गोल्डन ऑवर में 1930 पर तुरंत कॉल करें (cybercrime.gov.in)।",
    phishingGuideTitle: "फ़िशिंग लिंक और फर्जी डोमेन",
    upiSafetyGuideTitle: "UPI और डिजिटल भुगतान सुरक्षा नियम",
    generalRulesTitle: "धोखाधड़ी से बचने के 3 सुनहरे नियम",
    goldenRule1Title: "1. पैसे प्राप्त करने के लिए कभी UPI PIN की आवश्यकता नहीं होती",
    goldenRule1Desc: "यदि कोई आपको रिफंड या लॉटरी पाने के लिए UPI PIN डालने या QR कोड स्कैन करने को कहे, तो वह 100% धोखाधड़ी है।",
    goldenRule2Title: "2. सरकारी बिजली विभाग कभी आज रात कनेक्शन काटने की धमकी नहीं देता",
    goldenRule2Desc: "बिजली बोर्ड और बैंक हमेशा पंजीकृत SMS हेडर भेजते हैं, कभी व्यक्तिगत व्हाट्सएप नंबर नहीं देते।",
    goldenRule3Title: "3. SMS लिंक से कभी भी APK फाइलें डाउनलोड न करें",
    goldenRule3Desc: "धोखेबाज 'KYC अपडेट' के नाम पर फर्जी APK भेजकर बैंक OTP चुराते हैं।",

    settingsTitle: "सेटिंग्स और प्राथमिकताएं",
    settingsSubtitle: "भाषा, थीम और गोपनीयता सेटिंग्स प्रबंधित करें।",
    languageSectionTitle: "प्रदर्शित भाषा",
    languageSectionDesc: "ऐप और विश्लेषण के लिए अपनी पसंदीदा भाषा चुनें।",
    themeSectionTitle: "थीम (दिखावट)",
    themeSectionDesc: "डार्क या लाइट मोड चुनें।",
    themeLight: "लाइट मोड",
    themeDark: "डार्क मोड",
    themeSystem: "सिस्टम डिफ़ॉल्ट",
    privacySectionTitle: "गोपनीयता एवं स्टोरेज नियंत्रण",
    privacySectionDesc: "डिवाइस पर स्कैन इतिहास का प्रबंधन करें।",
    enableHistoryToggle: "स्कैन इतिहास सहेजें",
    enableHistoryDesc: "तुरंत समीक्षा के लिए स्कैन रिकॉर्ड ब्राउज़र स्टोरेज में रखें।",
    storedScansCount: "स्थानीय रूप से सहेजे गए रिकॉर्ड",
    btnClearHistoryData: "सारा डेटा साफ़ करें",
    aboutSectionTitle: "स्कैमशील्ड एआई के बारे में",
    aboutSectionDesc: "आर्किटेक्चर और सुरक्षा सीमाएं।",
    aboutModelLabel: "थ्रेट इंटेलिजेंस इंजन: जेमिनी मल्टीमॉडल एआई",
    aboutArchitectureDesc: "React, TypeScript, Tailwind CSS, Express और Gemini 2.5/3.7 Flash द्वारा संचालित।",
    legalDisclaimerTitle: "कानूनी अस्वीकरण",
    legalDisclaimerDesc: "स्कैमशील्ड एआई संभावित जोखिम मूल्यांकन प्रदान करता है। महत्वपूर्ण वित्तीय निर्णय स्वतंत्र पुष्टि के बाद ही लें।",
    cancel: "रद्द करें",
    delete: "हटाएं",
    confirm: "पुष्टि करें",
  },

  te: {
    appName: "స్కామ్‌షీల్డ్ AI",
    tagline: "గుర్తించండి. అర్థం చేసుకోండి. సురక్షితంగా ఉండండి.",
    shieldStatusActive: "షీల్డ్ యాక్టివ్",
    threatEngineLabel: "థ్రెట్ ఇంటెలిజెన్స్ ఇంజిన్",
    liveStatus: "లైవ్",
    disclaimerShort: "విశ్లేషణ సలహా మాత్రమే. ముఖ్యమైన సమాచారాన్ని అధికారిక మార్గాల ద్వారా ధృవీకరించండి.",

    navHome: "హోమ్",
    navScan: "స్కాన్",
    navHistory: "చరిత్ర",
    navSafety: "భద్రతా కేంద్రం",
    navSettings: "సెట్టింగ్‌లు",

    heroTitle: "డిజిటల్ మోసాలు జరగకముందే అడ్డుకోండి",
    heroSubtitle: "అనుమానాస్పద లింకులు, నకిలీ విద్యుత్ నోటీసులు, అత్యవసర బ్యాంక్ అలర్ట్‌లు, QR కోడ్‌లు మరియు UPI చెల్లింపు అభ్యర్థనలను జెమిని AI తో విశ్లేషించండి.",
    ctaScanNow: "+ అనుమానాస్పద కంటెంట్ స్కాన్ చేయండి",
    quickAnalyzersTitle: "త్వరిత రిస్క్ ఎనలైజర్లు",
    statTotalScans: "మొత్తం స్కాన్లు",
    statSafe: "తక్కువ రిస్క్",
    statSuspicious: "అనుమానాస్పదం",
    statHighRisk: "అధిక ప్రమాద బెదిరింపులు",
    howItWorksTitle: "స్కామ్‌షీల్డ్ AI ఎలా పనిచేస్తుంది",
    howItWorks1: "అనుమానాస్పద లింక్, మెసేజ్ లేదా UPI ID పేస్ట్ చేయండి లేదా స్క్రీన్‌షాట్ అప్‌లోడ్ చేయండి.",
    howItWorks2: "జెమిని AI ముప్పు సంకేతాలు, నకిలీ గుర్తింపు మరియు ఒత్తిడి వ్యూహాలను విశ్లేషిస్తుంది.",
    howItWorks3: "వెంటనే వివరణాత్మక ఫలితాలు మరియు రక్షణ చర్యలను పొందండి.",
    limitationNoticeTitle: "మాన్యువల్ సమర్పణ గోప్యతా మోడల్",
    limitationNoticeDesc: "స్కామ్‌షీల్డ్ AI మీరు సమర్పించిన కంటెంట్‌ను మాత్రమే విశ్లేషిస్తుంది. ఇది మీ SMS లేదా కాల్‌లను నిఘా ఉంచదు.",
    recentScansTitle: "ఇటీవలి స్కాన్ ఫలితాలు",
    viewAllHistory: "మొత్తం చరిత్రను చూడండి →",

    scanHeading: "మల్టీ-సిగ్నల్ థ్రెట్ స్కానర్",
    scanSubheading: "ఫిషింగ్ మరియు మోసాల కోసం లింకులు, సందేశాలు, స్క్రీన్‌షాట్లు లేదా UPI IDలను తనిఖీ చేయండి.",
    tabUrl: "URL / వెబ్‌సైట్",
    tabMessage: "సందేశం / SMS",
    tabImage: "స్క్రీన్‌షాట్ / చిత్రం",
    tabQr: "QR కోడ్",
    tabPayment: "చెల్లింపు / UPI",

    urlInputPlaceholder: "అనుమానాస్పద లింక్‌ను పేస్ట్ చేయండి (ఉదా: https://secure-bank-login.xyz/auth)...",
    messageInputPlaceholder: "అనుమానాస్పద SMS, ఈమెయిల్ లేదా వాట్సాప్ సందేశాన్ని పేస్ట్ చేయండి...",
    paymentInputPlaceholder: "UPI ID లేదా వివరాలు నమోదు చేయండి (ఉదా: refund-desk@okhdfcbank)...",
    qrInputPlaceholder: "QR కంటెంట్ పేస్ట్ చేయండి (ఉదా: upi://pay?pa=...)...",

    btnAnalyze: "స్కామ్‌షీల్డ్ AI తో విశ్లేషించండి",
    btnAnalyzing: "ముప్పు సంకేతాలను విశ్లేషిస్తోంది...",
    btnCameraCapture: "కెమెరాతో ఫోటో తీయండి",
    btnUploadScreenshot: "స్క్రీన్‌షాట్ అప్‌లోడ్ చేయండి",
    btnPasteClipboard: "క్లిప్‌బోర్డ్ నుండి పేస్ట్ చేయండి",
    btnTrySample: "డెమో శాంపిల్ ప్రయత్నించండి",
    demoSamplesTitle: "లేదా వాస్తవ మోసపూరిత ఉదాహరణలతో తనిఖీ చేయండి:",

    dragDropImage: "స్క్రీన్‌షాట్ లేదా బిల్లు చిత్రాన్ని ఇక్కడ డ్రాగ్ చేయండి",
    orSelectFile: "లేదా గ్యాలరీ నుండి ఫైల్‌ను ఎంచుకోండి",
    imageSizeLimit: "PNG, JPEG, WEBP 15MB వరకు అనుమతి",
    removeImage: "చిత్రాన్ని తొలగించండి",
    cameraModalTitle: "లైవ్ కెమెరా క్యాప్చర్",
    takeSnapshot: "ఫోటో తీయండి",
    switchCamera: "కెమెరా మార్చండి",
    closeCamera: "మూసివేయండి",
    cameraPermissionDenied: "కెమెరా అనుమతి నిరాకరించబడింది. బ్రౌజర్ సెట్టింగ్‌లలో అనుమతి ఇవ్వండి.",
    cameraError: "కెమెరాను యాక్సెస్ చేయడం సాధ్యం కాలేదు.",

    analysisResultTitle: "ముప్పు రిస్క్ అంచనా",
    riskScoreLabel: "రిస్క్ స్కోరు",
    whatWasDetectedLabel: "గుర్తించిన అంశం",
    warningSignsLabel: "ముఖ్య హెచ్చరిక సంకేతాలు",
    recommendedStepsLabel: "సిఫార్సు చేసిన రక్షణ చర్యలు",
    evidenceAssessmentLabel: "సాక్ష్యం & స్పష్టత అంచనా",
    technicalTelemetryLabel: "సాంకేతిక వివరాలు",
    btnCopyReport: "పూర్తి నివేదిక కాపీ చేయండి",
    btnReportCopied: "నివేదిక కాపీ చేయబడింది!",
    btnSpeakExplanation: "వాయిస్ సారాంశం వినండి",
    btnStopAudio: "వాయిస్ ఆపండి",
    btnScanAnother: "మరొకటి స్కాన్ చేయండి",
    btnSaveToHistory: "చరిత్రలో భద్రపరచండి",
    btnSavedToHistory: "చరిత్రలో భద్రపరచబడింది",
    btnDeleteScan: "రికార్డును తొలగించండి",
    btnRetryScan: "మళ్లీ ప్రయత్నించండి",
    safetyNoticeDisclaimer: "గమనిక: ఏ AI కూడా 100% ఖచ్చితమైన భద్రతకు హామీ ఇవ్వలేదు. ఎల్లప్పుడూ జాగ్రత్త వహించండి.",

    historyTitle: "స్కాన్ చరిత్ర",
    historySubtitle: "మీ బ్రౌజర్ యొక్క లోకల్ స్టోరేజ్‌లో సురక్షితంగా భద్రపరచబడింది.",
    searchHistoryPlaceholder: "కీవర్డ్, డొమైన్ లేదా ముప్పు ద్వారా శోధించండి...",
    filterAll: "అన్ని స్కాన్లు",
    filterLowRisk: "తక్కువ రిస్క్",
    filterSuspicious: "అనుమానాస్పదం",
    filterHighRisk: "అధిక ప్రమాదం",
    btnClearAllHistory: "మొత్తం చరిత్రను తొలగించండి",
    confirmClearTitle: "మొత్తం స్కాన్ చరిత్రను తొలగించాలా?",
    confirmClearMsg: "ఈ చర్య మీ పరికరంలో భద్రపరిచిన అన్ని రికార్డులను శాశ్వతంగా తొలగిస్తుంది.",
    noHistoryFound: "స్కాన్ రికార్డులు కనుగొనబడలేదు.",
    historyTrackingDisabledNotice: "చరిత్రను భద్రపరచడం సెట్టింగ్‌లలో నిలిపివేయబడింది.",
    localStorageNote: "డేటా మీ పరికరంలో మాత్రమే ఉంటుంది మరియు ఏ సర్వర్‌కు అప్‌లోడ్ చేయబడదు.",
    exportJson: "డేటాను ఎగుమతి చేయండి (JSON)",

    safetyHubTitle: "సైబర్ భద్రతా రక్షణ కేంద్రం",
    safetyHubSubtitle: "మోసాల నివారణ పద్ధతులు, హెల్ప్‌లైన్లు మరియు భద్రతా మార్గదర్శకాలు.",
    emergencyHotlineIndia: "జాతీయ సైబర్ క్రైమ్ హెల్ప్‌లైన్ (భారతదేశం): 1930 కి కాల్ చేయండి",
    emergencyHotlineDesc: "ఆర్థిక మోసాలు జరిగిన వెంటనే గోల్డెన్ అవర్‌లో 1930 కి కాల్ చేయండి (cybercrime.gov.in).",
    phishingGuideTitle: "ఫిషింగ్ లింకులు మరియు నకిలీ డొమైన్‌లు",
    upiSafetyGuideTitle: "UPI & డిజిటల్ చెల్లింపుల భద్రతా నియమాలు",
    generalRulesTitle: "మోసాల నుండి రక్షణకు 3 బంగారు నియమాలు",
    goldenRule1Title: "1. డబ్బును స్వీకరించడానికి ఎప్పుడూ UPI PIN అవసరం లేదు",
    goldenRule1Desc: "ఎవరైనా రిఫండ్ లేదా బహుమతి పొందడానికి UPI PIN నమోదు చేయమని లేదా QR కోడ్ స్కాన్ చేయమని చెబితే, అది 100% మోసమే.",
    goldenRule2Title: "2. అధికారిక విద్యుత్ విభాగం ఎప్పుడూ ఈ రాత్రి కనెక్షన్ కట్ చేస్తామని బెదిరించదు",
    goldenRule2Desc: "విద్యుత్ బోర్డులు మరియు బ్యాంకులు రిజిస్టర్డ్ SMS హెడర్‌లను పంపుతాయి, వ్యక్తిగత వాట్సాప్ నంబర్‌లను ఇవ్వవు.",
    goldenRule3Title: "3. SMS లింకుల నుండి ఎప్పుడూ APK ఫైళ్లను డౌన్‌లోడ్ చేయవద్దు",
    goldenRule3Desc: "మోసగాళ్ళు 'KYC అప్‌డేట్' పేరుతో నకిలీ APK లను పంపి OTP లను దొంగిలిస్తారు.",

    settingsTitle: "సెట్టింగ్‌లు & ప్రాధాన్యతలు",
    settingsSubtitle: "భాష, థీమ్ మరియు లోకల్ గోప్యతా సెట్టింగ్‌లను నిర్వహించండి.",
    languageSectionTitle: "ప్రదర్శన భాష",
    languageSectionDesc: "యాప్ మరియు విశ్లేషణ కోసం మీకు నచ్చిన భాషను ఎంచుకోండి.",
    themeSectionTitle: "రూపం (Theme)",
    themeSectionDesc: "లైట్ లేదా డార్క్ మోడ్‌ను ఎంచుకోండి.",
    themeLight: "లైట్ మోడ్",
    themeDark: "డార్క్ మోడ్",
    themeSystem: "సిస్టమ్ డిఫాల్ట్",
    privacySectionTitle: "గోప్యత & నిల్వ నియంత్రణలు",
    privacySectionDesc: "మీ పరికరంలో స్కాన్ చరిత్రను నిర్వహించండి.",
    enableHistoryToggle: "స్కాన్ చరిత్రను భద్రపరచండి",
    enableHistoryDesc: "శీఘ్ర సమీక్ష కోసం స్కాన్ రికార్డులను బ్రౌజర్ స్టోరేజ్‌లో ఉంచండి.",
    storedScansCount: "పరికరంలో భద్రపరచిన రికార్డులు",
    btnClearHistoryData: "మొత్తం రికార్డులను క్లియర్ చేయండి",
    aboutSectionTitle: "స్కామ్‌షీల్డ్ AI గురించి",
    aboutSectionDesc: "ఆర్కిటెక్చర్ మరియు భద్రతా పరిమితులు.",
    aboutModelLabel: "థ్రెట్ ఇంటెలిజెన్స్ ఇంజిన్: జెమిని మల్టీమోడల్ AI",
    aboutArchitectureDesc: "React, TypeScript, Tailwind CSS, Express మరియు Gemini 2.5/3.7 Flash ద్వారా నిర్మించబడింది.",
    legalDisclaimerTitle: "చట్టపరమైన నిరాకరణ",
    legalDisclaimerDesc: "స్కామ్‌షీల్డ్ AI సాధ్యమైన ముప్పు విశ్లేషణను అందిస్తుంది. ముఖ్యమైన లావాదేవీలను స్వతంత్రంగా నిర్ధారించుకున్న తర్వాతే చేయండి.",
    cancel: "రద్దు చేయండి",
    delete: "తొలగించండి",
    confirm: "నిర్ధారించండి",
  },
};
