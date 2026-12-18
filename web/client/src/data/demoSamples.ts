import { AnalysisResult, SampleScanItem } from '../types';

export const DEMO_SAMPLES: SampleScanItem[] = [
  // 1. Phishing URL
  {
    id: 'demo-phish-hdfc',
    title: 'HDFC NetBanking KYC Phishing Link',
    description: 'Lookalike domain attempting to harvest customer login credentials and OTPs',
    type: 'URL',
    content: 'http://secure-update-hdfc-kyc-auth.net-verify.com/login',
    riskCategory: 'High risk',
    metadata: {
      domain: 'net-verify.com',
      subdomain: 'secure-update-hdfc-kyc-auth',
      protocol: 'http (unencrypted)',
      target: 'HDFC Bank',
    },
  },

  // 2. Urgent Power Disconnection SMS
  {
    id: 'demo-elec-sms',
    title: 'Urgent Electricity Disconnection Threat SMS',
    description: 'Coercive panic message threatening disconnection tonight at 9:30 PM with an unofficial mobile number',
    type: 'MESSAGE',
    content: 'URGENT NOTICE: Dear consumer, your electricity connection will be disconnected tonight at 9:30 PM from the power station because your previous month bill was not updated. Please immediately contact our Electricity Officer at 9876543210 to avoid disconnection.',
    riskCategory: 'High risk',
    metadata: {
      urgency: 'Tonight at 9:30 PM',
      coercion: 'Disconnection threat',
      channel: 'Unofficial mobile phone number',
    },
  },

  // 3. Fake Lottery Prize
  {
    id: 'demo-lottery-prize',
    title: 'Lucky Draw ₹50,000 Cash Prize Scam',
    description: 'Advance fee lottery prize bait requesting personal account details via suspicious TLD',
    type: 'MESSAGE',
    content: 'Congratulations! You have won ₹50,000 in the National Grand Lucky Draw. Click immediately to claim your cash reward into your bank account: http://claim-reward-prize50k.xyz/win',
    riskCategory: 'High risk',
    metadata: {
      bait: '₹50,000 lottery win',
      tld: '.xyz',
    },
  },

  // 4. UPI Reverse Collect Trap
  {
    id: 'demo-upi-collect',
    title: 'Customer Care Refund UPI Collect Trap',
    description: 'Fraudulent UPI request instructing user to authorize debit PIN to "receive" a refund',
    type: 'PAYMENT',
    content: 'upi:paytm-refund-helpdesk@ybl | Narrative: "Approve ₹4,999 request in GPay and enter UPI PIN to receive instant bank refund."',
    riskCategory: 'High risk',
    metadata: {
      vpa: 'paytm-refund-helpdesk@ybl',
      mechanism: 'Reverse collect request (User enters PIN to pay, not receive)',
    },
  },

  // 5. Fraudulent Refund QR Code
  {
    id: 'demo-qr-refund',
    title: 'Fake Support Refund Debit QR Code',
    description: 'QR encoding pre-set ₹5,000 debit request masquerading as support refund',
    type: 'QR_CODE',
    content: 'upi://pay?pa=refund-support-desk@okhdfcbank&pn=OfficialSupportDesk&am=5000&cu=INR',
    riskCategory: 'High risk',
    metadata: {
      pa: 'refund-support-desk@okhdfcbank',
      pn: 'OfficialSupportDesk',
      am: '5000',
      cu: 'INR',
    },
  },

  // 6. Suspicious Discount Domain
  {
    id: 'demo-url-discount',
    title: 'Suspicious 85% Flash Sale Domain',
    description: 'Unrealistic heavy discount voucher hosted on an unverified TLD',
    type: 'URL',
    content: 'http://super-discount-deal99.xyz/offer?promo=save85',
    riskCategory: 'Suspicious',
    metadata: {
      domain: 'super-discount-deal99.xyz',
      tld: '.xyz',
      unencrypted: 'http',
    },
  },

  // 7. Legitimate Search Portal (Safe Control)
  {
    id: 'demo-safe-google',
    title: 'Official Google Search Portal',
    description: 'Authentic high-reputation search portal with verified TLS certificate',
    type: 'URL',
    content: 'https://www.google.com',
    riskCategory: 'Low risk',
    metadata: {
      domain: 'google.com',
      protocol: 'https',
      classification: 'Verified Domain',
    },
  },
];

export const PRESET_DEMO_RESULTS: Record<string, AnalysisResult> = {
  'demo-phish-hdfc': {
    id: 'demo-result-phish-hdfc',
    scanType: 'URL',
    inputPreview: 'http://secure-update-hdfc-kyc-auth.net-verify.com/login',
    fullInput: 'http://secure-update-hdfc-kyc-auth.net-verify.com/login',
    riskLevel: 'High risk',
    riskScore: 5,
    scoreMax: 5,
    scoringVersion: 'rubric-v1',
    isDemo: true,
    whatWasDetected:
      'High-confidence credential harvesting phishing portal. The domain "net-verify.com" uses misleading subdomains to impersonate HDFC Bank security verification over an insecure HTTP connection.',
    specificWarningSigns: [
      {
        title: 'Domain Impersonation / Subdomain Spoofing',
        description:
          'The actual root domain is "net-verify.com", NOT "hdfcbank.com". Scammers prepended bank brand names into the subdomain to deceive victims.',
        severity: 'CRITICAL',
      },
      {
        title: 'Unencrypted Connection (Plain HTTP)',
        description:
          'Legitimate banking institutions strictly mandate encrypted HTTPS connections. This URL transmits sensitive data in plaintext.',
        severity: 'CRITICAL',
      },
      {
        title: 'Urgent KYC Verification Lure',
        description:
          'The URL structure mimics a mandatory KYC update page, a classic vector for stealing netbanking user IDs, passwords, and OTPs.',
        severity: 'WARNING',
      },
    ],
    recommendedNextSteps: [
      'Do NOT enter any account numbers, netbanking passwords, or OTPs.',
      'Close this browser tab immediately.',
      'Access your bank exclusively by typing the official website address directly into your browser or using the official mobile app.',
      'If you already entered credentials, immediately change your netbanking password and contact HDFC Bank customer support.',
    ],
    evidenceAssessment:
      'Sufficient technical evidence: The domain ownership is entirely detached from the genuine banking entity and lacks SSL encryption.',
    technicalSignals: {
      'Extracted Host': 'secure-update-hdfc-kyc-auth.net-verify.com',
      'Root Domain': 'net-verify.com',
      'Protocol': 'HTTP (Insecure / Unencrypted)',
      'Brand Targeted': 'HDFC Bank',
      'Threat Category': 'Phishing / Credential Harvesting',
    },
    analysisEngine: 'ScamShield Threat Engine (Demo Sample)',
    timestamp: Date.now(),
  },

  'demo-elec-sms': {
    id: 'demo-result-elec-sms',
    scanType: 'MESSAGE',
    inputPreview: 'URGENT NOTICE: Dear consumer, your electricity connection will be disconnected tonight at 9:30 PM...',
    fullInput:
      'URGENT NOTICE: Dear consumer, your electricity connection will be disconnected tonight at 9:30 PM from the power station because your previous month bill was not updated. Please immediately contact our Electricity Officer at 9876543210 to avoid disconnection.',
    riskLevel: 'High risk',
    riskScore: 5,
    scoreMax: 5,
    scoringVersion: 'rubric-v1',
    isDemo: true,
    whatWasDetected:
      'Intimidation and artificial urgency scam. Scammers impersonate power utility authorities, threatening immediate service cutoff to coerce the victim into calling a personal mobile number.',
    specificWarningSigns: [
      {
        title: 'Artificial Panic & Immediate Deadline',
        description:
          'Claims power will be cut tonight at 9:30 PM to induce panic and prevent the victim from calmly verifying through official utility portals.',
        severity: 'CRITICAL',
      },
      {
        title: 'Unofficial Personal Contact Number',
        description:
          'Directs calls to a personal 10-digit mobile number rather than registered official electricity board helpline numbers.',
        severity: 'CRITICAL',
      },
      {
        title: 'Remote Access / APK Fraud Vector',
        description:
          'When called, these fraudulent operators typically instruct victims to install remote access apps (AnyDesk, TeamViewer) or pay a nominal ₹10 fee through a malicious link.',
        severity: 'CRITICAL',
      },
    ],
    recommendedNextSteps: [
      'Do NOT call the phone number mentioned in the SMS.',
      'Check your actual electricity bill payment status on your state power utility official website or official consumer app.',
      'Report the sender mobile number to the National Cyber Crime Reporting Portal (1930 / cybercrime.gov.in) or Chakshu portal.',
    ],
    evidenceAssessment:
      'High-confidence match for known nationwide power disconnection utility fraud playbooks.',
    technicalSignals: {
      'Extracted Contact': '9876543210',
      'Urgency Marker': 'Tonight at 9:30 PM',
      'Attack Class': 'Social Engineering / Coercion',
      'Target Entity': 'Power Distribution Utility',
    },
    analysisEngine: 'ScamShield Threat Engine (Demo Sample)',
    timestamp: Date.now(),
  },

  'demo-lottery-prize': {
    id: 'demo-result-lottery-prize',
    scanType: 'MESSAGE',
    inputPreview: 'Congratulations! You have won ₹50,000 in the National Grand Lucky Draw. Click immediately to claim...',
    fullInput:
      'Congratulations! You have won ₹50,000 in the National Grand Lucky Draw. Click immediately to claim your cash reward into your bank account: http://claim-reward-prize50k.xyz/win',
    riskLevel: 'High risk',
    riskScore: 4,
    scoreMax: 5,
    scoringVersion: 'rubric-v1',
    isDemo: true,
    whatWasDetected:
      'Advance-fee lottery and cash prize reward scam. Unsolicited promises of prize money require clicking an untrusted link to pay advance processing fees or share bank credentials.',
    specificWarningSigns: [
      {
        title: 'Unsolicited Financial Reward Bait',
        description: 'You cannot win a lottery or lucky draw you never entered.',
        severity: 'CRITICAL',
      },
      {
        title: 'Suspicious Cheap TLD (.xyz)',
        description:
          'The link uses the ".xyz" top-level domain, commonly favored by transient phishing and scam campaigns due to low registration friction.',
        severity: 'WARNING',
      },
      {
        title: 'Advance Fee Extortion Mechanism',
        description:
          'These sites prompt victims to pay "processing fees", "GST", or "clearance tax" upfront before supposedly releasing the fake prize.',
        severity: 'CRITICAL',
      },
    ],
    recommendedNextSteps: [
      'Do NOT click the link or provide any banking information.',
      'Block and delete the message sender.',
      'Remember: Genuine lotteries and rewards never require you to pay money to receive winnings.',
    ],
    evidenceAssessment:
      'Clear indicators of classic advance-fee prize fraud.',
    technicalSignals: {
      'Target Domain': 'claim-reward-prize50k.xyz',
      'TLD': '.xyz',
      'Claimed Amount': '₹50,000',
      'Threat Category': 'Advance-Fee Fraud',
    },
    analysisEngine: 'ScamShield Threat Engine (Demo Sample)',
    timestamp: Date.now(),
  },

  'demo-upi-collect': {
    id: 'demo-result-upi-collect',
    scanType: 'PAYMENT',
    inputPreview: 'upi:paytm-refund-helpdesk@ybl | Narrative: "Approve ₹4,999 request in GPay and enter UPI PIN..."',
    fullInput:
      'upi:paytm-refund-helpdesk@ybl | Narrative: "Approve ₹4,999 request in GPay and enter UPI PIN to receive instant bank refund."',
    riskLevel: 'High risk',
    riskScore: 5,
    scoreMax: 5,
    scoringVersion: 'rubric-v1',
    isDemo: true,
    whatWasDetected:
      'Critical UPI Reverse-Collect Payment Trap. Scammers attempt to exploit misunderstanding of UPI PIN authorization: entering your PIN always DEBITS money from your account, never credits it.',
    specificWarningSigns: [
      {
        title: 'UPI PIN is STRICTLY for Debits (Sending Money)',
        description:
          'You NEVER need to enter your UPI PIN to receive money, refunds, cashbacks, or prizes.',
        severity: 'CRITICAL',
      },
      {
        title: 'Fake Customer Support VPA Handle',
        description:
          'Handle "paytm-refund-helpdesk@ybl" is an ordinary personal VPA registered on Yes Bank/PhonePe, not an official Paytm payment gateway.',
        severity: 'CRITICAL',
      },
      {
        title: 'Collect Request Deception',
        description:
          'Approving this prompt will instantly transfer ₹4,999 from your bank account to the fraudster.',
        severity: 'CRITICAL',
      },
    ],
    recommendedNextSteps: [
      'Decline or reject the collect request in your UPI app immediately.',
      'NEVER enter your UPI PIN when expecting to receive money.',
      'Report the VPA handle directly inside your UPI app (Google Pay, PhonePe, Paytm, BHIM) as fraud.',
    ],
    evidenceAssessment:
      'Definitive fraudulent mechanism identified based on fundamental UPI payment architecture.',
    technicalSignals: {
      'Extracted VPA': 'paytm-refund-helpdesk@ybl',
      'PSP Handle': '@ybl (Yes Bank / PhonePe)',
      'Deception Technique': 'Reverse Collect Request',
      'UPI Rule': 'PIN is entered only to debit/pay, never to receive',
    },
    analysisEngine: 'ScamShield Threat Engine (Demo Sample)',
    timestamp: Date.now(),
  },

  'demo-qr-refund': {
    id: 'demo-result-qr-refund',
    scanType: 'QR_CODE',
    inputPreview: 'upi://pay?pa=refund-support-desk@okhdfcbank&pn=OfficialSupportDesk&am=5000&cu=INR',
    fullInput: 'upi://pay?pa=refund-support-desk@okhdfcbank&pn=OfficialSupportDesk&am=5000&cu=INR',
    riskLevel: 'High risk',
    riskScore: 5,
    scoreMax: 5,
    scoringVersion: 'rubric-v1',
    isDemo: true,
    whatWasDetected:
      'Deceptive QR Code embedding a ₹5,000 UPI Debit intent. Scammers send this QR claiming scanning it will "credit a refund", but scanning automatically opens a payment flow to send ₹5,000 to the fraudster.',
    specificWarningSigns: [
      {
        title: 'QR Codes are strictly for SENDING money',
        description:
          'Scanning a QR code never deposits money into your bank. Scanning a merchant/UPI QR initiates an outbound payment from your account.',
        severity: 'CRITICAL',
      },
      {
        title: 'Pre-Set Debit Amount Parameter (am=5000)',
        description:
          'The QR URI embeds "&am=5000", which instructs your banking app to transfer ₹5,000.',
        severity: 'CRITICAL',
      },
      {
        title: 'Deceptive Display Name (pn=OfficialSupportDesk)',
        description:
          'The fraudster set the payee name parameter to "OfficialSupportDesk" to appear legitimate.',
        severity: 'WARNING',
      },
    ],
    recommendedNextSteps: [
      'Do NOT scan this QR code with any payment or banking app.',
      'If you already scanned it, do NOT enter your UPI PIN.',
      'Report the sender and the payee VPA to your payment provider.',
    ],
    evidenceAssessment:
      'Decoded UPI URI parameters directly confirm an outbound money transfer intent.',
    technicalSignals: {
      'Decoded Protocol': 'UPI Intent URI (upi://pay)',
      'Payee Address (pa)': 'refund-support-desk@okhdfcbank',
      'Payee Name (pn)': 'OfficialSupportDesk',
      'Embedded Amount (am)': '₹5,000.00',
      'Currency (cu)': 'INR',
      'Format Validation': 'Valid UPI URI syntax (Syntactic validity does NOT guarantee recipient legitimacy)',
    },
    analysisEngine: 'ScamShield Threat Engine (Demo Sample)',
    timestamp: Date.now(),
  },

  'demo-url-discount': {
    id: 'demo-result-url-discount',
    scanType: 'URL',
    inputPreview: 'http://super-discount-deal99.xyz/offer?promo=save85',
    fullInput: 'http://super-discount-deal99.xyz/offer?promo=save85',
    riskLevel: 'Suspicious',
    riskScore: 3,
    scoreMax: 5,
    scoringVersion: 'rubric-v1',
    isDemo: true,
    whatWasDetected:
      'Suspicious promotional domain displaying signs of an unverified e-commerce storefront or click-fraud lure. Offers unrealistic 85% discounts on a newly registered low-cost TLD without transport layer encryption.',
    specificWarningSigns: [
      {
        title: 'High-Risk Top Level Domain (.xyz)',
        description:
          'The domain uses a low-reputation TLD frequently associated with short-lived promotional scam campaigns.',
        severity: 'WARNING',
      },
      {
        title: 'Missing HTTPS Security',
        description:
          'The site does not provide SSL/TLS encryption. Any payment or personal data submitted could be intercepted.',
        severity: 'WARNING',
      },
      {
        title: 'Unrealistic Price Bait (85% Off)',
        description:
          'Extreme discount claims are commonly used to attract buyers to counterfeit goods or non-delivery store clones.',
        severity: 'INFO',
      },
    ],
    recommendedNextSteps: [
      'Exercise caution and avoid making online card or UPI payments on this site.',
      'Check independent customer reviews and business registration details before engaging.',
      'Never input personal financial information over unencrypted HTTP.',
    ],
    evidenceAssessment:
      'Moderate risk based on unencrypted communication and typical discount trap characteristics.',
    technicalSignals: {
      'Target Domain': 'super-discount-deal99.xyz',
      'TLD': '.xyz',
      'Protocol': 'HTTP (Unencrypted)',
      'Risk Classification': 'Suspicious Promotional Site',
    },
    analysisEngine: 'ScamShield Threat Engine (Demo Sample)',
    timestamp: Date.now(),
  },

  'demo-safe-google': {
    id: 'demo-result-safe-google',
    scanType: 'URL',
    inputPreview: 'https://www.google.com',
    fullInput: 'https://www.google.com',
    riskLevel: 'Low risk',
    riskScore: 0,
    scoreMax: 5,
    scoringVersion: 'rubric-v1',
    isDemo: true,
    whatWasDetected:
      'Legitimate, well-established public search portal operated by Google LLC. Uses authentic high-trust domain infrastructure with validated HTTPS encryption.',
    specificWarningSigns: [
      {
        title: 'Standard HTTPS Security Verified',
        description: 'Uses valid transport layer encryption with recognized public root authority.',
        severity: 'INFO',
      },
      {
        title: 'Established Top-Level Domain',
        description: 'Authentic root domain matches official global service operator.',
        severity: 'INFO',
      },
    ],
    recommendedNextSteps: [
      'Standard safe browsing hygiene is recommended.',
      'Always verify that search results and external destination links you click remain safe.',
    ],
    evidenceAssessment:
      'Verified authentic global infrastructure.',
    technicalSignals: {
      'Domain': 'google.com',
      'Protocol': 'HTTPS',
      'Status': 'Known Verified Service',
    },
    analysisEngine: 'ScamShield Threat Engine (Demo Sample)',
    timestamp: Date.now(),
  },
};
