import { SampleScanItem } from './types.js';

export const SAMPLE_SCANS: SampleScanItem[] = [
  // URL Samples
  {
    id: 'sample-url-1',
    title: 'Bank KYC Update Phishing Portal',
    description: 'Deceptive login clone attempting to harvest banking credentials',
    type: 'URL',
    content: 'http://secure-update-hdfc-kyc-auth.net-verify.com/login',
    riskCategory: 'High risk',
    metadata: {
      category: 'Credential Harvesting',
      impersonationTarget: 'HDFC Bank',
    },
  },
  {
    id: 'sample-url-2',
    title: 'Suspicious Discount Voucher Domain',
    description: 'Unknown top-level domain offering unrealistic 85% cashback',
    type: 'URL',
    content: 'http://super-discount-deal99.xyz/offer?promo=save80',
    riskCategory: 'Suspicious',
    metadata: {
      category: 'Discount Scam',
      tld: '.xyz',
    },
  },
  {
    id: 'sample-url-3',
    title: 'Official Search Engine Homepage',
    description: 'Standard authenticated search portal with valid SSL certificate',
    type: 'URL',
    content: 'https://www.google.com',
    riskCategory: 'Low risk',
    metadata: {
      category: 'Legitimate Domain',
    },
  },

  // Message / SMS Samples
  {
    id: 'sample-msg-1',
    title: 'Urgent Electricity Disconnection Notice',
    description: 'Intimidation scam threatening power cut tonight with fake officer number',
    type: 'MESSAGE',
    content: 'URGENT NOTICE: Dear consumer, your electricity connection will be disconnected tonight at 9:30 PM from the power station because your previous month bill was not updated. Please immediately contact our Electricity Officer at 9876543210 to avoid disconnection.',
    riskCategory: 'High risk',
    metadata: {
      threatType: 'Utility Disconnection Scam',
      urgencyMarker: 'Tonight at 9:30 PM',
    },
  },
  {
    id: 'sample-msg-2',
    title: 'Lottery Cash Reward Claim',
    description: 'Unsolicited financial prize bait asking victim to click a claim link',
    type: 'MESSAGE',
    content: 'Congratulations! You have won ₹50,000 in the National Grand Lucky Draw. Click immediately to claim your cash reward directly into your bank account: http://claim-reward-prize50k.xyz/win',
    riskCategory: 'High risk',
    metadata: {
      threatType: 'Advance Prize Fraud',
    },
  },
  {
    id: 'sample-msg-3',
    title: 'Courier Address Verification Alert',
    description: 'Package delivery notification with shortened obfuscated URL',
    type: 'MESSAGE',
    content: 'Dear customer, your courier parcel #IN-98213 has an incorrect delivery address. Update immediately here: https://tinyurl.com/pkg-verify-892',
    riskCategory: 'Suspicious',
    metadata: {
      threatType: 'Package Delivery Phishing',
    },
  },
  {
    id: 'sample-msg-4',
    title: 'Personal Family Message',
    description: 'Routine personal text without suspicious links, requests, or threats',
    type: 'MESSAGE',
    content: 'Hi! I will reach home by 7:30 PM today. Please keep the dinner ready!',
    riskCategory: 'Low risk',
    metadata: {
      threatType: 'Normal Conversation',
    },
  },

  // Payment / UPI Samples
  {
    id: 'sample-pay-1',
    title: 'Customer Care Refund UPI Collect Trap',
    description: 'Fraudulent UPI request instructing user to enter UPI PIN to receive money',
    type: 'PAYMENT',
    content: 'upi:paytm-refund-helpdesk@ybl | Narrative: "Approve ₹4,999 request in your GPay app and enter UPI PIN to receive instant bank refund."',
    riskCategory: 'High risk',
    metadata: {
      scamModality: 'UPI PIN Reverse Debit Fraud',
      upiVpa: 'paytm-refund-helpdesk@ybl',
    },
  },
  {
    id: 'sample-pay-2',
    title: 'Unverified Classifieds Advance Payment Request',
    description: 'Seller demanding 50% upfront deposit on a luxury smartphone',
    type: 'PAYMENT',
    content: 'upi:deals99_fast@apl | Message: "Pay ₹15,000 50% advance token for iPhone 15 Pro delivery via courier"',
    riskCategory: 'Suspicious',
    metadata: {
      scamModality: 'Advance Fee Fraud',
    },
  },
  {
    id: 'sample-pay-3',
    title: 'Verified Official Utility Bill Pay',
    description: 'Registered electricity board merchant aggregator payment handle',
    type: 'PAYMENT',
    content: 'upi:electricity.billpay@axisbank | Official Utility Bill Collection',
    riskCategory: 'Low risk',
    metadata: {
      merchantType: 'Verified Utility Aggregator',
    },
  },

  // QR Code Samples
  {
    id: 'sample-qr-1',
    title: 'Fake Refund Collect QR Code',
    description: 'QR encoding a ₹5,000 debit request masquerading as support refund',
    type: 'QR_CODE',
    content: 'upi://pay?pa=refund-support-desk@okhdfcbank&pn=OfficialSupportDesk&am=5000&cu=INR',
    riskCategory: 'High risk',
    metadata: {
      vpa: 'refund-support-desk@okhdfcbank',
      intent: 'UPI Debit (Pre-set ₹5,000)',
    },
  },
  {
    id: 'sample-qr-2',
    title: 'Suspicious Web Sync QR',
    description: 'QR code directing to unverified third-party authorization website',
    type: 'QR_CODE',
    content: 'http://whatsapp-web-qr-sync.auth-session.top/scan?token=92831',
    riskCategory: 'High risk',
    metadata: {
      targetUrl: 'http://whatsapp-web-qr-sync.auth-session.top',
    },
  },
  {
    id: 'sample-qr-3',
    title: 'In-Store Supermarket Merchant Checkout QR',
    description: 'Standard retail store point-of-sale dynamic payment identifier',
    type: 'QR_CODE',
    content: 'upi://pay?pa=freshmart.retail@icici&pn=FreshMartStore&cu=INR',
    riskCategory: 'Low risk',
    metadata: {
      merchant: 'FreshMartStore',
    },
  },
];
