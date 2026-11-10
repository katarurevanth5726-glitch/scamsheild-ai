# ScamShield AI — AI Scam Detector & Online Fraud Protection

<div align="center">
  <img src="web/public/assets/branding/logo-full.png" alt="ScamShield AI Logo" width="380" />
  <p><strong>Detect. Understand. Stay Safe.</strong></p>
  <p>An intelligent, privacy-first cybersecurity assistant that helps users detect deceptive UPI payment requests, phishing URLs, coercive SMS messages, unverified QR codes, and fake transaction screenshots before taking action.</p>

  <p>
    <a href="https://scamsheild-ai-jhga.onrender.com/"><img src="https://img.shields.io/badge/Live_Demo-Render-00E5FF?style=flat-square" alt="Live Demo" /></a>
    <img src="https://img.shields.io/badge/Node.js-v20%2B-339933?style=flat-square&logo=node.js" alt="Node.js" />
    <img src="https://img.shields.io/badge/AI_Engine-Gemini_3.8_Flash-7C3AED?style=flat-square" alt="Gemini AI" />
    <img src="https://img.shields.io/badge/Tests-188_Passing-10B981?style=flat-square" alt="Tests" />
    <img src="https://img.shields.io/badge/License-MIT-blue?style=flat-square" alt="License" />
  </p>
</div>

---

## Overview

As digital transactions and online interactions expand, deceptive tactics—from fake payment receipts and advance-fee QR codes to smishing links and credential phishing—have grown increasingly sophisticated. 

**ScamShield AI** combines instant deterministic heuristic analysis with Google Gemini multimodal reasoning to provide a transparent, explainable second look before sending money, disclosing OTPs, or clicking unknown links.

### Key Highlights
- **Cyberpunk Premium Interface:** High-contrast responsive dark theme with accessible focus outlines and minimal layout shift.
- **Explainable Threat Rubric:** Every scan is evaluated against an open 6-tier rubric (Levels 0–5) explaining *why* a threat was flagged rather than presenting an arbitrary black-box score.
- **Dual-Engine Architecture:** Instant client-side and server heuristic rules provide dependable fallback verification even if external AI APIs are unreachable or offline.
- **In-Memory Privacy:** Images, receipts, and user texts are analyzed ephemerally in volatile memory and are **never** stored in centralized databases.
- **Zero-Bundle Web Client:** Built with standard ES modules, semantic HTML5, and native Web APIs for ultra-fast load times without heavyweight bundlers.

---

## Five Core Detection Modules

| Scanner | Target | Detection Capabilities |
| :--- | :--- | :--- |
| **UPI Fraud Checker** | Payee VPAs & `upi://pay` URIs | Validates PSP syntax, detects lookalike handles, enforces currency bounds, and flags advance-payment "receive money with PIN" deception traps. |
| **Phishing URL Checker** | Web addresses & shortened links | Analyzes numeric IP hosts, embedded credentials, excessive subdomain nesting, homoglyph lookalikes, and known phishing indicators without visiting target URLs. |
| **SMS Scam Detector** | SMS, WhatsApp, and chat text | Highlights urgency coercion, authority impersonation (banks, discoms, courier delivery), lottery scams, and credential theft (OTP/password solicitations). |
| **QR Code Scam Checker** | Payment & website QR codes | Classifies raw QR payloads into `UPI_URI`, `UPI_VPA`, `URL`, or plain text, warning against fraudulent sticker overlays and unauthorized money collection requests. |
| **Screenshot Analyzer** | Transaction receipts & chat photos | Vision-based analysis of payment success screens to identify doctored timestamps, font inconsistencies, and fake bank confirmation templates. |

---

## Explainable 6-Tier Scoring Rubric (Rubric v1)

ScamShield AI standardizes threat evaluation across all modules using a deterministic 6-tier rubric:

- **Level 0 — Safe / No Warning Indicators:** No known deceptive patterns identified. (Educational check; does not guarantee third-party reputation).
- **Level 1 — Low Risk / Weak Indicator:** Single minor indicator (e.g., plain HTTP URL, generic greetings, unformatted payee name).
- **Level 2 — Suspicious / Multiple Indicators:** Multiple weak warning signals or a single meaningful anomaly (e.g., IP-hosted URL, missing payee identity).
- **Level 3 — Suspicious with Pressure:** Advance-fee demand or urgency threats (e.g., "Electricity cutoff in 2 hours", "Account blocked").
- **Level 4 — High Risk / Critical Request:** Direct solicitation of sensitive credentials (passwords, PINs, OTPs) or remote-access desktop software installation (AnyDesk, TeamViewer).
- **Level 5 — Critical / Coercive Takeover:** Level-4 credential solicitation combined with active impersonation, urgent threats, or counterfeit payment receipts.
- **UNABLE — Insufficient Evidence:** Triggered when image quality is unreadable or AI analysis is unavailable, ensuring no fabricated scores are produced.

---

## Technical Stack & Architecture

- **Frontend:** Pure HTML5, CSS3 (Custom Properties & Flex/Grid), Vanilla JavaScript (ES modules).
- **Backend:** Node.js HTTP server (`web/server.mjs`) with native `node:zlib` gzip compression and ETag/304 conditional caching.
- **AI Integration:** Google Gemini API (`gemini-3.8-flash` primary with automatic graceful fallback to `gemini-3.5-flash-lite`).
- **Intelligence Feeds:** Automated multi-source ingestion pipelines integrating feeds from URLhaus (abuse.ch) and PhishTank.
- **Testing:** Node.js native test runner (`node:test`, `node:assert`).

---

## Getting Started

### Prerequisites
- Node.js v20.x or higher
- Optional: Gemini API Key (for multimodal AI features; deterministic local rules run without an API key)

### Installation & Local Setup

1. **Clone the repository:**
   ```bash
   git clone https://github.com/<owner>/ScamShield-Collab.git
   cd ScamShield-Collab
   ```

2. **Configure environment variables (optional):**
   ```bash
   # In web directory, copy or create .env
   cp .env.example web/.env
   # Set GEMINI_API_KEY=your_key_here
   ```

3. **Start the local server:**
   ```bash
   npm --prefix web start
   ```
   Open [http://localhost:3000](http://localhost:3000) in your browser.

4. **Run the test suite:**
   ```bash
   npm --prefix web test
   ```
   All 188 automated unit and end-to-end integration tests will run.

---

## Responsible Disclosure & Safety Disclaimers

- **Educational Purpose:** ScamShield AI is a proactive educational security assistant designed to highlight fraud indicators. It does not replace independent verification with official banking institutions or law enforcement.
- **Reporting Urgent Crimes in India:**
  - National Cyber Crime Reporting Portal: [https://cybercrime.gov.in](https://cybercrime.gov.in)
  - National Cyber Financial Fraud Helpline: Call **1930**
  - Sanchar Saathi (Chakshu) Portal: [https://sancharsaathi.gov.in](https://sancharsaathi.gov.in)
- For vulnerability reports, please review our [SECURITY.md](SECURITY.md).

---

## License

This project is licensed under the [MIT License](LICENSE).
