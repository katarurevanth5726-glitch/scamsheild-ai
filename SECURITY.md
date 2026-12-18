# Security Policy — ScamShield AI

## Responsible Disclosure & Reporting Vulnerabilities

The ScamShield AI development team takes user privacy and security seriously. If you discover a potential vulnerability, bug, or security risk in our detection pipelines or web service, please report it responsibly so we can remediate it promptly.

### How to Report a Vulnerability
- **Email:** Send details to the repository maintainers or file a private security advisory on GitHub via the Security tab.
- **Details to Include:**
  - Description of the issue and affected components (e.g., API endpoint, client validation, feed ingestion).
  - Reproducible steps or proof-of-concept payload (safe synthetic samples only; do not attack production infrastructure).
  - Assessment of potential impact.

Please do not disclose the vulnerability publicly or exploit it against live users until it has been reviewed and addressed.

---

## Privacy Architecture & Data Handling Principles

ScamShield AI is engineered around strict privacy-preserving principles:

1. **In-Memory Volatile Processing:**
   - User-submitted images, screenshots, and text messages analyzed via AI or heuristic engines are evaluated in volatile memory and are **never permanently written to disk or database records**.
2. **Device-Local History:**
   - Scan history is maintained solely within the user's local browser (`localStorage`) if history is enabled. No central analytics profile tracks individual scan targets.
3. **SSRF & Ingestion Safeguards:**
   - URL validators enforce strict Server-Side Request Forgery (SSRF) defenses, blocking loopback addresses, private subnet ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), and cloud metadata IP endpoints (`169.254.169.254`).
4. **Attribution & Feed Licensing:**
   - Threat intelligence records sourced from community repositories (URLhaus, PhishTank) strictly adhere to open data licensing (CC0 / Attribution) and undergo multi-source provenance checks.

---

## Operational Limitations & Security Disclaimers

- **Heuristic Indicators:** ScamShield AI produces heuristic risk evaluations based on detected deception signals. It does not provide judicial determinations or guaranteed financial protection.
- **Reporting Urgent Crime:** For active cyber fraud incidents in India, immediately contact the National Cyber Crime Helpline at **1930** or submit an incident report at [cybercrime.gov.in](https://cybercrime.gov.in).

