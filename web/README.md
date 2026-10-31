# ScamShield AI — web conversion

This `web/` folder runs independently. The original Android source is preserved alongside it.

## Run on your Windows laptop

1. Install Node.js 22.9 or later (Node 24 LTS recommended).
2. Open the extracted project in Antigravity.
3. Open its terminal and run:

```powershell
cd web
npm start
```

4. Open **http://localhost:3000** in your browser.

No npm dependency installation or build step is required. The frontend uses HTML, CSS and JavaScript; the backend uses Node's built-in HTTP server. Keep the backend running while using the app.

## Optional Gemini AI

Local English text, URL and UPI rules work without an API key. To enable Gemini text and image analysis:

```powershell
Copy-Item .env.example .env
```

Edit `web/.env` locally:

```env
PORT=3000
HOST=127.0.0.1
GEMINI_API_KEY=your_actual_key
GEMINI_MODEL=gemini-3.8-flash
```

Restart `npm start`. Tick **Use Gemini AI** before scanning. Do not paste the key into the frontend or commit `.env`. Choose a currently available Gemini model for your account if the configured model is unavailable.

Gemini is called through the backend using Google's `generateContent` REST API, `inlineData` for images and `responseMimeType` for JSON. Documentation: https://ai.google.dev/api/generate-content

## Included

- Responsive scan center for messages, URLs, screenshots, QR content and UPI addresses.
- Optional server-side Gemini analysis with explicit content-sharing consent.
- JPEG, PNG and WebP upload with file size and signature checks, preview and removal.
- Decoded QR payload input; QR image review through Gemini. No automatic QR camera decoding.
- Scores starting at 0 when no configured signals are found; explained 0–29 / 30–69 / 70–100 prototype thresholds.
- Clear “Unable to assess” result when an image cannot be assessed.
- Evidence, recommended actions, JSON report downloads and optional read-aloud.
- Opt-in browser-local summary history, export and deletion. Original text and image bytes are not saved in history; AI explanations may still contain sensitive information.
- Local display-name profile, light/dark preference and 20 selectable AI response languages. The interface and fallback engine remain English.
- Browser speech input when supported, with an additional disclosure before microphone use.
- PWA manifest and cached interface. Offline viewing/history works after a successful first load; new scans need the running backend. AI also needs internet.
- Same-origin API, request limits, CSP, input checks and server-only API key.

## Install on a phone

Once deployed on HTTPS, use the browser's Install app / Add to home screen option. Support and available installation prompts depend on the browser. HTTPS is required for service workers and most microphone features outside localhost.

## Check the implementation

```powershell
npm test
```

15 automated tests cover ordinary conversation, credential requests, protective OTP advice, malformed inputs, URL obfuscation, UPI handling, static serving, unavailable image assessment and mocked Gemini success/failure responses.

## Known limits and migration choices

- The original Android authentication accepted arbitrary credentials and generated a demo profile. The web conversion uses an explicitly local profile instead of pretending to provide secure login. Real authentication and cloud history are not implemented.
- Android notification listeners, background voice services, Android permissions and Room storage are not browser APIs. There is no automatic SMS monitoring, persistent wake-word listener, push notification service or cloud synchronization in this version.
- Local rules are a new, smaller engine informed by the Kotlin implementation; they are not a line-for-line port. Several broad Android keyword rules were narrowed to reduce obvious false positives. They need evaluation against a labeled dataset before making accuracy claims.
- Scores are heuristic signal summaries, not calibrated fraud probabilities. Zero means no configured signals were observed; it does not verify the sender or establish safety.
- The app does not fetch scanned links, check domain reputation, verify payment ownership or perform local OCR. Gemini reviews images only when enabled and configured.
- The server applies an in-memory per-IP rate limit. A public production deployment should add account-based quotas and deployment-level controls; proxy deployments need appropriate rate-limit configuration.
- Live Gemini requests were not verified with an actual key. Browser visual checks were not completed because the execution environment has no installed browser. Test on your laptop before presenting.
- This delivery is source code, not a publicly deployed website. For a Node host, set `HOST=0.0.0.0`, provide the environment variables privately and run `npm start` from `web/`. Serve through HTTPS.

## Suggested manual acceptance check

1. Scan “Hi, shall we meet at college tomorrow?” → 0/100, low indicators.
2. Scan “Urgent! Your account is blocked. Send your OTP immediately.” → high risk.
3. Scan `merchant@bank` → 0 observed signals, with unverified-identity guidance.
4. Try a screenshot with AI off → unable to assess, no numeric score.
5. Add your key and enable AI; test both a readable scam screenshot and an unrelated or unreadable photo.
6. Enable history, scan, reload, open the saved result, export and clear it.
7. Test on narrow mobile and wide desktop windows, including theme switching and keyboard navigation.
