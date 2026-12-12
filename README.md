# PhishLens

A Matrix-style phishing checker with a web app and a Chrome/Edge extension.

**[Open the live app](https://phishlens-check.maythamlucky.chatgpt.site)** (public demo; no login required).

## Features

- Explain suspicious URLs, lookalike domains and phishing language in emails.
- Show VirusTotal's verdict (malicious / suspicious / harmless / undetected engine counts) next to PhishLens's own result, for the domain and, when you paste a full link, for that exact link.
- Query live A, AAAA, MX, SPF TXT and DMARC TXT records through Google DNS.
- Check Cloudflare's malware-blocking DNS (1.1.1.2).
- Retrieve domain registration dates through authoritative RDAP services.
- Hash attachments locally, look up existing VirusTotal file reports by SHA-256, and flag basic risky file types.
- Verify the first supported full-body RSA-SHA256 DKIM signature in an original `.eml`, using its public DNS key.
- Download a plain-text report.
- Run 12 offline functional validation cases in the app and export their actual results as JSON. This is not a real-world accuracy benchmark.

## Run locally

Use Node.js 24 or newer. There are no dependencies to install.

```sh
npm test                  # builds, then runs all tests
node scripts/serve.mjs    # serves the built app on http://localhost:8787
```

`npx wrangler dev` also works if you prefer Wrangler. Live checks need outbound internet. The website and its `/api/*` routes must share an origin.

## VirusTotal

PhishLens uses VirusTotal API v3 to read **existing** reports for domains, links and file hashes. It never uploads files and never submits anything for a new scan.

The API key is server-side only. It is read from the `VIRUSTOTAL_API_KEY` environment variable, is never accepted from the browser, and never appears in responses, client code or the extension. Without a key, the app works and shows VirusTotal as "Not configured".

1. Create a free account at [virustotal.com](https://www.virustotal.com/) and copy your API key from your profile's API Key page.
2. Set it as a secret, never in a committed file:
   - Cloudflare Workers: `npx wrangler secret put VIRUSTOTAL_API_KEY`
   - Your hosting provider: add an environment variable or secret named `VIRUSTOTAL_API_KEY`
   - Local development: put `VIRUSTOTAL_API_KEY=...` in `.dev.vars` (ignored by Git)

The free public API allows 4 lookups a minute and 500 a day, shared by every visitor. The server:

- caches reports (6 hours) and "no report" answers (1 hour), in memory and in the platform cache when available;
- keeps to 4 a minute and 500 a day per Worker instance, gives each visitor at most 20 uncached lookups an hour, and backs off for a minute when VirusTotal answers 429;
- times out after 8 seconds and reports every failure as "unavailable", never as safe.

On a paid plan, raise the limits with `VIRUSTOTAL_PER_MINUTE` and `VIRUSTOTAL_PER_DAY`. The free public API is for non-commercial use under VirusTotal's terms, so check that your use qualifies.

If the site is served behind a proxy that changes its origin, list the public origin in `ALLOWED_ORIGINS` (comma-separated); the API rejects cross-origin calls.

## Browser extension

**Install:** download `phishlens-extension.zip` from the web app (or use `web/phishlens-extension.zip`), extract it, open `chrome://extensions` or `edge://extensions`, turn on **Developer mode**, select **Load unpacked**, and choose the extracted `phishlens-extension` folder. Pin PhishLens and choose **Use current page**, or paste a domain or email.

The extension runs offline pattern checks and makes no network requests. **Live checks in web app** opens the hosted app with the domain filled in, for VirusTotal, DNS, registration, attachments and DKIM. It requests only `activeTab` (the current tab's address, after you open the popup there): no host permissions, background scripts, content scripts or storage. To point it at your own deployment, change `WEB_APP_URL` in `extension/popup.js`.

It is a developer (unpacked) install, not a Chrome Web Store listing.

## Privacy and limitations

Email and attachment bytes stay in the browser. With live checks on, domain names go to Google DNS, Cloudflare and RDAP registries; domains, pasted links and attachment SHA-256 hashes go to VirusTotal through the server. VirusTotal receives each lookup and handles it under its own terms and privacy policy, and content submitted to VirusTotal is shared with its security community. Links can contain personal tokens, so the app tells users to remove them first. Turn off live checks for offline analysis.

This educational security aid is not antivirus or a safety guarantee. Unknown hashes, unlisted domains and links with no VirusTotal report can be malicious. Two or more engines flagging "malicious" raises the result to "Live threat detected"; a single engine or "suspicious" votes raise it to "Needs a closer look", because single-engine hits are often false positives. Attachment checks do not unpack archives, inspect macros or execute files. Domain age is not a trust score. Provider failures are shown as unavailable.

DKIM supports complete-body RSA-SHA256 signatures with simple/relaxed canonicalization in original email files. Other signatures are explicitly unsupported. SPF cannot be verified without trusted SMTP metadata; this app does not issue overall DMARC authentication passes. Pasted Authentication-Results headers are not trusted as proof.

## Source layout

| Path | Purpose |
| --- | --- |
| `web/engine.js` | Offline pattern engine (shared with the extension) |
| `web/ui.js`, `web/style.css` | Shared UI helpers and theme (copied into the extension by the build) |
| `web/app.js`, `web/live.js`, `web/dkim.js` | Web app controller, live checks and VirusTotal verdicts, DKIM verification |
| `web/validation.js` | Offline validation suite |
| `worker/` | Backend: routing and security headers (`index.mjs`), DNS/RDAP/malware DNS (`checks.mjs`), VirusTotal client with quota and cache (`virustotal.mjs`) |
| `extension/` | Manifest V3 extension (`popup.html`, `popup.js`, icons) |
| `scripts/` | Dependency-free build (Worker bundle + extension ZIP), icon generator, local server |
| `tests/` | `node:test` suites: engine, DKIM fixtures, VirusTotal client, Worker routing, extension checks |

The build syncs the shared files into `extension/`, packages `web/phishlens-extension.zip`, and embeds the web assets in `dist/server/index.js`. Generated output and deployment identity are excluded from Git. The live app is deployed separately through Sites; this repository does not redeploy it automatically.
