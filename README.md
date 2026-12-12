<div align="center">

<img src="docs/banner.svg" alt="PhishLens — spot the red flags before they spot you" width="100%">

<br>

<a href="https://phishlens-check.maythamlucky.chatgpt.site"><img src="https://img.shields.io/badge/▶_TRY_IT_LIVE-4dff88?style=for-the-badge&labelColor=020604" alt="Try it live"></a>
<a href="#-chrome-extension-in-60-seconds"><img src="https://img.shields.io/badge/🧩_CHROME_EXTENSION-ff5fa2?style=for-the-badge&labelColor=020604" alt="Chrome extension"></a>
<a href="#-virustotal"><img src="https://img.shields.io/badge/🛡_VIRUSTOTAL_V3-22d3ee?style=for-the-badge&labelColor=020604" alt="VirusTotal"></a>

<img src="https://img.shields.io/badge/tests-29_passing-4dff88?style=flat-square&labelColor=07110b" alt="29 tests passing">
<img src="https://img.shields.io/badge/dependencies-zero-a78bfa?style=flat-square&labelColor=07110b" alt="zero dependencies">
<img src="https://img.shields.io/badge/Manifest-V3-ff5fa2?style=flat-square&labelColor=07110b" alt="Manifest V3">
<img src="https://img.shields.io/badge/permissions-activeTab_only-22d3ee?style=flat-square&labelColor=07110b" alt="activeTab only">
<img src="https://img.shields.io/badge/node-%E2%89%A524-ffd38a?style=flat-square&labelColor=07110b" alt="Node 24+">

### Paste a link, a domain or a whole email.<br>PhishLens tells you **what's wrong with it — in plain English.**

</div>

---

## 🎣 Why PhishLens?

Phishing doesn't look like phishing anymore. A link that reads `paypal.com` can live on someone else's domain. A "bank" email can pass a quick glance and still carry a forged sender. Most checkers give you a scary red **X** and nothing else.

**PhishLens explains.** Every check shows *which* red flags it found, *why* each one matters, and *what to do next* — then puts **VirusTotal's verdict** right beside its own, so you get two opinions in one screen.

<div align="center">
<img src="docs/screenshot-app.jpg" alt="PhishLens scan result for a lookalike PayPal link: High concern, with the reasons explained" width="88%">
<br><sub>A lookalike link, flagged <b>High concern</b> — with the reasons spelled out.</sub>
</div>

## ✨ What it checks

| | Feature | What you get |
|:-:|---|---|
| 🟢 | **Lookalike & punycode detection** | Brand impersonation, `xn--` punycode tricks, `@` redirects, IP-address links, shorteners, misleading subdomains |
| 🔵 | **VirusTotal v3 verdicts** | Malicious / suspicious / harmless engine counts for the domain *and* the exact link |
| 🟣 | **Live DNS** | A, AAAA, MX, SPF and DMARC records via Google DNS |
| 🔴 | **Malware DNS** | Cloudflare's malware-blocking resolver (1.1.1.2) says yes or no |
| 🟡 | **Domain age** | Registration date from authoritative RDAP — brand-new domains stand out |
| 🟠 | **Email analysis** | Urgency, credential bait, mismatched links and sender tricks in pasted emails |
| 🔐 | **DKIM verification** | Verifies RSA-SHA256 signatures in original `.eml` files against the public DNS key |
| 📎 | **Attachment hashing** | SHA-256 computed **in your browser**, matched against existing VirusTotal file reports |
| 📄 | **Plain-text report** | Download the whole verdict to share with your IT team |

## 🔭 How a check works

```mermaid
flowchart LR
    A["📋 You paste<br/>link · domain · email"]:::input --> B["🧠 Offline pattern engine<br/>(in your browser)"]:::engine
    B --> C{"Live checks on?"}:::decide
    C -- no --> F
    C -- yes --> D["🌐 DNS · RDAP<br/>Cloudflare malware DNS"]:::live
    C -- yes --> E["🛡 VirusTotal v3<br/>(server-side key)"]:::vt
    D --> F["✅ Verdict + plain-English reasons<br/>+ what to do next"]:::out
    E --> F
    classDef input fill:#07110b,stroke:#4dff88,color:#4dff88
    classDef engine fill:#07110b,stroke:#a78bfa,color:#a78bfa
    classDef decide fill:#07110b,stroke:#ffd38a,color:#ffd38a
    classDef live fill:#07110b,stroke:#22d3ee,color:#22d3ee
    classDef vt fill:#07110b,stroke:#ff5fa2,color:#ff5fa2
    classDef out fill:#4dff88,stroke:#4dff88,color:#020604
```

## 🧩 Chrome extension in 60 seconds

<table>
<tr>
<td align="center" width="25%">⬇️<br><b>1. Download</b><br><sub><code>phishlens-extension.zip</code> from the <a href="https://phishlens-check.maythamlucky.chatgpt.site">web app</a></sub></td>
<td align="center" width="25%">📂<br><b>2. Unzip</b><br><sub>anywhere you like</sub></td>
<td align="center" width="25%">⚙️<br><b>3. Load unpacked</b><br><sub><code>chrome://extensions</code> → Developer mode → <i>Load unpacked</i></sub></td>
<td align="center" width="25%">📌<br><b>4. Pin it</b><br><sub>click <b>Use current page</b> on any site</sub></td>
</tr>
</table>

> 🔒 The extension asks for **one** permission — `activeTab` — and only when you click it. No background scripts, no content scripts, no storage, no network calls. Works in **Edge** too.

## 🛡 Private by design

- 📨 **Emails and attachments never leave your browser.** Only a SHA-256 hash is looked up.
- 🔑 **The VirusTotal key lives on the server** — never in the page, never in the extension.
- 🎚 **You choose.** Turn live checks off and everything runs offline.
- 🙅 **Nothing is uploaded or submitted for scanning** — PhishLens only reads reports that already exist.

<div align="center">

**🟢 Built to teach, not to scare.** &nbsp; PhishLens is an educational security aid — not antivirus and not a safety guarantee.

</div>

---

## 🚀 Run locally

Use Node.js 24 or newer. There are no dependencies to install.

```sh
npm test                  # builds, then runs all tests
node scripts/serve.mjs    # serves the built app on http://localhost:8787
```

`npx wrangler dev` also works if you prefer Wrangler. Live checks need outbound internet. The website and its `/api/*` routes must share an origin.

## 🛡 VirusTotal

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

## 🧩 Browser extension (details)

**Install:** download `phishlens-extension.zip` from the web app (or use `web/phishlens-extension.zip`), extract it, open `chrome://extensions` or `edge://extensions`, turn on **Developer mode**, select **Load unpacked**, and choose the extracted `phishlens-extension` folder. Pin PhishLens and choose **Use current page**, or paste a domain or email.

The extension runs offline pattern checks and makes no network requests. **Live checks in web app** opens the hosted app with the domain filled in, for VirusTotal, DNS, registration, attachments and DKIM. It requests only `activeTab` (the current tab's address, after you open the popup there): no host permissions, background scripts, content scripts or storage. To point it at your own deployment, change `WEB_APP_URL` in `extension/popup.js`.

It is a developer (unpacked) install, not a Chrome Web Store listing.

## ⚖️ Privacy and limitations

Email and attachment bytes stay in the browser. With live checks on, domain names go to Google DNS, Cloudflare and RDAP registries; domains, pasted links and attachment SHA-256 hashes go to VirusTotal through the server. VirusTotal receives each lookup and handles it under its own terms and privacy policy, and content submitted to VirusTotal is shared with its security community. Links can contain personal tokens, so the app tells users to remove them first. Turn off live checks for offline analysis.

This educational security aid is not antivirus or a safety guarantee. Unknown hashes, unlisted domains and links with no VirusTotal report can be malicious. Two or more engines flagging "malicious" raises the result to "Live threat detected"; a single engine or "suspicious" votes raise it to "Needs a closer look", because single-engine hits are often false positives. Attachment checks do not unpack archives, inspect macros or execute files. Domain age is not a trust score. Provider failures are shown as unavailable.

DKIM supports complete-body RSA-SHA256 signatures with simple/relaxed canonicalization in original email files. Other signatures are explicitly unsupported. SPF cannot be verified without trusted SMTP metadata; this app does not issue overall DMARC authentication passes. Pasted Authentication-Results headers are not trusted as proof.

## 🗂 Source layout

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
