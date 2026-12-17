# ThreatFeed

A fast, single-page cybersecurity news, threat intelligence, and vulnerability aggregator backed by a Cloudflare Worker (`worker.js`) and live CISA KEV + CVSS enrichment.

**Live demo:** <https://peter-stewart.com/projects/ThreatFeed.html>

## What You Can View & Do

- **Day-Grouped Live Feed:** Aggregates the latest articles and advisories from 22 security sources, sorted chronologically and grouped by day. Loads the latest 100 stories initially with a **Load more** button to reveal the rest.
- **Search & Filtering:** Filter in real time by keyword (titles, summaries, CVEs, vendors), individual source, or category tabs (**All**, **My topics**, **News**, **Threat intel**, **Vulnerabilities**).
- **Exploited in the Wild (CISA KEV):** Sticky sidebar showing vulnerabilities added to CISA's Known Exploited Vulnerabilities catalog over the last 30 days, enriched with CVSS base scores and severity badges (`Critical`, `High`, `Medium`, `Low`) when available. Feed articles mentioning any KEV CVE are automatically tagged `Exploited`.
- **Watchlist & Source Preferences (`Choose news`):** Toggle individual feeds, select built-in vendor/product watchlist topics (e.g. `Citrix`, `Fortinet`, `Ivanti`, `VMware`), add custom whole-word keywords, or restrict the feed to watched topics only. Preferences persist locally in `localStorage`.
- **Source Health Telemetry:** Click the header status pill to inspect per-feed availability (`OK` item counts or HTTP/fetch errors) across all 22 inbuilt feeds. Includes light/dark theme switching.

## Self-Hosting (Webpage + Cloudflare Worker)

This repository contains two standalone files—no build tools or dependencies required:
- [`worker.js`](worker.js) — Cloudflare Worker feed aggregator and cache
- [`ThreatFeed.html`](ThreatFeed.html) — Static single-page frontend

### 1. Deploy the Cloudflare Worker (`worker.js`)

1. Log in to the Cloudflare Dashboard and go to **Workers & Pages → Create → Create Worker** (or deploy using `wrangler`).
2. Paste the contents of [`worker.js`](worker.js) into the Worker script and deploy.
3. Set your CORS allowed origin so only your site can query the Worker:
   - Either add a Worker Environment Variable named `ALLOWED_ORIGIN` (recommended, e.g. `https://your-domain.com`, or `*` for local testing), **or**
   - Edit `DEFAULT_ALLOWED_ORIGIN` at the top of [`worker.js`](worker.js).
4. Copy your deployed Worker URL (for example, `https://threatfeed.your-subdomain.workers.dev/`).

### 2. Configure & Host the Webpage (`ThreatFeed.html`)

1. Open [`ThreatFeed.html`](ThreatFeed.html) and set `WORKER_API_URL` to your deployed Worker URL:
   ```js
   const WORKER_API_URL = 'https://threatfeed.your-subdomain.workers.dev/';
   ```
2. *(Optional)* Customize or remove the `ps.` header home link and footer attribution for your own site.
3. Upload [`ThreatFeed.html`](ThreatFeed.html) to any static host (GitHub Pages, Cloudflare Pages, Netlify, Nginx, etc.), or open it directly in your browser if `ALLOWED_ORIGIN` is set to `*`.

## Data Sources & Technical Notes

### Architecture
- **Frontend (`ThreatFeed.html`):** Zero-build single-file static HTML page using vanilla JavaScript and Tailwind CSS (CDN), with `localStorage` persistence for user preferences (`threatfeed_prefs_v1`), theme (`threatfeed_theme_v1`), feed cache (`threatfeed_cache_v2`), and CVSS lookups (`threatfeed_cvss_v1`).
- **Cloudflare Worker (`worker.js`):** Fetches all 22 upstream feeds in parallel via `Promise.allSettled` (with an 8s per-request timeout), parses RSS `<item>` and Atom `<entry>` blocks, normalizes timestamps (converting named timezone offsets such as `CET`/`CEST` and dropping missing/epoch-0 dates), extracts CVE IDs (`CVE-YYYY-...`), deduplicates by normalized URL and title, and serves the newest 450 items as JSON with configurable `ALLOWED_ORIGIN` CORS headers.
- **Caching & Refresh:** A 30-minute Cloudflare edge cache (`s-maxage=1800`) pairs with a 30-minute browser `localStorage` cache and 30-minute client auto-refresh. Clicking **Refresh** bypasses the browser cache.
- **CISA KEV & CVSS Enrichment:** KEV entries are pulled by the Worker from `cisagov/kev-data` on GitHub (falling back to `cisa.gov`). Recent 30-day KEV CVEs are enriched client-side via MITRE's public CVE 5.0 API (`https://cveawg.mitre.org/api/cve/`), prioritizing CVSS v4.0 → v3.1 → v3.0 → v2.0 and caching scored CVEs for 7 days (24 hours if unscored).

### Built-In Sources (22)
- **News (6):** The Hacker News, BleepingComputer, SecurityWeek, The Record, Dark Reading, Krebs on Security.
- **Threat Intel (10):** Microsoft Security Blog, CrowdStrike Blog, Unit 42, Cisco Talos, SANS ISC, ESET WeLiveSecurity, Kaspersky Securelist, Google Threat Intelligence, GreyNoise Threat Briefs, Huntress.
- **Vulnerabilities (6):** CISA Known Exploited Vulnerabilities, CERT-EU Advisories, watchTowr Labs, Google Project Zero, Horizon3.ai, Zero Day Initiative.

*(Note: Upstream feeds protected by strict WAF/bot rules—such as BleepingComputer and Horizon3.ai—may report `HTTP 403` to the Worker and are surfaced in Source Health Telemetry.)*
