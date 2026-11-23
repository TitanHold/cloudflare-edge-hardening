# Cloudflare Free-Plan Security & Performance Optimization Guide

This guide documents every Cloudflare setting automated by [`scripts/apply_hardening.py`](../scripts/apply_hardening.py) and [`scripts/sync_waf_rules.py`](../scripts/sync_waf_rules.py), along with DNS and Cloudflare Pages best practices that complete the edge posture.

---

## 1. TLS, Transport & Origin Security

| Setting | Recommended Value | Why |
| --- | --- | --- |
| SSL/TLS Encryption Mode | `strict` | Requires valid, trusted origin certificates (no unverified origin connections). |
| Always Use HTTPS | `on` | Forces HTTP (`80`) requests directly to HTTPS (`443`) at the edge. |
| Automatic HTTPS Rewrites | `on` | Upgrades residual `http://` subresource references in HTML safely to HTTPS. |
| Minimum TLS Version | `1.2` | Drops deprecated TLS 1.0/1.1 handshakes. *(Note: Cloudflare Pages custom domains inherit Pages-managed edge TLS profiles; zone `min_tls_version` covers proxied origins.)* |
| TLS 1.3 | `zrt` | Enables TLS 1.3 with Zero Round Trip Time (`0-RTT`) where supported. |
| Encrypted Client Hello (ECH) | `on` | Encrypts TLS SNI metadata against passive on-path inspection. |
| HSTS (`security_header`) | `max_age: 31536000`, `include_subdomains: true`, `preload: true`, `nosniff: true` | Pins HTTPS and `X-Content-Type-Options: nosniff` for browsers and preload lists. |
| Client Auth (`tls_client_auth`) | `off` (unless mTLS is used) | Avoids spurious TLS client certificate prompts/checks when unused. |

---

## 2. Protocol & Delivery Performance

| Setting | Recommended Value | Why |
| --- | --- | --- |
| HTTP/3 (QUIC) | `on` | Reduces connection setup latency and head-of-line blocking on lossy/mobile links. |
| `0-RTT` Connection Resumption | `on` | Speeds repeat HTTPS visits across static sites (`GET`/`HEAD` only). |
| Early Hints (`103`) | `on` | Sends `Link` preconnect/preload headers while origin/edge finalizes HTML response. |
| Brotli Compression | `on` | Higher compression ratio than gzip for HTML, CSS, JS, JSON, SVG, and XML. |
| WebSockets | `off` (for static sites) | Closes unnecessary WebSocket upgrade handling when no backend socket service exists. |

---

## 3. HTTP Response & Transform Hardening

### Managed Headers
- Enable `remove_x-powered-by_header` in Cloudflare **Managed Response Headers** so origin framework headers (`X-Powered-By`) are stripped uniformly at the edge.

### Custom Response Security Headers (`http_response_headers_transform`)
Static origins hosted on Pages (`_headers`) often emit CSP, `X-Frame-Options`, `Referrer-Policy`, and `Permissions-Policy`. Adding cross-origin isolation headers in Cloudflare ensures uniform enforcement across all proxied subdomains:
- `Cross-Origin-Opener-Policy: same-origin`
- `Cross-Origin-Resource-Policy: same-site`

### Subdomain URL Rewrites (`http_request_transform`)
When multiple product subdomains point to a single Cloudflare Pages project using subdirectories (e.g., `docs.example.com` -> `/docs/`), `concat("/docs", http.request.uri.path)` rewrites root requests cleanly:
- Include `"/"`, `"/sitemap.xml"`, **and** `"/llms.txt"` in the expression (`http.request.uri.path in {"/" "/sitemap.xml" "/llms.txt"}`). Omitting `"/llms.txt"` causes every subdomain's `/llms.txt` to fall through to the root site's `llms.txt`.

---

## 4. Bot Management, Rate Limiting & 5-Rule WAF Stack

### Bot Settings
- `fight_mode: true` (Bot Fight Mode)
- `enable_js: true` (lightweight invisible JavaScript Detections)
- `crawler_protection: "enabled"`
- `is_robots_txt_managed: false` — If you maintain an explicit `robots.txt` (especially multi-sitemap `robots.txt` files), leave Cloudflare's managed `robots.txt` injection disabled so extra directives are never prepended unexpectedly.
- `browser_check: "on"` (Browser Integrity Check)

### Free-Plan Rate Limiting (`http_ratelimit`)
Free plans include **1 Rate Limiting rule**:
- **Action:** `block`
- **Period / Limit / Mitigation:** `100` requests per `10` seconds -> block for `10` seconds
- **Expression:** `(not cf.client.bot)` so verified search/service bots are not throttled
- **Characteristics:** `["cf.colo.id", "ip.src"]` *(required combination on Free plans)*

### Five-Rule Custom WAF Stack (`http_request_firewall_custom`)
See [`scripts/build_blocklist.py`](../scripts/build_blocklist.py) for the exact expressions. Dividing defenses across all 5 Free-plan custom rules avoids overlap and maximizes threat coverage:
1. **Protocol, Metadata & Exploit Gate (`block`)** — Runs first with **no** `cf.client.bot` exemption.
2. **Explicit Country Allowlist, Tor (`T1`), Unknown Geo (`XX`) & `< 10,000` IP List (`block`, `not cf.client.bot`)**.
3. **Inline Global Bad-ASN Block (`block`, `not cf.client.bot`)** — Offloads `~475` Spamhaus `ASN-DROP`, bulletproof hosting, VPN, and scanner ASNs into `ip.src.asnum in {...}`, deduplicated cleanly against the Custom IP List so zero IP slots are wasted on Rule-3 ASNs.
4. **Allied Non-Primary Countries (`managed_challenge`, `not cf.client.bot`)**.
5. **Local Residential-Proxy Scraper Hygiene (`managed_challenge`, `not cf.client.bot`)** — Challenges empty User-Agents, `HTTP/1.0`, and automated HTTP libraries while exempting crawler discovery files.

---

## 5. DNS, Email Authentication & Canonical Redirect Hygiene

- **DNSSEC:** Enable DNSSEC in Cloudflare and register the `DS` record at your domain registrar.
- **CAA Records:** Restrict certificate issuance explicitly to your CDN/origin CAs (Cloudflare Universal SSL uses Let's Encrypt `letsencrypt.org` and Google Trust Services `pki.goog; cansignhttpexchanges=yes`) plus an `iodef` security contact (`mailto:security@example.com`).
- **Email Authentication (even on receive-only or non-sending domains):**
  - **SPF:** Use explicit `v=spf1 ... -all` (or `v=spf1 -all` if the domain sends zero email).
  - **DKIM:** Publish Cloudflare Email Routing / provider DKIM TXT/CNAME records.
  - **DMARC:** Set `v=DMARC1; p=reject; rua=mailto:...` (with `sp=reject` / `adkim` / `aspf` as appropriate).
  - **Catch-All:** Prefer `drop` on Email Routing catch-alls for static project domains to prevent backscatter and spam forwarding loops.
- **`*.pages.dev` Canonicalization & Indexing Protection:**
  - Create an account-level **Bulk Redirect List** (`kind: "redirect"`) redirecting every `*.pages.dev/` hostname (`include_subdomains: true`, `subpath_matching: true`, `preserve_query_string: true`, `preserve_path_suffix: true`, status `301`) to its canonical custom domain, wired to the `http_request_redirect` account entrypoint (`http.request.full_uri in $pages_dev_redirects`).
  - Keep `X-Robots-Tag: noindex, nofollow` on `https://:project.pages.dev/*` in Pages `_headers` as defense-in-depth against duplicate-content indexing.
- **Pages `compatibility_date`:** Keep all Cloudflare Pages projects aligned on a current `compatibility_date` (`YYYY-MM-DD`).

---

## 6. Post-Apply Account Dashboard Checklist

Two account-level security controls are typically managed in the Cloudflare Dashboard directly:
1. **Enforce Account 2FA** (`Manage Account -> Settings -> Enforce two-factor authentication`).
2. **Verify Abuse Contact Email** in Account Settings/Notifications.
