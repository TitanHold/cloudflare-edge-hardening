# Cloudflare Edge Hardening Toolkit

> [!WARNING]
> **Status: Alpha — Active Development, Not Ready for Public Use.** `cloudflare-edge-hardening` is in an early Alpha stage and under active development; APIs, interfaces, and formats may change without notice and it is not yet ready for production or public use. Beta builds are planned for Q1 2027.

A zero-dependency Python 3 suite to harden, optimize, and verify Cloudflare **Free-plan** zones and Cloudflare Pages deployments via the Cloudflare v4 API, paired with a daily-refreshable **5-rule Zero-Gap WAF stack** and an **ASN-deduplicated `< 10,000`-entry IP threat list**.

No third-party Python packages are required — everything runs on the Python 3.10+ standard library.

---

## What Is Included

### 1. Security & Performance Hardening (`scripts/apply_hardening.py`)
Applies idempotent Cloudflare Free-plan zone, DNS, Pages, and account optimizations from a declarative `config.json`:
- **Transport & TLS:** Strict SSL, Always Use HTTPS, Automatic HTTPS Rewrites, TLS 1.2 minimum, TLS 1.3 + 0-RTT, Encrypted Client Hello (ECH), HSTS (`max-age=31536000; includeSubDomains; preload; nosniff`), and mTLS client auth off when unused.
- **Performance & Attack Surface:** HTTP/3, Early Hints (`103`), Brotli compression, WebSockets disabled on static origins, Managed Headers (`X-Powered-By` removal), and strict response security headers (`Cross-Origin-Opener-Policy: same-origin` + `Cross-Origin-Resource-Policy: same-site`).
- **Bot & Abuse Mitigation:** Bot Fight Mode + JS Detections + Crawler Protection, `is_robots_txt_managed: false` to preserve explicit sitemaps, Browser Integrity Check, and Free-plan `http_ratelimit` (`100 req / 10s` per `cf.colo.id` + `ip.src`, excluding `cf.client.bot`).
- **Canonical Domains & Pages Hygiene:** Account-wide `301` Bulk Redirects from default `*.pages.dev` mirrors to canonical custom domains, subdomain URL rewrites (`/`, `/sitemap.xml`, `/llms.txt`), Zone Configuration Rule `disable_rum` scoping guards, CAA records with `iodef`, and Pages `compatibility_date` alignment.

### 2. Five-Rule Free-Plan WAF & `< 10,000`-Entry IP Blocklist
Overcomes Cloudflare Dashboard's 100-line CSV upload limit and Free-plan quotas (5 custom WAF rules, 10,000 custom IP list entries, 4,096-character rule expressions):
1. **Rule 1 (`block`, no bot exemption):** Blocks invalid HTTP methods (`POST`/`PUT`/`DELETE` except `POST /cdn-cgi/zaraz/*` and `POST /cdn-cgi/rum`), leaked repo metadata (`/.git/`, `/.github/`, `/.wrangler/`, `/AGENTS.md`, `/README.md`, `/_headers`, `/_redirects`, plus per-zone custom blocked prefixes), CMS/exploit probes (`/.env`, `.php`/`.asp`/`.sql`/`.bak`), path traversal/SQLi/XSS query patterns, and offensive scanners (`sqlmap`, `nikto`, `nmap`, `nuclei`, `ffuf`, etc.).
2. **Rule 2 (`block`, `not cf.client.bot` + discovery exemption):** Enforces a 27-country explicit allowlist, blocks global Tor (`T1`) and unknown GeoIP (`XX`), and blocks `$us_ca_untrustworthy` (`< 10,000` deduplicated CIDRs/IPs) while keeping discovery files (`/robots.txt`, `/sitemap.xml`, `/llms.txt`, `/llms-full.txt`, `/.well-known/security.txt`) globally readable.
3. **Rule 3 (`block`, `not cf.client.bot` + discovery exemption):** Offloads `~475` high-abuse global hosting, VPS, bulletproof, commercial VPN, scanner, and Spamhaus `ASN-DROP` ASNs directly into inline `ip.src.asnum in {...}`, freeing IP list slots for single-IP/small-CIDR threat intel.
4. **Rule 4 (`managed_challenge`, `not cf.client.bot` + discovery exemption):** Challenges non-CA/US traffic from vetted allied countries on HTML/application routes while exempting public discovery endpoints.
5. **Rule 5 (`managed_challenge`, `not cf.client.bot`):** Challenges CA/US empty User-Agents, `HTTP/1.0`, and scripted scrapers (`python-requests`, `aiohttp`, `httpx`, `go-http-client`, `scrapy`, `headlesschrome`, etc.) while exempting canonical discovery endpoints (`/robots.txt`, `/llms.txt`, `/llms-full.txt`, `/.well-known/security.txt`, `/sitemap.xml`, `/sitemap-hub.xml`). *(In `open_source` profile, this scraper rule runs as Rule 4 with no country-challenge rule.)*

### 3. Live Edge Verification (`scripts/verify_live.py`)
Probes live endpoints after deployment to verify HTTP status codes, security headers, WAF block/challenge behavior, discovery exemptions, optional Zaraz/RUM integrity (single beacon check), and `*.pages.dev` canonical redirects.

**Lightweight post-deploy probe (`--probe`):** a read-only `GET` per host that returns one verdict per URL and an automation-friendly exit code. It never changes Cloudflare state and never rolls anything back; a failure is reported for a human to act on.

```bash
python scripts/verify_live.py --probe --url example.com --url app.example.com [--json] [--no-csp]
python scripts/verify_live.py --probe --config config.json   # probes every zone in the config
```

| Verdict | Meaning |
| --- | --- |
| `PASS` | HTTP 200 with HSTS, `nosniff`, and a `Content-Security-Policy` header |
| `CHALLENGED` | Cloudflare answered with `cf-mitigated: challenge` (the WAF is working). An HTTP client cannot prove real-browser reachability, so this is inconclusive, not a failure |
| `FAIL` | Network error, any other non-200 status, or missing required headers |

Exit codes: `0` all `PASS`, `1` any `FAIL`, `2` no `FAIL` but at least one `CHALLENGED`.

### 4. WAF & Slip-Through Traffic Pattern Analyzer (`scripts/analyze_traffic.py`)
Read-only, PII-free (zero `clientIP` queries) Cloudflare Free-plan GraphQL traffic analyzer that correlates paginated `firewallEventsAdaptive`, `httpRequests1hGroups`, account `rumPageloadEventsAdaptiveGroups`, and `accessLoginRequestsAdaptiveGroups` to surface:
- **Blocked & Challenged Patterns:** Top offender ASNs (cross-checked against `output/waf_rules_bundle.json` Rule 3 ASN coverage), challenge solves/bypasses, hourly bursts (`>3x` median), suspicious/scanner UAs, discovery-path false positives, and **Rule 1 escalation gaps** (exploit paths only getting `managed_challenge` instead of `block`).
- **Slip-Through Traffic Patterns:** Origin `404`/`429`/`522` leakage, low static cache-hit ratios, per-country HTTP-vs-FW gaps, non-content utility-host (`mta-sts.*`) HTML/RUM pollution, and headless/bot RUM pageloads.

```bash
python3 scripts/analyze_traffic.py --config config.json --hours 72 --out-md report.md --out-json report.json
```

Use `--fail-on-high` to exit `2` when any `HIGH`-severity gap or slip-through pattern is detected.

---

## Quick Start

1. Copy the template config and customize it for your own domains:
   ```powershell
   Copy-Item config.example.json config.json
   ```
   ```bash
   cp config.example.json config.json
   ```

2. Build and verify the WAF bundle and IP threat list locally:
   ```powershell
   python scripts/build_blocklist.py --config config.json
   python scripts/verify_blocklist.py
   ```

3. Preview all API operations offline with `--dry-run` (no credentials required), or run a read-only live preflight (`GET` only, zero mutations) with `--dry-run --check-live` to list any unmanaged dashboard rules across all zones and account Bulk Redirects before applying:
   ```powershell
   python scripts/sync_cloudflare.py --dry-run
   python scripts/sync_waf_rules.py --config config.json --dry-run --check-live
   python scripts/apply_hardening.py --config config.json --dry-run --check-live
   ```

4. Deploy to Cloudflare using a scoped API token in environment variables only:
   ```powershell
   $env:CLOUDFLARE_API_TOKEN = "your_api_token_here"
   $env:CLOUDFLARE_ACCOUNT_ID = "your_32_char_account_id"

   python scripts/sync_cloudflare.py --list-name us_ca_untrustworthy
   python scripts/sync_waf_rules.py --config config.json
   python scripts/apply_hardening.py --config config.json
   ```
   ```bash
   export CLOUDFLARE_API_TOKEN="your_api_token_here"
   export CLOUDFLARE_ACCOUNT_ID="your_32_char_account_id"

   python3 scripts/sync_cloudflare.py --list-name us_ca_untrustworthy
   python3 scripts/sync_waf_rules.py --config config.json
   python3 scripts/apply_hardening.py --config config.json
   ```

5. Verify the live site edge behavior:
   ```powershell
   python scripts/verify_live.py --config config.json
   ```

---

## Ruleset Ownership: Full-Replace Writes and `--force`

Cloudflare phase entrypoints are written with a full-replace `PUT`, so the toolkit is the single source of truth for every phase it manages:

| Script | Phase entrypoint replaced | Scope |
|---|---|---|
| `sync_waf_rules.py` | `http_request_firewall_custom` | zone |
| `apply_hardening.py` | `http_response_headers_transform`, `http_ratelimit`, `http_request_transform`, `http_config_settings` | zone |
| `apply_hardening.py` | `http_request_redirect` (Bulk Redirects) | **whole account** |

Every rule the toolkit writes carries a `ref` starting with `ceh_`. Before each `PUT`, the scripts read the live entrypoint. If it holds rules this toolkit did not create (no `ceh_` ref and no matching description), they **stop and list them** instead of silently deleting them. You can then add those rules to your config, delete them in the dashboard, or re-run with `--force` to replace them anyway. The account-level Bulk Redirects entrypoint is shared by every zone in the account, so check that list carefully before forcing.

The first run after upgrading may list your own older rules (written before `ref` tagging existed). Rules whose description still matches are recognised automatically. Use `--force` once if a description has changed.

`apply_hardening.py` updates Pages projects by PATCHing only `compatibility_date`. It never re-sends `env_vars`, so secret values are left untouched.

## Required Least-Privilege Cloudflare API Token Permissions

Create a Custom Token under **My Profile -> API Tokens -> Create Custom Token**:
- **Account** -> `Account Filter Lists` -> `Edit` *(IP blocklist & Bulk Redirect list sync)*
- **Account** -> `Account Rulesets` -> `Edit` *(optional: Account Bulk Redirect entrypoint rule)*
- **Account** -> `Cloudflare Pages` -> `Edit` *(optional: Pages `compatibility_date` alignment)*
- **Zone** -> `Zone` -> `Read`
- **Zone** -> `Zone Settings` -> `Edit`
- **Zone** -> `Zone WAF` -> `Edit` *(WAF Custom Rules & Rate Limiting)*
- **Zone** -> `Bot Management` -> `Edit`
- **Zone** -> `Transform Rules` -> `Edit` *(response headers & subdomain URL rewrites)*
- **Zone** -> `Configuration Rules` -> `Edit` *(optional: `disable_rum` host guard)*
- **Zone** -> `DNS` -> `Edit` *(optional: CAA records)*

*(If you only run the blocklist and WAF ruleset sync without `apply_hardening.py`, only `Account Filter Lists: Edit`, `Zone WAF: Edit`, and `Zone: Read` are needed.)*

---

## Repository Structure

```text
cloudflare-edge-hardening/
|-- config.example.json               # Sanitized RFC 2606 declarative template
|-- docs/
|   |-- SECURITY_AND_PERFORMANCE.md   # Cloudflare Free-plan optimization guide
|   `-- ANALYTICS_AND_WAF_PITFALLS.md # Field-tested Zaraz, RUM & WAF edge-case notes
|-- scripts/
|   |-- analyze_traffic.py            # Read-only, PII-free GraphQL traffic & slip-through analyzer
|   |-- apply_hardening.py            # Declarative zone/DNS/Pages hardening script
|   |-- build_blocklist.py            # Live feed aggregator + 5-rule WAF bundle builder
|   |-- compile_zone_entrypoints.py   # Offline declarative compiler for zones/<zone>.d/*.json
|   |-- sync_cloudflare.py            # Chunk-safe Custom IP List uploader (>100-line bypass)
|   |-- sync_waf_rules.py             # Free-plan 5-rule WAF deployer
|   |-- verify_blocklist.py           # Disjointness, canary & Rule-3 deduplication checks
|   `-- verify_live.py                # Post-deploy live HTTP & security probe suite
|-- zones/
|   |-- eyeeh.ca.d/                   # Declarative fragments for eyeeh.ca zone
|   `-- titanhold.ca.d/               # Declarative fragments for titanhold.ca zone
`-- tests/
    |-- test_analyze_traffic.py       # Unit tests for GraphQL traffic analyzer & pagination dedup
    |-- test_hardening_and_waf.py     # Unit & mock API tests for WAF profiles & hardening
    |-- test_probe.py                 # Unit tests for read-only --probe mode
    |-- test_remediation.py           # Regression tests for guards, pagination, retries & validation
    `-- test_sync_cloudflare.py       # Ephemeral mock API tests for IP list upload/retries
```

## Running Tests

Zero external dependencies or network access needed for the test suite:

```bash
python3 -m unittest discover -s tests -v
python3 -O -m unittest discover -s tests
python3 scripts/apply_hardening.py --config config.example.json --dry-run
```

## Python & CI Quality Standards

- **Zero-dependency Python stdlib baseline:** All scripts and tests target Python 3.10+ using only the standard library (no third-party runtime packages).
- **Test & dry-run verification:** Run `python3 -m unittest discover -s tests -v`, verify assertion-stripped behavior with `python3 -O -m unittest discover -s tests` (so runtime safety guards never rely on `assert`), and validate offline CLI behavior via `--dry-run` (`apply_hardening.py --config config.example.json --dry-run`, `sync_waf_rules.py --help`).
- **Static analysis & typing:** Adopt `ruff` (`ruff check` including security `S` rules + `ruff format --check`) and `mypy` type checking across `scripts/` and `tests/`.
- **GitHub Actions & hygiene (`zizmor`):** Keep `.github/workflows/*.yml` pinned to full 40-char commit SHAs with minimal `permissions: contents: read` and `persist-credentials: false`, retain CodeQL (`python` + `actions`), audit workflows with `zizmor`, and preserve BOM-free UTF-8 + Unix LF endings.

## Further Reading

- [Cloudflare Free-Plan Security & Performance Guide](docs/SECURITY_AND_PERFORMANCE.md)
- [Analytics, Zaraz, RUM & WAF Edge-Case Pitfalls](docs/ANALYTICS_AND_WAF_PITFALLS.md)
- [MIT License](LICENSE)
