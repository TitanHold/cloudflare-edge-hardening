# Analytics, Zaraz, Web Analytics (RUM) & WAF Pitfalls

These edge cases were uncovered and verified while deploying strict Cloudflare Free-plan WAF and security configurations alongside Cloudflare Zaraz and Cloudflare Web Analytics (RUM).

---

## 1. WAF Rule #1 Blocking Zaraz (`/cdn-cgi/zaraz/*`) and Proxied RUM (`/cdn-cgi/rum`)

### Symptom
A strict WAF Rule #1 blocking all non-`GET`/`HEAD` traffic (`not http.request.method in {"GET" "HEAD"}`) silently breaks both:
- **Cloudflare Zaraz client telemetry** (`POST /cdn-cgi/zaraz/t` -> HTTP `403`), causing zero events/pageviews to reach GA4 or server-side tools.
- **Proxied Cloudflare Web Analytics (auto-installed RUM)** (`POST /cdn-cgi/rum` -> HTTP `403`). Auto-installed RUM scripts include `"r": 1` in `data-cf-beacon`, directing `navigator.sendBeacon()` telemetry to the zone's own origin path `/cdn-cgi/rum` instead of `cloudflareinsights.com/cdn-cgi/rum`.

### Fix
Exempt those exact paths for `POST` only inside WAF Rule #1:

```text
(not http.request.method in {"GET" "HEAD"} and not (http.request.method eq "POST" and (starts_with(http.request.uri.path, "/cdn-cgi/zaraz/") or http.request.uri.path eq "/cdn-cgi/rum")))
```

*Verification note:* When testing `/cdn-cgi/rum` manually, an empty `{}` POST body returns HTTP `404` from Cloudflare's edge collector (not `403`), whereas a properly structured beacon payload (`siteToken`, `eventType`, `pageloadId`, `location`, `versions`, `st`) returns HTTP `204`.

---

## 2. Web Analytics Free-Plan 1-Rule Limit & Double Beacons

### Symptom
If one subdomain on a zone (e.g., `status.app.example.com`) uses zone-level **Web Analytics (`auto_install: true`)** while sibling hostnames on the same zone (`app.example.com`, `docs.example.com`) already have Pages-embedded or manual `beacon.min.js` snippets (`auto_install: false` RUM sites):
- Setting a single RUM rule with `{"host": "status.app.example.com", "inclusive": true}` does **not** prevent Cloudflare from auto-injecting `beacon.min.js` across the entire zone — sibling hosts receive **two** conflicting beacons (`beacon.min.js` only supports one active snippet per page).
- Attempting to add `inclusive: false` exclude rules for sibling hosts via `POST /accounts/{id}/rum/v2/{ruleset_id}/rule` fails on Free plans with `HTTP 409` (`code 10012`: `web_analytics.configuration.api.maxRulesError`), because Free-plan RUM rulesets allow only **1 rule total**.

### Fix: Zone Configuration Rule (`http_config_settings`) Guard First
Cloudflare **Configuration Rules** take strict precedence over Web Analytics rules. Before enabling `auto_install: true` on the RUM site:
1. Create an `http_config_settings` rule on the zone (e.g., `app.example.com`) with:
   - **Expression:** `(http.host ne "status.app.example.com")` *(or `(not http.host in {"status.app.example.com"})`)*
   - **Action:** `set_config`
   - **Parameters:** `{"disable_rum": true}`
2. Confirm the rule is enabled via `GET /zones/{zone_id}/rulesets/phases/http_config_settings/entrypoint`.
3. Only **then** enable `auto_install: true` and `enabled: true` on the target RUM site.

Pages-embedded snippets already present in HTML on excluded hosts continue reporting normally, while Cloudflare's edge auto-injector only fires on `status.app.example.com`.

---

## 3. Zaraz Preview-vs-Publish Workflow & Auto-Inject URL Differences

- **Publishing is separate from saving config:** When Zaraz's workflow mode (`GET /zones/{zid}/settings/zaraz/workflow`) is `"preview"`, calling `PUT /zones/{zid}/settings/zaraz/config` only updates the draft preview. Changes are **not live** until you call `POST /zones/{zid}/settings/zaraz/publish` (JSON string description body).
- **Auto-inject vs. Manual tag URLs:**
  - When `settings.autoInjectScript: true` is active, Cloudflare injects an inline `<script>` bootstrapper before `</head>` that requests `/cdn-cgi/zaraz/s.js?z=...` and `/cdn-cgi/zaraz/t`. Checking raw HTML only for `/cdn-cgi/zaraz/i.js` will produce a false negative (`/i.js` is only for manual injection when `autoInjectScript: false`).
  - When disabling Zaraz on privacy-first/cookieless sites, both turn `autoInjectScript: false`, remove any disabled GA4/analytics tools (`tools: {}`), **and publish** so `/cdn-cgi/zaraz/i.js` returns `404` cleanly.
- **Avoid skewed GA4 conversion/ecommerce data:** On non-commerce brochure/documentation sites running GA4 via Zaraz, explicitly set `tools.<id>.settings.ecommerce = false` and `tools.<id>.actions.AllTracks.data.conversion = false` so every custom `zaraz.track(...)` call is not automatically counted as a GA4 conversion/key event.

---

## 4. WAF Rule #5 vs. Discovery Files (`llms.txt`, Sitemaps, `security.txt`)

Automated documentation fetchers, feed validators, and LLM tooling frequently use empty User-Agents or libraries like `python-requests`, `httpx`, `aiohttp`, or `curl`. By default, `scripts/build_blocklist.py` exempts the exact canonical discovery paths across Rules 2–5 (`strict`) or 2–4 (`open_source`):

```text
not http.request.uri.path in {"/robots.txt" "/llms.txt" "/llms-full.txt" "/.well-known/security.txt" "/sitemap.xml" "/sitemap-hub.xml"}
```

If you also mount docs or sitemaps under subdirectories, you can add `ends_with` clauses in a custom rule override:

```text
not (
  http.request.uri.path in {"/robots.txt" "/llms.txt" "/llms-full.txt" "/.well-known/security.txt" "/sitemap.xml" "/sitemap-hub.xml"}
  or ends_with(lower(http.request.uri.path), "/llms.txt")
  or ends_with(lower(http.request.uri.path), "/sitemap.xml")
)
```

---

## 5. Edge Propagation Timing & Verification

- **WAF custom rules:** Typically propagate in ~3–5 seconds.
- **Zaraz & Web Analytics (`auto_install`) edge state:** Can take **60–150 seconds** to start or stop injecting HTML rewrites across nearby PoPs. Always allow ~2.5 minutes and probe with browser `Accept: text/html...` headers plus a cache-bust query parameter (`?cb=<timestamp>`) when verifying HTML changes.
- **CSP alignment with Zaraz:** Keep `'self'` in `connect-src` so `POST /cdn-cgi/zaraz/*` and `POST /cdn-cgi/rum` never violate Content Security Policy; only drop third-party `googletagmanager.com` / `google-analytics.com` CSP origins after confirming in GA4 Realtime that zero client-side fallback calls occur.
