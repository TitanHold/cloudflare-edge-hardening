#!/usr/bin/env python3
"""
Live HTTP verifier for hardened Cloudflare zones: checks security headers,
WAF Rule 1 method/exploit blocks, Rule 5 scraper challenges + discovery-file
exemptions, optional Zaraz/RUM integrity, URL rewrites, and *.pages.dev redirects.
"""

from __future__ import annotations

import argparse
import http.client
import json
import re
import socket
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

BROWSER_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
SCRAPER_UA = "python-requests/2.31.0"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None


_NO_REDIRECT_OPENER = urllib.request.build_opener(_NoRedirect())


def fetch_http(
    url: str,
    method: str = "GET",
    ua: str = BROWSER_UA,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
    accept: str = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    follow_redirects: bool = True,
) -> tuple[int, dict[str, str], str]:
    req_headers = {"User-Agent": ua, "Accept": accept}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, data=body, method=method, headers=req_headers)
    opener = urllib.request.urlopen if follow_redirects else _NO_REDIRECT_OPENER.open
    try:
        with opener(req, timeout=20) as resp:
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, hdrs, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        hdrs = {k.lower(): v for k, v in exc.headers.items()}
        return exc.code, hdrs, exc.read().decode("utf-8", errors="replace")
    except (urllib.error.URLError, http.client.HTTPException, socket.timeout, TimeoutError, ConnectionError) as exc:
        # Unreachable host, DNS failure or timeout: report status 0 so this check fails
        # but the remaining hosts are still verified.
        reason = getattr(exc, "reason", exc)
        return 0, {}, f"network error: {reason}"


PROBE_PASS = "PASS"
PROBE_CHALLENGED = "CHALLENGED"
PROBE_FAIL = "FAIL"


def normalize_probe_url(raw: str) -> str:
    raw = raw.strip()
    if raw.startswith(("http://", "https://")):
        return raw.rstrip("/") + "/"
    return f"https://{raw.strip('/')}/"


def classify_probe(status: int, headers: dict[str, str], expect_csp: bool = True) -> tuple[str, str]:
    """Pure three-way verdict for a post-deploy probe response.

    PASS       - HTTP 200 with HSTS + nosniff (+ CSP when expect_csp).
    CHALLENGED - Cloudflare answered with a managed challenge (`cf-mitigated: challenge`).
                 The WAF is working as designed; an HTTP client cannot prove the site is
                 reachable for real browsers, so the result is inconclusive, never a failure.
    FAIL       - anything else (network error, 4xx/5xx without a challenge, missing headers).
    """
    if status == 0:
        return PROBE_FAIL, "network error / unreachable"
    if headers.get("cf-mitigated", "").lower() == "challenge":
        return PROBE_CHALLENGED, f"WAF managed challenge (status={status}); confirm in a real browser"
    if status != 200:
        return PROBE_FAIL, f"unexpected status={status}"
    missing: list[str] = []
    if "max-age=" not in headers.get("strict-transport-security", ""):
        missing.append("hsts")
    if headers.get("x-content-type-options", "").lower() != "nosniff":
        missing.append("nosniff")
    if expect_csp and not headers.get("content-security-policy", "").strip():
        missing.append("csp")
    if missing:
        return PROBE_FAIL, f"status=200 but missing headers: {', '.join(missing)}"
    return PROBE_PASS, "status=200 with required security headers"


def probe_domains(urls: list[str], expect_csp: bool = True) -> list[dict[str, Any]]:
    """Read-only GET probe of each URL (no mutation, no rollback)."""
    ts = int(time.time())
    out: list[dict[str, Any]] = []
    for raw in urls:
        url = normalize_probe_url(raw)
        status, hdrs, _ = fetch_http(f"{url}?cb={ts}")
        verdict, detail = classify_probe(status, hdrs, expect_csp=expect_csp)
        out.append({"url": url, "status": status, "verdict": verdict, "detail": detail})
    return out


def probe_exit_code(results: list[dict[str, Any]]) -> int:
    """0 = all PASS, 1 = any FAIL, 2 = no FAIL but at least one CHALLENGED (inconclusive)."""
    if any(r["verdict"] == PROBE_FAIL for r in results):
        return 1
    if any(r["verdict"] == PROBE_CHALLENGED for r in results):
        return 2
    return 0


def verify_live(
    urls: list[str] | None = None,
    config: dict[str, Any] | None = None,
) -> list[tuple[str, bool, str]]:
    results: list[tuple[str, bool, str]] = []
    ts = int(time.time())

    def record(name: str, ok: bool, detail: str) -> None:
        tag = "PASS" if ok else "FAIL"
        print(f"[{tag}] {name}: {detail}")
        results.append((name, ok, detail))

    targets: list[dict[str, Any]] = []
    if config:
        for z in config.get("zones") or []:
            v = dict(z.get("verify") or {})
            v["url"] = f"https://{z['name']}/"
            v["response_headers"] = z.get("response_headers") or {}
            v["url_rewrites"] = z.get("url_rewrites") or []
            targets.append(v)
    for u in urls or []:
        norm = u if u.startswith(("http://", "https://")) else f"https://{u.rstrip('/')}/"
        targets.append({"url": norm, "response_headers": {}, "url_rewrites": []})

    if not targets:
        raise ValueError("Pass --config <config.json> or one or more --url arguments.")

    for t in targets:
        base = t["url"].rstrip("/")
        st, hdrs, html = fetch_http(f"{base}/?cb={ts}")
        has_hsts = "max-age=" in hdrs.get("strict-transport-security", "")
        has_nosniff = hdrs.get("x-content-type-options", "").lower() == "nosniff"
        record(f"HTTPS + baseline headers {base}/", st == 200 and has_hsts and has_nosniff, f"status={st}, hsts={has_hsts}, nosniff={has_nosniff}")

        for hname, hval in (t.get("response_headers") or {}).items():
            actual = hdrs.get(hname.lower())
            record(f"Header {hname} on {base}/", actual == hval, f"expected={hval!r}, actual={actual!r}")

        st_post, _, _ = fetch_http(f"{base}/", method="POST", body=b"{}", headers={"Content-Type": "application/json"}, accept="*/*")
        st_env, _, _ = fetch_http(f"{base}/.env", ua=BROWSER_UA, accept="*/*")
        record(f"WAF Rule 1 blocks on {base}", st_post == 403 and st_env == 403, f"POST /={st_post}, GET /.env={st_env}")

        st_sc, _, _ = fetch_http(f"{base}/?cb={ts}", ua=SCRAPER_UA)
        record(f"WAF Rule 5 scraper challenge {base}/", st_sc == 403, f"scraper GET /={st_sc}")

        for dpath in t.get("discovery_paths_200") or ["/robots.txt", "/sitemap.xml"]:
            p = dpath if dpath.startswith("/") else f"/{dpath}"
            st_d, _, body_d = fetch_http(f"{base}{p}", ua=SCRAPER_UA, accept="*/*")
            record(f"Discovery exempt {base}{p}", st_d == 200 and len(body_d) > 0, f"status={st_d}, len={len(body_d)}")

        if "zaraz_enabled" in t:
            if t["zaraz_enabled"]:
                has_zaraz_s = "/cdn-cgi/zaraz/s.js" in html
                st_zt, _, _ = fetch_http(f"{base}/cdn-cgi/zaraz/t", method="POST", body=b"{}", headers={"Content-Type": "application/json"}, accept="*/*")
                record(f"Zaraz active on {base}", has_zaraz_s and st_zt != 403, f"zaraz_s={has_zaraz_s}, POST /zaraz/t={st_zt}")
            else:
                st_zi, _, _ = fetch_http(f"{base}/cdn-cgi/zaraz/i.js", accept="*/*")
                record(f"Zaraz disabled on {base}", st_zi == 404 and "zaraz" not in html.lower(), f"/i.js={st_zi}")

        rum_tok = (t.get("rum_token") or "").strip()
        if rum_tok:
            beacons = re.findall(r"beacon\.min\.js", html)
            tokens = re.findall(r'"token"\s*:\s*"([0-9a-f]{32})"', html)
            record(f"Single RUM beacon {base}/", len(beacons) == 1 and tokens == [rum_tok], f"count={len(beacons)}, tokens={tokens}")

        for rw in t.get("url_rewrites") or []:
            rw_host = rw["host"]
            rw_prefix = rw["target_prefix"].rstrip("/")
            for rw_path in rw.get("paths") or []:
                st_rw, _, _ = fetch_http(f"https://{rw_host}{rw_path}", ua=SCRAPER_UA if rw_path.endswith((".xml", ".txt")) else BROWSER_UA, accept="*/*")
                record(f"Rewrite https://{rw_host}{rw_path} -> {rw_prefix}", st_rw == 200, f"status={st_rw}")

    if config and config.get("bulk_redirects"):
        for redir in config["bulk_redirects"].get("redirects") or []:
            src = redir["source_url"]
            src_url = src if src.startswith(("http://", "https://")) else f"https://{src}"
            st_r, hdrs_r, _ = fetch_http(src_url, follow_redirects=False)
            loc = hdrs_r.get("location", "")
            record(f"Redirect {src_url}", st_r == int(redir.get("status_code", 301)) and loc.startswith(redir["target_url"]), f"status={st_r}, location={loc!r}")

    return results


def main() -> int:
    parser = argparse.ArgumentParser(description="Run live HTTP verification checks against Cloudflare-hardened zones.")
    parser.add_argument("--config", type=Path, default=None, help="Optional JSON config file")
    parser.add_argument("--url", action="append", default=None, help="Standalone URL to verify cleanly (repeatable)")
    parser.add_argument(
        "--probe",
        action="store_true",
        help="Lightweight read-only post-deploy probe (PASS / CHALLENGED / FAIL per URL). "
        "Exit 0 all pass, 1 any fail, 2 inconclusive (WAF challenge only). Never rolls back.",
    )
    parser.add_argument("--no-csp", action="store_true", help="With --probe: do not require a Content-Security-Policy header")
    parser.add_argument("--json", action="store_true", help="With --probe: emit machine-readable JSON")
    args = parser.parse_args()

    if args.probe:
        try:
            cfg_p = json.loads(args.config.read_text(encoding="utf-8")) if args.config else None
            targets = list(args.url or [])
            if cfg_p:
                targets += [z["name"] for z in cfg_p.get("zones") or [] if z.get("name")]
            if not targets:
                raise ValueError("--probe needs --url <host> (repeatable) or --config <config.json>")
            probe_results = probe_domains(targets, expect_csp=not args.no_csp)
            code = probe_exit_code(probe_results)
            if args.json:
                print(json.dumps({"exit_code": code, "results": probe_results}, indent=2))
            else:
                for r in probe_results:
                    print(f"[{r['verdict']}] {r['url']} status={r['status']}: {r['detail']}")
            return code
        except Exception as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1

    try:
        cfg = json.loads(args.config.read_text(encoding="utf-8")) if args.config else None
        results = verify_live(urls=args.url, config=cfg)
        failed = [r for r in results if not r[1]]
        if failed:
            print(f"VERIFICATION FAILED: {len(failed)}/{len(results)} checks failed", file=sys.stderr)
            return 1
        print(f"ALL_LIVE_CHECKS_PASSED ({len(results)} checks)")
        return 0
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
