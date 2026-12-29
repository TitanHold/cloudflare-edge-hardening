#!/usr/bin/env python3
"""
Cloudflare Free-Plan WAF & Slip-Through Traffic Pattern Analyzer (stdlib only, read-only, PII-free).

Queries Cloudflare GraphQL Free-plan datasets (`firewallEventsAdaptive` with full cursor pagination,
`httpRequests1hGroups`, account `rumPageloadEventsAdaptiveGroups`, and `accessLoginRequestsAdaptiveGroups`)
to surface:
  1. Blocked & challenged traffic patterns (top ASNs, countries, paths, UAs, bursts, challenge
     solves/bypasses, discovery-path false positives, and Rule 1 exploit-path escalation gaps).
  2. Possible unwanted traffic slipping through WAF rules (origin 404/429/522 leakage, low static
     cache-hit ratios, per-country HTTP-vs-FW gaps, non-content `mta-sts.*` host HTML/RUM abuse,
     headless/bot RUM pageloads, and unlisted high-volume offender ASNs).
  3. Prioritized, human-reviewed hardening recommendations (read-only; never mutates Cloudflare).

Zero raw client IPs are ever queried, logged, or stored.
"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from collections.abc import Iterable
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import statistics
import sys
import urllib.error
import urllib.request

GRAPHQL_URL = "https://api.cloudflare.com/client/v4/graphql"
ZONES_API_URL = "https://api.cloudflare.com/client/v4/zones?per_page=50"
USER_AGENT = "cloudflare-edge-hardening/analyze-traffic/1.0"

DISCOVERY_PATHS = frozenset(
    {
        "/robots.txt",
        "/llms.txt",
        "/llms-full.txt",
        "/sitemap.xml",
        "/sitemap-hub.xml",
        "/.well-known/security.txt",
        "/.well-known/mta-sts.txt",
        "/.well-known/agent-intake.json",
        "/cdn-cgi/rum",
    }
)

# Exploit / scanner path indicators that should be hard-blocked by Rule 1 (never merely challenged).
EXPLOIT_PATH_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("wp-json", re.compile(r"(?:^|/)wp-json(?:/|$)", re.IGNORECASE)),
    ("wp-admin/content/includes", re.compile(r"(?:^|/)(?:wp-admin|wp-content|wp-includes|wp-login\.php|xmlrpc\.php)", re.IGNORECASE)),
    ("php-probe", re.compile(r"\.php(?:$|\?)", re.IGNORECASE)),
    ("asp/jsp-probe", re.compile(r"\.(?:asp|aspx|jsp|cgi)(?:$|\?)", re.IGNORECASE)),
    ("dotenv/secret", re.compile(r"(?:^|/)\.env(?:\.|$)|\.git(?:/|$)|\.bak$|\.sql$|\.DS_Store$", re.IGNORECASE)),
    ("phpmyadmin/admin", re.compile(r"(?:^|/)(?:phpmyadmin|pma|adminer|cgi-bin|actuator|solr|boaform|hnap1|vendor/phpunit)", re.IGNORECASE)),
    ("traversal", re.compile(r"\.\./|%2e%2e", re.IGNORECASE)),
]

# Scanner / offensive / malformed User-Agent signatures.
SUSPICIOUS_UA_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("empty-ua", re.compile(r"^$")),
    ("url-in-ua", re.compile(r"^https?://", re.IGNORECASE)),
    ("l9scan", re.compile(r"l9scan|leakix", re.IGNORECASE)),
    ("vuln-scanner", re.compile(r"sqlmap|nikto|nmap|masscan|zgrab|nuclei|acunetix|gobuster|dirbuster|ffuf|wpscan|censys|shodan|expanse|palo alto|nessus|openvas", re.IGNORECASE)),
    ("script-client", re.compile(r"python-requests|python-urllib|aiohttp|httpx|go-http-client|scrapy|curl/|wget/|libwww-perl|java/|okhttp", re.IGNORECASE)),
    ("headless-browser", re.compile(r"headlesschrome|playwright|puppeteer|phantomjs|selenium|webdriver", re.IGNORECASE)),
    ("legacy-spoof-ie", re.compile(r"MSIE\s+[6-9]\.|MSIE\s+10\.0", re.IGNORECASE)),
]

# Benign non-content utility hosts that should only serve a single machine-readable path.
UTILITY_HOST_ALLOWED_PATHS: dict[str, frozenset[str]] = {
    "mta-sts.": frozenset({"/.well-known/mta-sts.txt"}),
}

DEFAULT_UTILITY_HOST_PREFIXES: tuple[str, ...] = ("mta-sts.", "mcp-", "ssh.")

FW_PAGE_QUERY = """
query FirewallPage($zoneTag: string!, $since: Time!, $until: Time!, $limit: Int!) {
  viewer {
    zones(filter: { zoneTag: $zoneTag }) {
      firewallEventsAdaptive(
        limit: $limit,
        filter: { datetime_geq: $since, datetime_leq: $until },
        orderBy: [datetime_DESC]
      ) {
        datetime
        rayName
        action
        source
        ruleId
        clientAsn
        clientASNDescription
        clientCountryName
        clientRequestHTTPHost
        clientRequestHTTPMethodName
        clientRequestPath
        userAgent
      }
    }
  }
}
"""

HTTP_1H_QUERY = """
query ZoneHttp1h($zoneTag: string!, $since: Time!, $until: Time!, $limit: Int!) {
  viewer {
    zones(filter: { zoneTag: $zoneTag }) {
      httpRequests1hGroups(
        limit: $limit,
        filter: { datetime_geq: $since, datetime_leq: $until },
        orderBy: [datetime_ASC]
      ) {
        dimensions { datetime }
        sum {
          requests
          cachedRequests
          threats
          responseStatusMap { edgeResponseStatus requests }
          countryMap { clientCountryName requests threats }
          threatPathingMap { threatPathingName requests }
        }
      }
    }
  }
}
"""

RUM_QUERY = """
query AccountRumSlip($accountTag: string!, $since: Time!, $until: Time!) {
  viewer {
    accounts(filter: { accountTag: $accountTag }) {
      rumPageloadEventsAdaptiveGroups(
        limit: 150,
        filter: { datetime_geq: $since, datetime_leq: $until },
        orderBy: [sum_visits_DESC]
      ) {
        sum { visits }
        count
        dimensions { requestHost requestPath countryName userAgentBrowser bot }
      }
    }
  }
}
"""

ACCESS_FAIL_QUERY = """
query AccountAccessFails($accountTag: string!, $since: Time!, $until: Time!) {
  viewer {
    accounts(filter: { accountTag: $accountTag }) {
      accessLoginRequestsAdaptiveGroups(
        limit: 50,
        filter: { datetime_geq: $since, datetime_leq: $until, isSuccessfulLogin: 0 },
        orderBy: [count_DESC]
      ) {
        count
        dimensions { appId country hasWarpEnabled }
      }
    }
  }
}
"""


def parse_env_file(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    if not path.is_file():
        return out
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        out[k.strip()] = v.strip().strip('"').strip("'")
    return out


def extract_asns_from_waf_bundle(bundle_path: Path) -> set[int]:
    """Extracts inline Rule 3 ASN numbers from a generated `output/waf_rules_bundle.json` bundle."""
    if not bundle_path.is_file():
        return set()
    try:
        data = json.loads(bundle_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return set()
    asns: set[int] = set()
    for match in re.finditer(r"ip\.src\.asnum\s+in\s+\{([0-9\s]+)\}", json.dumps(data)):
        for tok in match.group(1).split():
            if tok.isdigit():
                asns.add(int(tok))
    return asns


def _redact_token(text: str, token: str) -> str:
    if token and token in text:
        return text.replace(token, "[REDACTED]")
    return text


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        return None


_NO_REDIRECT_OPENER = urllib.request.build_opener(_NoRedirectHandler())
_ORIG_URLOPEN = urllib.request.urlopen


def _open_no_redirect(req: urllib.request.Request, timeout: int):
    if urllib.request.urlopen is not _ORIG_URLOPEN:
        return urllib.request.urlopen(req, timeout=timeout)
    return _NO_REDIRECT_OPENER.open(req, timeout=timeout)


def gql_request(token: str, query: str, variables: dict, timeout: int = 30) -> dict:
    payload = json.dumps({"query": query, "variables": variables}).encode("utf-8")
    req = urllib.request.Request(
        GRAPHQL_URL,
        data=payload,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "User-Agent": USER_AGENT,
        },
        method="POST",
    )
    try:
        with _open_no_redirect(req, timeout=timeout) as resp:
            body = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        try:
            detail = _redact_token(exc.read().decode("utf-8", errors="replace")[:300], token)
        finally:
            exc.close()
        raise RuntimeError(f"Cloudflare GraphQL HTTP {exc.code}: {detail}") from exc
    if body.get("errors"):
        msgs = _redact_token("; ".join(str(e.get("message", e)) for e in body["errors"]), token)
        raise RuntimeError(f"Cloudflare GraphQL error: {msgs}")
    return body.get("data") or {}


def discover_zones_via_api(token: str, timeout: int = 20) -> list[dict]:
    found: list[dict] = []
    page = 1
    while True:
        req = urllib.request.Request(
            f"{ZONES_API_URL}&page={page}",
            headers={"Authorization": f"Bearer {token}", "User-Agent": USER_AGENT},
        )
        try:
            with _open_no_redirect(req, timeout=timeout) as resp:
                body = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            try:
                detail = _redact_token(exc.read().decode("utf-8", errors="replace")[:300], token)
            finally:
                exc.close()
            raise RuntimeError(f"Zone discovery HTTP {exc.code}: {detail}") from exc
        if not body.get("success"):
            raise RuntimeError(_redact_token(f"Zone discovery failed: {body.get('errors')}", token))
        batch = body.get("result") or []
        for z in batch:
            if z.get("name") and z.get("id"):
                found.append({"name": z["name"], "zone_id": z["id"], "profile": "open_source"})
        info = body.get("result_info") or {}
        total_pages = int(info.get("total_pages") or 1)
        if page >= total_pages or not batch:
            return found
        page += 1


def _event_dedup_key(ev: dict) -> tuple[str, bool]:
    """Returns `(key, is_unique_ray)` for deduplicating overlapping page boundaries."""
    dt_str = str(ev.get("datetime") or "")
    ray = str(ev.get("rayName") or "").strip()
    if ray:
        key = json.dumps(
            [dt_str, ray, ev.get("ruleId"), ev.get("action"), ev.get("clientRequestPath")],
            sort_keys=True,
        )
        return key, True
    key = json.dumps(ev, sort_keys=True, default=str)
    return key, False


def fetch_paginated_firewall_events(
    token: str,
    zone_id: str,
    since_iso: str,
    until_iso: str,
    max_events: int = 6000,
    page_size: int = 2000,
) -> tuple[list[dict], bool]:
    """
    Paginates `firewallEventsAdaptive` backwards via inclusive `datetime_leq` cursor
    with boundary deduplication (by `rayName` or boundary multiplicity) up to `max_events`.
    Returns `(events, truncated)`. Never selects `clientIP`.
    """
    collected: list[dict] = []
    seen_ray_keys: set[str] = set()
    prev_boundary_dt = ""
    prev_boundary_counts: dict[str, int] = {}
    cursor_until = until_iso
    truncated = False
    max_pages = max(1, (max_events + page_size - 1) // page_size)

    for _ in range(max_pages):
        remaining = max_events - len(collected)
        if remaining <= 0:
            truncated = True
            break
        batch_limit = min(page_size, remaining)
        data = gql_request(
            token,
            FW_PAGE_QUERY,
            {"zoneTag": zone_id, "since": since_iso, "until": cursor_until, "limit": batch_limit},
        )
        zones = (data.get("viewer") or {}).get("zones") or []
        batch = (zones[0].get("firewallEventsAdaptive") if zones else None) or []
        if not batch:
            break

        skip_counts = dict(prev_boundary_counts)
        added_this_page = 0
        added_at_oldest: dict[str, int] = {}
        oldest_dt = str(batch[-1].get("datetime") or "")
        for ev in batch:
            ev_dt = str(ev.get("datetime") or "")
            key, is_ray = _event_dedup_key(ev)
            if is_ray:
                if key in seen_ray_keys:
                    continue
                seen_ray_keys.add(key)
            elif prev_boundary_dt and ev_dt == prev_boundary_dt:
                left = skip_counts.get(key, 0)
                if left > 0:
                    skip_counts[key] = left - 1
                    continue
            collected.append(ev)
            added_this_page += 1
            if not is_ray and oldest_dt and ev_dt == oldest_dt:
                added_at_oldest[key] = added_at_oldest.get(key, 0) + 1
            if len(collected) >= max_events:
                break

        if len(batch) < batch_limit:
            break
        if not oldest_dt or (oldest_dt > cursor_until) or (oldest_dt == cursor_until and added_this_page == 0):
            truncated = True
            break
        if added_this_page == 0:
            truncated = True
            break

        # Track multiplicity of events at `oldest_dt` for the next inclusive overlap page
        # without double-counting rows already skipped from the previous page.
        next_boundary_counts: dict[str, int] = {}
        if oldest_dt == prev_boundary_dt:
            next_boundary_counts.update(prev_boundary_counts)
        for key, cnt in added_at_oldest.items():
            next_boundary_counts[key] = next_boundary_counts.get(key, 0) + cnt
        prev_boundary_dt = oldest_dt
        prev_boundary_counts = next_boundary_counts
        cursor_until = oldest_dt
    else:
        if len(collected) >= max_events:
            truncated = True

    return collected, truncated


def fetch_http_1h_groups(
    token: str,
    zone_id: str,
    since_iso: str,
    until_iso: str,
    hours: int,
) -> list[dict]:
    limit = max(24, min(200, hours + 8))
    data = gql_request(
        token,
        HTTP_1H_QUERY,
        {"zoneTag": zone_id, "since": since_iso, "until": until_iso, "limit": limit},
    )
    zones = (data.get("viewer") or {}).get("zones") or []
    return (zones[0].get("httpRequests1hGroups") if zones else None) or []


def classify_exploit_path(path: str) -> str | None:
    p = (path or "").strip()
    if not p:
        return None
    for label, regex in EXPLOIT_PATH_PATTERNS:
        if regex.search(p):
            return label
    return None


def classify_suspicious_ua(ua: str) -> str | None:
    text = (ua or "").strip()
    for label, regex in SUSPICIOUS_UA_PATTERNS:
        if regex.search(text):
            return label
    return None


def is_utility_host_misuse(host: str, path: str) -> bool:
    h = (host or "").strip().lower()
    p = (path or "/").strip().lower()
    for prefix, allowed in UTILITY_HOST_ALLOWED_PATHS.items():
        if h.startswith(prefix):
            return p not in allowed
    return False


def analyze_zone_firewall(
    zone_name: str,
    events: list[dict],
    known_asns: set[int] | None = None,
    truncated: bool = False,
    utility_host_prefixes: Iterable[str] | None = None,
) -> dict:
    """Pure PII-free pattern analysis of blocked/challenged Cloudflare firewall events."""
    known = known_asns or set()
    utility_prefixes = tuple(
        dict.fromkeys(
            p.strip().lower()
            for p in (
                utility_host_prefixes
                if utility_host_prefixes is not None
                else DEFAULT_UTILITY_HOST_PREFIXES
            )
            if p and p.strip()
        )
    )
    actions: Counter[str] = Counter()
    sources: Counter[str] = Counter()
    rules: Counter[tuple[str, str, str]] = Counter()
    asns: Counter[tuple[int, str, str]] = Counter()
    unlisted_asns: Counter[tuple[int, str, str]] = Counter()
    countries: Counter[str] = Counter()
    hosts: Counter[str] = Counter()
    methods: Counter[str] = Counter()
    top_action_paths: Counter[tuple[str, str, str]] = Counter()
    suspicious_uas: Counter[tuple[str, str]] = Counter()
    hourly_counts: Counter[str] = Counter()

    challenge_bypass_or_solve: Counter[tuple[str, str, int, str]] = Counter()
    rule1_escalation_gaps: Counter[tuple[str, str, str]] = Counter()
    discovery_false_positives: Counter[tuple[str, str, str]] = Counter()
    utility_host_events: Counter[tuple[str, str, str]] = Counter()

    for ev in events:
        action = str(ev.get("action") or "unknown").lower()
        source = str(ev.get("source") or "unknown")
        rule_id = str(ev.get("ruleId") or "")
        asn = int(ev.get("clientAsn") or 0)
        asn_desc = str(ev.get("clientASNDescription") or "unknown").strip()
        country = str(ev.get("clientCountryName") or "XX").upper()
        host = str(ev.get("clientRequestHTTPHost") or zone_name).lower()
        method = str(ev.get("clientRequestHTTPMethodName") or "GET").upper()
        path = str(ev.get("clientRequestPath") or "/")
        ua = str(ev.get("userAgent") or "")
        dt = str(ev.get("datetime") or "")

        actions[action] += 1
        sources[source] += 1
        rules[(action, source, rule_id)] += 1
        asns[(asn, asn_desc, country)] += 1
        if asn > 0 and known and asn not in known:
            unlisted_asns[(asn, asn_desc, country)] += 1
        countries[country] += 1
        hosts[host] += 1
        methods[method] += 1
        top_action_paths[(action, host, path[:80])] += 1
        if len(dt) >= 13:
            hourly_counts[dt[:13] + "Z"] += 1

        ua_cls = classify_suspicious_ua(ua)
        if ua_cls:
            suspicious_uas[(ua_cls, ua[:80] if ua else "<empty>")] += 1

        # 1. Challenge solves/bypasses (potential bot solver or utility-host leakage)
        if action in (
            "managed_challenge_bypassed",
            "managed_challenge_interactive_solved",
            "managed_challenge_non_interactive_solved",
            "jschallenge_solved",
            "jschallenge_bypassed",
        ):
            challenge_bypass_or_solve[(action, host, asn, asn_desc)] += 1

        # 2. Exploit/scanner path that only got challenged instead of Rule 1 hard-blocked
        # Ignore Cloudflare Free Bot Fight Mode (`botFight`), which runs independently of custom rules.
        exp_cls = classify_exploit_path(path)
        if exp_cls and action != "block" and action != "drop" and source != "botFight":
            rule1_escalation_gaps[(exp_cls, action, path[:80])] += 1

        # 3. Discovery endpoint getting blocked or challenged on public hosts
        # Skip utility/internal subdomains (mta-sts.*, mcp-*, ssh.*) where non-API paths are intentionally blocked,
        # and ignore Cloudflare Free Bot Fight Mode (`botFight`), which does not honor custom-rule `exempt_paths`.
        if (
            path.lower() in DISCOVERY_PATHS
            and (action == "block" or "challenge" in action)
            and source != "botFight"
            and (not utility_prefixes or not host.startswith(utility_prefixes))
        ):
            discovery_false_positives[(action, host, path.lower())] += 1

        # 4. Utility host (`mta-sts.*`) receiving non-policy traffic that was NOT already blocked
        if is_utility_host_misuse(host, path) and action not in ("block", "drop"):
            utility_host_events[(action, host, path[:60])] += 1

    # Detect hourly traffic bursts (>3x median and >=20 events)
    bursts: list[dict] = []
    if len(hourly_counts) >= 3:
        med = statistics.median(hourly_counts.values())
        threshold = max(20.0, med * 3.0)
        for hr, cnt in sorted(hourly_counts.items()):
            if cnt >= threshold:
                bursts.append({"hour": hr, "events": cnt, "median": round(med, 1)})

    return {
        "total_events": len(events),
        "truncated": truncated,
        "actions": dict(actions.most_common(12)),
        "sources": dict(sources.most_common(10)),
        "methods": dict(methods.most_common(8)),
        "by_country": dict(countries.most_common(25)),
        "top_hosts": [{"host": h, "events": c} for h, c in hosts.most_common(10)],
        "top_rules": [
            {"action": a, "source": s, "rule_id": r, "events": c}
            for (a, s, r), c in rules.most_common(10)
        ],
        "top_asns": [
            {"asn": a, "org": o, "country": ct, "events": c, "in_waf_asn_list": (a in known) if known else None}
            for (a, o, ct), c in asns.most_common(12)
        ],
        "unlisted_offender_asns": [
            {"asn": a, "org": o, "country": ct, "events": c}
            for (a, o, ct), c in unlisted_asns.most_common(12)
        ],
        "top_action_paths": [
            {"action": a, "host": h, "path": p, "events": c}
            for (a, h, p), c in top_action_paths.most_common(15)
        ],
        "suspicious_uas": [
            {"category": cat, "sample": sample, "events": c}
            for (cat, sample), c in suspicious_uas.most_common(12)
        ],
        "challenge_bypasses_and_solves": [
            {"action": a, "host": h, "asn": asn, "org": org, "events": c}
            for (a, h, asn, org), c in challenge_bypass_or_solve.most_common(12)
        ],
        "rule1_escalation_gaps": [
            {"signature": sig, "action": a, "path": p, "events": c}
            for (sig, a, p), c in rule1_escalation_gaps.most_common(15)
        ],
        "discovery_false_positives": [
            {"action": a, "host": h, "path": p, "events": c}
            for (a, h, p), c in discovery_false_positives.most_common(10)
        ],
        "utility_host_misuse": [
            {"action": a, "host": h, "path": p, "events": c}
            for (a, h, p), c in utility_host_events.most_common(12)
        ],
        "hourly_bursts": bursts,
    }


def analyze_zone_http_slipthrough(
    zone_name: str,
    http_groups: list[dict],
    fw_summary: dict,
    profile: str = "open_source",
    allowed_countries: set[str] | None = None,
) -> dict:
    """
    Correlates Free-plan `httpRequests1hGroups` with `firewallEventsAdaptive` counts to
    highlight unblocked origin 404/429/522 leakage, low cache-hit ratios, and country-level slip-through.
    """
    allowed = allowed_countries or {"CA", "US"}
    total_requests = 0
    cached_requests = 0
    total_threats = 0
    status_counts: Counter[int] = Counter()
    country_http: Counter[str] = Counter()
    threat_pathing: Counter[str] = Counter()

    for grp in http_groups:
        s = grp.get("sum") or {}
        total_requests += int(s.get("requests") or 0)
        cached_requests += int(s.get("cachedRequests") or 0)
        total_threats += int(s.get("threats") or 0)
        for row in s.get("responseStatusMap") or []:
            code = int(row.get("edgeResponseStatus") or 0)
            status_counts[code] += int(row.get("requests") or 0)
        for row in s.get("countryMap") or []:
            cc = str(row.get("clientCountryName") or "XX").upper()
            country_http[cc] += int(row.get("requests") or 0)
        for row in s.get("threatPathingMap") or []:
            name = str(row.get("threatPathingName") or "")
            if name:
                threat_pathing[name] += int(row.get("requests") or 0)

    cache_hit_pct = round((cached_requests * 100.0 / total_requests), 1) if total_requests else 0.0
    s404 = status_counts.get(404, 0)
    s405 = status_counts.get(405, 0)
    s429 = status_counts.get(429, 0)
    s522 = status_counts.get(522, 0)
    s5xx = sum(cnt for code, cnt in status_counts.items() if 500 <= code < 600)
    s200 = status_counts.get(200, 0)
    s403 = status_counts.get(403, 0)

    fw_by_country: dict[str, int] = fw_summary.get("by_country") or {}
    fw_truncated = bool(fw_summary.get("truncated"))

    country_slip: list[dict] = []
    for cc, reqs in country_http.most_common(40):
        fw_cnt = int(fw_by_country.get(cc, 0))
        net_unblocked = max(0, reqs - fw_cnt)
        if net_unblocked < 20:
            continue
        fw_ratio_pct = round((fw_cnt * 100.0 / reqs), 1) if reqs else 0.0
        # On strict zones, any non-CA/US net traffic is noteworthy (may be blog/redirects/discovery or slip-through).
        # On open_source zones, highlight countries with high volume (>=50) and very low WAF coverage (<15%).
        is_flagged = (
            (profile == "strict" and cc not in allowed and net_unblocked >= 50)
            or (profile != "strict" and cc not in allowed and net_unblocked >= 50 and fw_ratio_pct < 15.0)
        )
        if is_flagged:
            country_slip.append(
                {
                    "country": cc,
                    "http_requests": reqs,
                    "fw_events": fw_cnt,
                    "est_unblocked": net_unblocked,
                    "fw_coverage_pct": fw_ratio_pct,
                    "note": "fw_truncated_estimate" if fw_truncated else "complete_fw_window",
                }
            )
    country_slip.sort(key=lambda r: r["est_unblocked"], reverse=True)

    return {
        "zone": zone_name,
        "profile": profile,
        "total_requests": total_requests,
        "cached_requests": cached_requests,
        "cache_hit_pct": cache_hit_pct,
        "total_threats": total_threats,
        "status_summary": {
            "200": s200,
            "403": s403,
            "404": s404,
            "405": s405,
            "429": s429,
            "522": s522,
            "5xx": s5xx,
            "all": {str(k): v for k, v in status_counts.most_common(12)},
        },
        "threat_pathing": dict(threat_pathing.most_common(10)),
        "country_slip_candidates": country_slip[:12],
    }


def analyze_rum_slipthrough(
    rum_rows: list[dict],
    strict_hosts: set[str] | None = None,
) -> dict:
    """Identifies unwanted pageloads that executed JS & beacons (utility hosts, headless bots, bad paths)."""
    strict_set = {h.lower() for h in (strict_hosts or set())}
    utility_host_visits: list[dict] = []
    headless_or_bot_visits: list[dict] = []
    suspicious_path_visits: list[dict] = []
    strict_geo_slip: list[dict] = []
    total_visits = 0

    for row in rum_rows:
        visits = int((row.get("sum") or {}).get("visits") or 0)
        cnt = int(row.get("count") or 0)
        d = row.get("dimensions") or {}
        host = str(d.get("requestHost") or "").lower()
        path = str(d.get("requestPath") or "/")
        country = str(d.get("countryName") or "XX").upper()
        browser = str(d.get("userAgentBrowser") or "Unknown")
        bot = int(d.get("bot") or 0)
        total_visits += visits

        entry = {
            "host": host,
            "path": path,
            "country": country,
            "browser": browser,
            "bot": bot,
            "visits": visits,
            "samples": cnt,
        }

        if is_utility_host_misuse(host, path):
            utility_host_visits.append(entry)
        if bot == 1 or "headless" in browser.lower() or browser.lower() == "unknown":
            headless_or_bot_visits.append(entry)
        if classify_exploit_path(path) or (path != "/" and len(path) <= 5 and path.startswith("/") and path not in ("/faq", "/docs", "/blog")):
            suspicious_path_visits.append(entry)
        if host in strict_set and country not in ("CA", "US"):
            strict_geo_slip.append(entry)

    utility_total = sum(x["visits"] for x in utility_host_visits)
    return {
        "total_rum_visits": total_visits,
        "utility_host_pollution_visits": utility_total,
        "utility_host_pollution_pct": round((utility_total * 100.0 / total_visits), 1) if total_visits else 0.0,
        "utility_host_rows": utility_host_visits[:15],
        "headless_or_bot_rows": headless_or_bot_visits[:15],
        "suspicious_path_rows": suspicious_path_visits[:15],
        "strict_geo_slip_rows": strict_geo_slip[:15],
    }


def analyze_access_failures(access_rows: list[dict], expected_country: str = "CA") -> dict:
    total = 0
    non_expected = 0
    warp_failed = 0
    breakdown: list[dict] = []
    for row in access_rows:
        cnt = int(row.get("count") or 0)
        d = row.get("dimensions") or {}
        cc = str(d.get("country") or "XX").upper()
        warp = bool(d.get("hasWarpEnabled"))
        app_id = str(d.get("appId") or "")
        total += cnt
        if cc != expected_country:
            non_expected += cnt
        if warp:
            warp_failed += cnt
        breakdown.append({"app_id": app_id, "country": cc, "warp_enabled": warp, "failed_logins": cnt})
    return {
        "total_failed": total,
        "non_expected_country_failed": non_expected,
        "warp_enabled_failed": warp_failed,
        "breakdown": breakdown,
    }


def build_recommendations(
    zone_reports: dict[str, dict],
    rum_report: dict | None = None,
    access_report: dict | None = None,
) -> list[dict]:
    """Synthesizes prioritized, read-only WAF & edge recommendations from observed traffic patterns."""
    recs: list[dict] = []
    agg_r1_gaps: Counter[str] = Counter()
    agg_unlisted_asns: Counter[tuple[int, str]] = Counter()
    agg_utility_hosts: Counter[str] = Counter()
    agg_522_zones: list[str] = []

    for zname, zr in sorted(zone_reports.items()):
        fw = zr["firewall"]
        http = zr["http"]
        st = http["status_summary"]

        for gap in fw["rule1_escalation_gaps"]:
            agg_r1_gaps[gap["signature"]] += gap["events"]
        for u in fw["unlisted_offender_asns"]:
            if u["events"] >= 25:
                agg_unlisted_asns[(u["asn"], u["org"])] += u["events"]
        for uh in fw["utility_host_misuse"]:
            agg_utility_hosts[uh["host"]] += uh["events"]

        solves = [
            x for x in fw["challenge_bypasses_and_solves"]
            if "solved" in x["action"] or x["events"] >= 20
        ]
        if solves:
            top = solves[0]
            recs.append(
                {
                    "severity": "HIGH",
                    "scope": zname,
                    "code": "CHALLENGE_SOLVED_OR_BYPASSED",
                    "title": f"{zname}: Managed challenges solved/bypassed on {top['host']} ({sum(x['events'] for x in solves)} events)",
                    "detail": (
                        f"Top pattern: {top['action']} on {top['host']} from AS{top['asn']} ({top['org']}). "
                        "Tighten host-path rules (e.g. block non-policy paths on mta-sts.*) or upgrade repeat offender ASNs to block."
                    ),
                }
            )

        if st["429"] >= 50:
            recs.append(
                {
                    "severity": "HIGH",
                    "scope": zname,
                    "code": "RATE_LIMIT_FLOOD_SLIPTHROUGH",
                    "title": f"{zname}: {st['429']} HTTP 429 rate-limit hits (traffic bypassed WAF Rules 1-4)",
                    "detail": (
                        "High HTTP 429 counts mean automated traffic passed custom WAF rules and only stopped at the rate limiter. "
                        "Inspect country slip-through candidates and unlisted ASNs to catch it earlier in WAF."
                    ),
                }
            )

        if st["404"] >= 150:
            recs.append(
                {
                    "severity": "MEDIUM",
                    "scope": zname,
                    "code": "HIGH_ORIGIN_404_SLIPTHROUGH",
                    "title": f"{zname}: {st['404']} HTTP 404 responses reached origin (cache hit {http['cache_hit_pct']}%)",
                    "detail": (
                        "Probes for nonexistent paths are slipping past Rule 1 to origin Pages/Workers. "
                        "Review Rule 1 exploit-path escalation gaps and top 404 probe patterns."
                    ),
                }
            )

        if st["522"] > 0:
            agg_522_zones.append(f"{zname}:{st['522']}")

        if fw["discovery_false_positives"]:
            fp = fw["discovery_false_positives"][0]
            recs.append(
                {
                    "severity": "MEDIUM",
                    "scope": zname,
                    "code": "DISCOVERY_PATH_IMPACTED",
                    "title": f"{zname}: Discovery endpoint {fp['path']} hit {fp['action']} ({fp['events']}x)",
                    "detail": "Verify `exempt_paths` in WAF Rules 2-4 includes all public discovery files.",
                }
            )

        if http["country_slip_candidates"]:
            top_cs = ", ".join(
                f"{c['country']}({c['est_unblocked']} net / {c['fw_coverage_pct']}% fw)"
                for c in http["country_slip_candidates"][:4]
            )
            recs.append(
                {
                    "severity": "MEDIUM",
                    "scope": zname,
                    "code": "COUNTRY_SLIPTHROUGH_CANDIDATES",
                    "title": f"{zname}: High unblocked HTTP volume from low-FW-coverage countries",
                    "detail": f"Top candidates: {top_cs}. Cross-check whether traffic is legitimate global readers (e.g. blog/docs) or unblocked residential/hosting scrapers.",
                }
            )

    if agg_r1_gaps:
        items = ", ".join(f"{sig} ({cnt}x)" for sig, cnt in agg_r1_gaps.most_common(6))
        recs.append(
            {
                "severity": "HIGH",
                "scope": "all-zones",
                "code": "RULE1_EXPLOIT_PATH_GAP",
                "title": f"Exploit/scanner paths only managed-challenged instead of Rule 1 blocked: {items}",
                "detail": (
                    "Add missing patterns (such as `contains \"/wp-json\"` and `l9scan` UA) to Rule 1 (`ceh_waf_1`) "
                    "in `build_blocklist.py` so scanners from non-listed ASNs cannot slip through to origin."
                ),
            }
        )

    if agg_utility_hosts or (rum_report and rum_report.get("utility_host_pollution_visits", 0) >= 10):
        rum_v = rum_report.get("utility_host_pollution_visits", 0) if rum_report else 0
        rum_pct = rum_report.get("utility_host_pollution_pct", 0.0) if rum_report else 0.0
        hosts_str = ", ".join(f"{h} ({c} fw)" for h, c in agg_utility_hosts.most_common(5)) or "mta-sts.*"
        recs.append(
            {
                "severity": "HIGH",
                "scope": "all-zones",
                "code": "MTA_STS_HOST_EXPOSURE",
                "title": f"`mta-sts.*` utility hosts serving full HTML/RUM ({rum_v} RUM visits = {rum_pct}% of all RUM traffic)",
                "detail": (
                    f"Affected hosts: {hosts_str}. Restrict `mta-sts.*` subdomains to serve ONLY `/.well-known/mta-sts.txt` "
                    "(block or 404/301 all other paths on `mta-sts.*` in Rule 1) to eliminate analytics pollution and challenge-solve leakage."
                ),
            }
        )

    if agg_unlisted_asns:
        top_u = ", ".join(f"AS{asn} ({org[:24]}: {cnt}x)" for (asn, org), cnt in agg_unlisted_asns.most_common(6))
        recs.append(
            {
                "severity": "MEDIUM",
                "scope": "all-zones",
                "code": "UNLISTED_OFFENDER_ASNS",
                "title": f"High-volume offender ASNs not in current Rule 3 ASN set ({len(agg_unlisted_asns)} ASNs)",
                "detail": f"Candidates to review for `build_blocklist.py`: {top_u}.",
            }
        )

    if agg_522_zones:
        recs.append(
            {
                "severity": "MEDIUM",
                "scope": "all-zones",
                "code": "ORIGIN_HTTP_522_TIMEOUTS",
                "title": f"HTTP 522 origin connection timeouts observed across static zones ({', '.join(agg_522_zones)})",
                "detail": "Check proxied DNS records pointing at dummy/placeholder IPs (e.g. `192.0.2.1` for redirect-only hosts) where paths bypass Redirect Rules and time out at origin.",
            }
        )

    if access_report and access_report.get("warp_enabled_failed", 0) > 0:
        recs.append(
            {
                "severity": "INFO",
                "scope": "zero-trust",
                "code": "ACCESS_WARP_GEO_FAILURES",
                "title": f"Zero Trust Access recorded {access_report['warp_enabled_failed']} failed logins with WARP enabled (non-CA egress)",
                "detail": (
                    f"Total failed logins: {access_report['total_failed']} ({access_report['non_expected_country_failed']} non-CA). "
                    "Verify whether legitimate WARP devices are occasionally egressing via US colos or if probes are using consumer WARP."
                ),
            }
        )

    sev_rank = {"HIGH": 0, "MEDIUM": 1, "INFO": 2}
    recs.sort(key=lambda r: (sev_rank.get(r["severity"], 9), r["scope"], r["code"]))
    return recs


def render_markdown_report(report: dict) -> str:
    meta = report["meta"]
    lines = [
        "# Cloudflare Edge Traffic & Slip-Through Pattern Report",
        "",
        f"- **Generated (UTC):** `{meta['generated_utc']}`",
        f"- **Window:** `{meta['since_iso']}` → `{meta['until_iso']}` (`{meta['hours']}h`)",
        f"- **Zones Analyzed:** `{len(report['zones'])}` · **PII-Free:** `true` (zero raw IPs queried)",
        "",
        "## Prioritized Recommendations (Read-Only)",
        "",
    ]
    recs = report.get("recommendations") or []
    if not recs:
        lines.append("_No high-priority gaps or anomalies detected in this window._")
    else:
        for r in recs:
            lines.append(f"- **[{r['severity']}] `{r['code']}` (`{r['scope']}`):** {r['title']}")
            lines.append(f"  - {r['detail']}")
    lines.append("")

    for zname, zr in sorted(report["zones"].items()):
        fw = zr["firewall"]
        http = zr["http"]
        st = http["status_summary"]
        trunc_note = " *(truncated at cap)*" if fw["truncated"] else ""
        lines.extend(
            [
                f"## Zone: `{zname}` (`{http['profile']}`)",
                "",
                f"- **HTTP:** `{http['total_requests']:,}` reqs · cache hit `{http['cache_hit_pct']}%` · "
                f"`200={st['200']:,}`, `403={st['403']:,}`, `404={st['404']:,}`, `429={st['429']:,}`, `522={st['522']:,}`, `5xx={st['5xx']:,}`",
                f"- **Firewall Events:** `{fw['total_events']:,}`{trunc_note} · Actions: `{fw['actions']}` · Sources: `{fw['sources']}`",
            ]
        )
        if fw["top_asns"]:
            top_a = ", ".join(
                f"AS{a['asn']} {a['org'][:20]} ({a['country']}: {a['events']})"
                for a in fw["top_asns"][:6]
            )
            lines.append(f"- **Top Offender ASNs:** {top_a}")
        if fw["rule1_escalation_gaps"]:
            gaps = ", ".join(f"`{g['path']}` ({g['signature']}, {g['action']} ×{g['events']})" for g in fw["rule1_escalation_gaps"][:5])
            lines.append(f"- **Rule 1 Escalation Gaps (challenged instead of blocked):** {gaps}")
        if fw["challenge_bypasses_and_solves"]:
            sol = ", ".join(f"`{s['host']}` {s['action']} AS{s['asn']} ×{s['events']}" for s in fw["challenge_bypasses_and_solves"][:5])
            lines.append(f"- **Challenge Solves / Bypasses:** {sol}")
        if fw["suspicious_uas"]:
            uas = ", ".join(f"`{u['category']}` (`{u['sample'][:36]}` ×{u['events']})" for u in fw["suspicious_uas"][:5])
            lines.append(f"- **Suspicious UAs:** {uas}")
        if http["country_slip_candidates"]:
            cs = ", ".join(
                f"`{c['country']}` ({c['est_unblocked']} net / {c['http_requests']} http / {c['fw_events']} fw)"
                for c in http["country_slip_candidates"][:6]
            )
            lines.append(f"- **Country Slip-Through Candidates:** {cs}")
        if fw["hourly_bursts"]:
            bs = ", ".join(f"`{b['hour']}` ({b['events']} vs med {b['median']})" for b in fw["hourly_bursts"][:5])
            lines.append(f"- **Hourly Bursts (>3× median):** {bs}")
        lines.append("")

    rum = report.get("rum")
    if rum:
        lines.extend(
            [
                "## Account RUM Pageload Slip-Through Audit",
                "",
                f"- **Total RUM Visits:** `{rum['total_rum_visits']:,}` · **`mta-sts.*` Utility-Host Pollution:** `{rum['utility_host_pollution_visits']:,}` (`{rum['utility_host_pollution_pct']}%`)",
            ]
        )
        if rum["headless_or_bot_rows"]:
            bots = ", ".join(
                f"`{r['host']}{r['path']}` ({r['country']}/{r['browser']} bot={r['bot']} ×{r['visits']})"
                for r in rum["headless_or_bot_rows"][:8]
            )
            lines.append(f"- **Headless / Bot / Unknown-UA RUM Loads:** {bots}")
        if rum["suspicious_path_rows"]:
            sp = ", ".join(
                f"`{r['host']}{r['path']}` ({r['country']}/{r['browser']} ×{r['visits']})"
                for r in rum["suspicious_path_rows"][:8]
            )
            lines.append(f"- **Suspicious / Non-Canonical RUM Paths:** {sp}")
        if rum.get("strict_geo_slip_rows"):
            sg = ", ".join(
                f"`{r['host']}{r['path']}` ({r['country']}/{r['browser']} ×{r['visits']})"
                for r in rum["strict_geo_slip_rows"][:8]
            )
            lines.append(f"- **Strict-Host Non-CA/US RUM Loads:** {sg}")
        lines.append("")

    acc = report.get("access_failures")
    if acc:
        lines.extend(
            [
                "## Zero Trust Access Failed Auth Summary",
                "",
                f"- **Failed Logins:** `{acc['total_failed']}` total · `{acc['non_expected_country_failed']}` non-CA · `{acc['warp_enabled_failed']}` with WARP enabled",
                "",
            ]
        )

    return "\n".join(lines).rstrip() + "\n"


def load_zones_from_config(config_path: Path) -> tuple[list[dict], str | None, str | None, set[str]]:
    cfg = json.loads(config_path.read_text(encoding="utf-8"))
    zones: list[dict] = []
    strict_hosts: set[str] = set()
    for z in cfg.get("zones") or []:
        name = str(z.get("name") or "").strip()
        zid = str(z.get("zone_id") or "").strip()
        if not name or not zid:
            continue
        wcfg = z.get("waf") or {}
        profile = str(wcfg.get("profile") or "open_source").lower()
        allowed = set(str(c).upper() for c in (wcfg.get("allowed_countries") or ["CA", "US"]))
        zones.append({"name": name, "zone_id": zid, "profile": profile, "allowed_countries": allowed})
        if profile == "strict":
            skip = {str(h).lower() for h in (wcfg.get("skip_hosts") or [])}
            if name.lower() not in skip:
                strict_hosts.add(name.lower())
            for sh in wcfg.get("strict_hosts") or []:
                sh_norm = str(sh).strip().lower()
                if sh_norm and sh_norm not in skip:
                    strict_hosts.add(sh_norm)
    account_id = str(cfg.get("account_id") or "").strip() or None
    api_token = str(cfg.get("api_token") or "").strip() or None
    return zones, account_id, api_token, strict_hosts


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Read-only, PII-free Cloudflare Free-plan WAF & slip-through traffic pattern analyzer."
    )
    parser.add_argument("--config", type=Path, help="Optional cloudflare-edge-hardening config.json")
    parser.add_argument("--env-file", type=Path, help="Optional .env file containing CLOUDFLARE_API_TOKEN & CLOUDFLARE_ACCOUNT_ID")
    parser.add_argument(
        "--waf-bundle",
        type=Path,
        default=Path(__file__).resolve().parent.parent / "output" / "waf_rules_bundle.json",
        help="Optional waf_rules_bundle.json to cross-check Rule 3 ASN coverage",
    )
    parser.add_argument("--zone", action="append", default=[], help="Explicit zone spec: name:zone_id[:strict|open_source] (repeatable)")
    parser.add_argument("--strict-host", action="append", default=[], help="Hostname expected to enforce strict CA/US geo-blocking in RUM audit (repeatable)")
    parser.add_argument(
        "--utility-host-prefix",
        action="append",
        default=[],
        help="Additional utility/internal host prefix (e.g. 'bastion.') exempt from discovery false-positive alerts (repeatable)",
    )
    parser.add_argument("--hours", type=int, default=72, help="Lookback window in hours (default: 72, max: 720)")
    parser.add_argument("--max-events", type=int, default=6000, help="Max paginated firewall events per zone (default: 6000)")
    parser.add_argument("--no-rum", action="store_true", help="Skip account-level RUM pageload analysis")
    parser.add_argument("--no-access", action="store_true", help="Skip Zero Trust Access failed-login analysis")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Print JSON report to stdout instead of Markdown")
    parser.add_argument("--out-json", type=Path, help="Write JSON report to file")
    parser.add_argument("--out-md", type=Path, help="Write Markdown report to file")
    parser.add_argument("--fail-on-high", action="store_true", help="Exit with code 2 if any HIGH-severity recommendation is detected")
    args = parser.parse_args(argv)

    env_map = parse_env_file(args.env_file) if args.env_file else {}
    zones: list[dict] = []
    strict_hosts: set[str] = {h.strip().lower() for h in args.strict_host if h and h.strip()}
    account_id = os.environ.get("CLOUDFLARE_ACCOUNT_ID") or env_map.get("CLOUDFLARE_ACCOUNT_ID") or env_map.get("CF_ACCOUNT_ID")
    token = os.environ.get("CLOUDFLARE_API_TOKEN") or env_map.get("CLOUDFLARE_API_TOKEN") or env_map.get("CF_ANALYTICS_READ_TOKEN")

    if args.config:
        if not args.config.is_file():
            print(f"Error: config file not found: {args.config}", file=sys.stderr)
            return 1
        cfg_zones, cfg_acct, cfg_tok, cfg_strict = load_zones_from_config(args.config)
        zones.extend(cfg_zones)
        strict_hosts.update(cfg_strict)
        account_id = account_id or cfg_acct
        token = token or cfg_tok

    for raw_z in args.zone:
        parts = [p.strip() for p in raw_z.split(":")]
        if len(parts) < 2 or not parts[0] or not parts[1]:
            parser.error(f"Invalid --zone spec {raw_z!r} (expected name:zone_id[:strict|open_source])")
        prof = parts[2].lower() if len(parts) >= 3 and parts[2] else "open_source"
        zones.append({"name": parts[0], "zone_id": parts[1], "profile": prof, "allowed_countries": {"CA", "US"}})
        if prof == "strict":
            strict_hosts.add(parts[0].lower())

    if not token:
        print("Error: missing CLOUDFLARE_API_TOKEN (pass via env, --env-file, or --config).", file=sys.stderr)
        return 1

    if not zones:
        try:
            zones = discover_zones_via_api(token)
        except Exception as exc:
            print(f"Error: {_redact_token(str(exc), token)}", file=sys.stderr)
            return 1

    hours = max(1, min(720, int(args.hours)))
    now = datetime.now(timezone.utc)
    since_iso = (now - timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")
    until_iso = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    known_asns = extract_asns_from_waf_bundle(args.waf_bundle)
    utility_prefixes = DEFAULT_UTILITY_HOST_PREFIXES + tuple(
        p.strip().lower() for p in args.utility_host_prefix if p and p.strip()
    )

    zone_reports: dict[str, dict] = {}
    for z in zones:
        zname = z["name"]
        zid = z["zone_id"]
        profile = z.get("profile", "open_source")
        allowed_cc = set(z.get("allowed_countries") or {"CA", "US"})
        fw_events, truncated = fetch_paginated_firewall_events(
            token, zid, since_iso, until_iso, max_events=max(100, args.max_events)
        )
        http_groups = fetch_http_1h_groups(token, zid, since_iso, until_iso, hours=hours)
        fw_summary = analyze_zone_firewall(
            zname,
            fw_events,
            known_asns=known_asns,
            truncated=truncated,
            utility_host_prefixes=utility_prefixes,
        )
        http_summary = analyze_zone_http_slipthrough(
            zname, http_groups, fw_summary, profile=profile, allowed_countries=allowed_cc
        )
        zone_reports[zname] = {"firewall": fw_summary, "http": http_summary}

    rum_report = None
    if not args.no_rum and account_id:
        try:
            rum_data = gql_request(
                token,
                RUM_QUERY,
                {"accountTag": account_id, "since": since_iso, "until": until_iso},
            )
            accts = (rum_data.get("viewer") or {}).get("accounts") or []
            rum_rows = (accts[0].get("rumPageloadEventsAdaptiveGroups") if accts else None) or []
            rum_report = analyze_rum_slipthrough(rum_rows, strict_hosts=strict_hosts)
        except Exception as exc:
            rum_report = {"error": str(exc), "total_rum_visits": 0, "utility_host_pollution_visits": 0, "utility_host_pollution_pct": 0.0, "utility_host_rows": [], "headless_or_bot_rows": [], "suspicious_path_rows": [], "strict_geo_slip_rows": []}

    access_report = None
    if not args.no_access and account_id:
        try:
            acc_data = gql_request(
                token,
                ACCESS_FAIL_QUERY,
                {"accountTag": account_id, "since": since_iso, "until": until_iso},
            )
            accts = (acc_data.get("viewer") or {}).get("accounts") or []
            acc_rows = (accts[0].get("accessLoginRequestsAdaptiveGroups") if accts else None) or []
            access_report = analyze_access_failures(acc_rows)
        except Exception as exc:
            access_report = {"error": str(exc), "total_failed": 0, "non_expected_country_failed": 0, "warp_enabled_failed": 0, "breakdown": []}

    recommendations = build_recommendations(zone_reports, rum_report=rum_report, access_report=access_report)
    report = {
        "meta": {
            "generated_utc": until_iso,
            "since_iso": since_iso,
            "until_iso": until_iso,
            "hours": hours,
            "known_waf_asns_loaded": len(known_asns),
            "pii_free": True,
        },
        "recommendations": recommendations,
        "zones": zone_reports,
        "rum": rum_report,
        "access_failures": access_report,
    }

    md = render_markdown_report(report)
    if args.out_json:
        args.out_json.parent.mkdir(parents=True, exist_ok=True)
        args.out_json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8", newline="\n")
    if args.out_md:
        args.out_md.parent.mkdir(parents=True, exist_ok=True)
        args.out_md.write_text(md, encoding="utf-8", newline="\n")

    if args.as_json:
        print(json.dumps(report, indent=2))
    else:
        print(md)

    if args.fail_on_high and any(r["severity"] == "HIGH" for r in recommendations):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
