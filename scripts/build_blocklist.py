#!/usr/bin/env python3
"""
Build a coordinated Cloudflare Free-plan defense stack:
1. A 5-rule WAF Custom Rules bundle (`output/waf_rules_bundle.json`) covering
   protocol/exploit probes, geo allowlist + global Tor + IP threat list,
   inline global bad-ASN blocking (up to ~480 ASNs via ip.src.asnum), allied
   non-CA/US challenge, and residential-proxy client/scraper hygiene.
2. An ASN-deduplicated <10,000-entry Cloudflare WAF Custom IP List
   (`output/cloudflare_us_ca_blocklist.csv`) packed with 100% of Global Tier-1
   malicious threat intel plus remaining non-Rule-3 US/CA VPN, hosting, and
   top-scored active attacker ranges.
"""

from __future__ import annotations

import argparse
import bisect
import collections
import concurrent.futures
import csv
import datetime as dt
import http.client
import io
import ipaddress
import json
import math
import re
import socket
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

# ---------------------------------------------------------------------------
# Authoritative Live Data Sources
# ---------------------------------------------------------------------------

URLS: dict[str, str] = {
    # GeoIP Country & ASN (sapics/ip-location-db GeoLite2)
    "geo_cc_v4": "https://raw.githubusercontent.com/sapics/ip-location-db/main/geolite2-country/geolite2-country-ipv4.csv",
    "geo_cc_v6": "https://raw.githubusercontent.com/sapics/ip-location-db/main/geolite2-country/geolite2-country-ipv6.csv",
    "geo_asn_v4": "https://raw.githubusercontent.com/sapics/ip-location-db/main/geolite2-asn/geolite2-asn-ipv4.csv",
    "geo_asn_v6": "https://raw.githubusercontent.com/sapics/ip-location-db/main/geolite2-asn/geolite2-asn-ipv6.csv",
    # Safe-lists (Cloud / CDN / Webhooks / Crawlers)
    "safe_aws": "https://ip-ranges.amazonaws.com/ip-ranges.json",
    "safe_gcp": "https://www.gstatic.com/ipranges/cloud.json",
    "safe_goog": "https://www.gstatic.com/ipranges/goog.json",
    "safe_cf_v4": "https://www.cloudflare.com/ips-v4",
    "safe_cf_v6": "https://www.cloudflare.com/ips-v6",
    "safe_fastly": "https://api.fastly.com/public-ip-list",
    "safe_github": "https://api.github.com/meta",
    "safe_stripe": "https://stripe.com/files/ips/ips_webhooks.txt",
    "safe_bingbot": "https://www.bing.com/toolbox/bingbot.json",
    # Tier 1: Confirmed Cybercrime / Hijacked / Bulletproof
    "spamhaus_drop4": "https://www.spamhaus.org/drop/drop_v4.json",
    "spamhaus_drop6": "https://www.spamhaus.org/drop/drop_v6.json",
    "spamhaus_asndrop": "https://www.spamhaus.org/drop/asndrop.json",
    "dshield": "https://feeds.dshield.org/block.txt",
    "firehol_l1": "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",
    "et_block": "https://rules.emergingthreats.net/fwrules/emerging-Block-IPs.txt",
    # Tier 2: Anonymizers (Commercial VPNs)
    "x4b_vpn_v4": "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn/ipv4.txt",
    "x4b_vpn_v6": "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn/ipv6.txt",
    "x4b_vpn_asns": "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/input/vpn/ASN.txt",
    # Tier 3: Broad Non-Residential Hosting / VPS / Datacenter / Bad ASNs
    "x4b_dc_v4": "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/datacenter/ipv4.txt",
    "x4b_dc_v6": "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/datacenter/ipv6.txt",
    "x4b_dc_asns": "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/input/datacenter/ASN.txt",
    "bad_asn": "https://raw.githubusercontent.com/brianhama/bad-asn-list/master/bad-asn-list.csv",
    # Live Abuse Telemetry & Tier 4 Top-Up
    "ipsum": "https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt",
    "abuseipdb_14d": "https://raw.githubusercontent.com/borestad/blocklist-abuseipdb/main/abuseipdb-s100-14d.ipv4",
    "abuseipdb_7d": "https://raw.githubusercontent.com/borestad/blocklist-abuseipdb/main/abuseipdb-s100-7d.ipv4",
    "firehol_l2": "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level2.netset",
    "cins": "https://cinsscore.com/list/ci-badguys.txt",
}

CORE_FEEDS = {
    "geo_cc_v4",
    "geo_cc_v6",
    "geo_asn_v4",
    "geo_asn_v6",
    "spamhaus_drop4",
    "spamhaus_drop6",
    "spamhaus_asndrop",
    "firehol_l1",
    "x4b_vpn_v4",
    "x4b_vpn_v6",
    "x4b_dc_v4",
    "x4b_dc_v6",
    "ipsum",
    "abuseipdb_14d",
}

# Vetted allied countries allowed past Rule 2 (CA/US pass, remaining 25 are Challenged in Rule 4)
ALLOWED_COUNTRIES: tuple[str, ...] = (
    "CA", "US", "GB", "IE", "DE", "FR", "NL", "BE", "LU", "CH",
    "AT", "SE", "NO", "DK", "FI", "IS", "IT", "ES", "PT", "PL",
    "CZ", "AU", "NZ", "JP", "KR", "TW", "SG",
)
ALLOWED_COUNTRY_SET: set[str] = set(ALLOWED_COUNTRIES)

# Major Cloud, CDN, Webhook, Search Crawler & Consumer SaaS ASNs
# (Subtracted from ALL tiers including Rule 3 & IP list)
CLOUD_SAFE_ASNS: set[int] = {
    16509, 14618, 8987,                     # AWS
    15169, 396982, 36040, 16591,            # Google / GCP / Google Fiber
    8075, 8068, 8069, 12076, 3598,          # Microsoft / Azure / O365
    13335, 209242,                          # Cloudflare
    54113,                                  # Fastly
    36459,                                  # GitHub
    714, 6185,                              # Apple
    32934, 54994,                           # Meta
    20940, 16625, 32787, 36183, 35994, 34164,  # Akamai CDN (explicitly NOT Linode AS63949)
    19551,                                  # Imperva / Incapsula
    17012,                                  # PayPal
    14340,                                  # Salesforce
    2906,                                   # Netflix
    36692,                                  # Cisco OpenDNS / Umbrella
    46489,                                  # Twitch
    13414,                                  # X / Twitter
    208172,                                 # Proton AG (consumer privacy mail/VPN safe guard)
}

# Residential / Mobile / Eyeball ISPs + Tier-1 Business Transit Carriers
ISP_TRANSIT_SAFE_ASNS: set[int] = {
    # US Residential & Mobile ISPs + Starlink
    7922, 7018, 701, 22394, 6167, 20115, 11427, 10796, 11351, 12271, 20001,
    21928, 22773, 5650, 209, 6128, 19108, 11426, 14593, 33287, 30036, 11492,
    6389, 21949, 33363, 7029, 6079, 7843, 33491, 19262, 6181, 11404, 22561,
    14744,
    # Canadian Residential & Mobile ISPs
    812, 577, 852, 6327, 5769, 7992, 26677, 11260, 13768, 15290, 5645,
    10965, 1403, 855, 27770,
    # Tier-1 Business / Enterprise Telecom Transit Carriers
    3561, 3356, 4323, 174, 2914, 6453, 1299, 3257, 2828,
}

# Org-name substrings never promoted into Rule 3's inline ASN blocklist
# (Note: intentionally excludes "akamai" so Linode AS63949 Akamai Connected Cloud stays blockable)
BAD_ORG_KEYWORDS: tuple[str, ...] = (
    "telecom", "telekom", "communications", "wireless", "mobile", "broadband",
    "cable", "university", "college", "school", "ministry", "government",
    "hospital", "bank", "nhs", "vodafone", "orange", "telefonica", "comcast",
    "verizon", "at&t", "charter", "rogers", "bell ", "telus", "shaw", "airtel",
    "mtn ", "jio", "ntt", "kddi", "softbank", "kt ", "telstra", "optus", "bt ",
    "virgin media", "sky ", "swisscom", "proximus", "kpn", "telia", "telenor",
    "free sas", "sfr", "bouygues", "tim ", "wind tre", "fastweb", "digi ",
    "rostelecom", "cloudflare", "amazon", "google", "microsoft", "apple",
    "meta", "facebook", "paypal", "salesforce", "netflix", "stripe", "github",
    "fastly", "proton", "telecentro", "uzbek", "baidu",
)

BOGON_CIDRS_V4 = [
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
    "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
    "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
    "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
]

BOGON_CIDRS_V6 = [
    "::/128", "::1/128", "::ffff:0:0/96", "64:ff9b::/96", "100::/64",
    "2001:db8::/32", "fc00::/7", "fe80::/10", "ff00::/8",
]

TIER_PRIORITY: dict[str, int] = {
    "T1:Global-Malicious": 4,
    "T2:VPN": 3,
    "T3:Abusive-Host": 2,
    "T3:Datacenter": 1,
    "T4:Active-Abuser": 0,
}


# ---------------------------------------------------------------------------
# Fast Integer-Interval Primitives
# ---------------------------------------------------------------------------

def ip4_int(s: str) -> int:
    return int.from_bytes(socket.inet_pton(socket.AF_INET, s), "big")


def ip6_int(s: str) -> int:
    return int.from_bytes(socket.inet_pton(socket.AF_INET6, s), "big")


def cidr_to_iv(s: str, ver: int) -> tuple[int, int]:
    if "/" in s:
        ip_s, p_s = s.split("/", 1)
        p = int(p_s)
    else:
        ip_s = s
        p = 32 if ver == 4 else 128
    bits = 32 if ver == 4 else 128
    if not (0 <= p <= bits):
        raise ValueError(f"Invalid prefix length in {s}")
    v = ip4_int(ip_s) if ver == 4 else ip6_int(ip_s)
    mask = ((1 << bits) - 1) ^ ((1 << (bits - p)) - 1) if p < bits else (1 << bits) - 1
    st = v & mask
    return (st, st + (1 << (bits - p)) - 1)


def merge_ivs(ivs: list[tuple[int, int]]) -> list[tuple[int, int]]:
    if not ivs:
        return []
    ivs.sort()
    out = [ivs[0]]
    for s, e in ivs[1:]:
        ps, pe = out[-1]
        if s <= pe + 1:
            if e > pe:
                out[-1] = (ps, e)
        else:
            out.append((s, e))
    return out


def subtract_ivs(a: list[tuple[int, int]], b: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """Return exact sorted disjoint intervals for set difference (a - b)."""
    if not a:
        return []
    if not b:
        return list(a)
    out: list[tuple[int, int]] = []
    j = 0
    nb = len(b)
    for s, e in a:
        while j < nb and b[j][1] < s:
            j += 1
        k = j
        cur = s
        while k < nb and b[k][0] <= e:
            bs, be = b[k]
            if bs > cur:
                out.append((cur, bs - 1))
            if be + 1 > cur:
                cur = be + 1
            if cur > e:
                break
            k += 1
        if cur <= e:
            out.append((cur, e))
    return out


def overlap_size(iv: tuple[int, int], sorted_ivs: list[tuple[int, int]], starts: list[int]) -> int:
    """Return total integer address overlap between iv and sorted disjoint sorted_ivs."""
    if not sorted_ivs:
        return 0
    s, e = iv
    idx = bisect.bisect_right(starts, s) - 1
    if idx < 0:
        idx = 0
    tot = 0
    n = len(sorted_ivs)
    while idx < n and sorted_ivs[idx][0] <= e:
        ms, me = sorted_ivs[idx]
        lo = s if s > ms else ms
        hi = e if e < me else me
        if lo <= hi:
            tot += hi - lo + 1
        idx += 1
    return tot


def count_points_in_iv(iv: tuple[int, int], sorted_pts: list[int]) -> int:
    if not sorted_pts:
        return 0
    lo = bisect.bisect_left(sorted_pts, iv[0])
    hi = bisect.bisect_right(sorted_pts, iv[1])
    return hi - lo


def lookup_asn(ip_val: int, asn_rows: list[tuple[int, int, int]], asn_starts: list[int]) -> int | None:
    if not asn_rows:
        return None
    idx = bisect.bisect_right(asn_starts, ip_val) - 1
    if idx >= 0 and asn_rows[idx][0] <= ip_val <= asn_rows[idx][1]:
        return asn_rows[idx][2]
    return None


def ivs_to_cidrs(ivs: list[tuple[int, int]], ver: int) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    cls = ipaddress.IPv4Address if ver == 4 else ipaddress.IPv6Address
    min_pfx = 8 if ver == 4 else 12
    out: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for s, e in ivs:
        for net in ipaddress.summarize_address_range(cls(s), cls(e)):
            if net.prefixlen < min_pfx:
                out.extend(net.subnets(new_prefix=min_pfx))
            else:
                out.append(net)
    return out


def format_cf_ip(net: ipaddress.IPv4Network | ipaddress.IPv6Network) -> str:
    if net.version == 4:
        return str(net.network_address) if net.prefixlen == 32 else net.with_prefixlen
    return net.network_address.compressed if net.prefixlen == 128 else f"{net.network_address.compressed}/{net.prefixlen}"


def sanitize_desc(text: str, max_len: int = 120) -> str:
    cleaned = text.encode("ascii", "ignore").decode("ascii")
    cleaned = cleaned.replace(",", " ").replace('"', " ").replace("\r", " ").replace("\n", " ")
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    if len(cleaned) > max_len:
        cleaned = cleaned[:max_len].rstrip()
    return cleaned or "Untrustworthy network"


# ---------------------------------------------------------------------------
# Concurrent Feed Fetching & Parsing
# ---------------------------------------------------------------------------

MAX_FEED_BYTES = 64 * 1024 * 1024  # 64 MiB per-feed safety ceiling
FEED_FETCH_RETRIES = 2


class _HttpsOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not str(newurl).lower().startswith("https://"):
            raise urllib.error.URLError(f"Refusing non-HTTPS redirect target: {newurl}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_HTTPS_OPENER = urllib.request.build_opener(_HttpsOnlyRedirectHandler())


def fetch_one(name: str, url: str, timeout: int = 25) -> tuple[str, str | None, str | None]:
    if not url.lower().startswith("https://"):
        return name, None, f"Refusing non-HTTPS feed URL: {url}"
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "Cloudflare-US-CA-Blocklist-Builder/2.0 (+https://developers.cloudflare.com)"},
    )
    last_err = "unknown error"
    for attempt in range(FEED_FETCH_RETRIES + 1):
        try:
            with _HTTPS_OPENER.open(req, timeout=timeout) as resp:
                chunks: list[bytes] = []
                total = 0
                while True:
                    chunk = resp.read(65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > MAX_FEED_BYTES:
                        raise ValueError(f"Feed '{name}' exceeded {MAX_FEED_BYTES} bytes limit")
                    chunks.append(chunk)
                return name, b"".join(chunks).decode("utf-8", "ignore"), None
        except ValueError as exc:
            return name, None, str(exc)
        except (urllib.error.URLError, http.client.HTTPException, TimeoutError, ConnectionError, OSError) as exc:
            last_err = str(exc)
            if attempt < FEED_FETCH_RETRIES:
                time.sleep(0.5 * (attempt + 1))
        except Exception as exc:
            return name, None, str(exc)
    return name, None, last_err


def fetch_all_feeds() -> tuple[dict[str, str], list[str]]:
    raw: dict[str, str] = {}
    warnings: list[str] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        futs = [pool.submit(fetch_one, name, url) for name, url in URLS.items()]
        for fut in concurrent.futures.as_completed(futs):
            name, data, err = fut.result()
            if data is not None:
                raw[name] = data
            else:
                if name in CORE_FEEDS:
                    raise RuntimeError(f"Core feed '{name}' failed to download ({URLS[name]}): {err}")
                warnings.append(f"Optional feed '{name}' skipped ({err})")
    return raw, warnings


def parse_netset_ivs(txt: str, ver: int, max_prefix: int | None = None) -> list[tuple[int, int]]:
    ivs: list[tuple[int, int]] = []
    for line in txt.splitlines():
        line = line.split("#", 1)[0].split(";", 1)[0].strip()
        if not line:
            continue
        if (ver == 6 and ":" not in line) or (ver == 4 and "." not in line):
            continue
        try:
            if "/" in line:
                p = int(line.split("/", 1)[1])
                if max_prefix is not None and p > max_prefix:
                    continue
            elif max_prefix is not None and max_prefix < (32 if ver == 4 else 128):
                continue
            ivs.append(cidr_to_iv(line, ver))
        except ValueError:
            continue
    return merge_ivs(ivs)


def parse_asn_txt(txt: str | None) -> set[int]:
    out: set[int] = set()
    if not txt:
        return out
    for line in txt.splitlines():
        tok = line.split("#", 1)[0].strip().upper()
        if tok.startswith("AS") and tok[2:].isdigit():
            out.add(int(tok[2:]))
        elif tok.isdigit():
            out.add(int(tok))
    return out


# ---------------------------------------------------------------------------
# Anti-Fragmentation Filtering
# ---------------------------------------------------------------------------

def filter_routed_ivs(
    raw_ivs: list[tuple[int, int]],
    safe_ivs: list[tuple[int, int]],
    safe_starts: list[int],
    bogon_ivs: list[tuple[int, int]],
    ver: int,
    geo_ivs: list[tuple[int, int]] | None = None,
    geo_starts: list[int] | None = None,
    max_sub_pfx: int | None = None,
) -> list[tuple[int, int]]:
    """
    Strip bogons, optionally keep intervals >= 50% inside geo_ivs without
    fragmenting against GeoLite2, and cleanly subtract safe_ivs only where overlapped.
    """
    clean_ivs = subtract_ivs(merge_ivs(raw_ivs), bogon_ivs)
    kept: list[tuple[int, int]] = []
    for iv in clean_ivs:
        sz = iv[1] - iv[0] + 1
        if geo_ivs is not None and geo_starts is not None:
            if overlap_size(iv, geo_ivs, geo_starts) * 2 < sz:
                continue
        sf_ov = overlap_size(iv, safe_ivs, safe_starts)
        if sf_ov == sz:
            continue
        if sf_ov == 0:
            kept.append(iv)
        else:
            rem = subtract_ivs([iv], safe_ivs)
            if max_sub_pfx is None:
                kept.extend(rem)
            else:
                for net in ivs_to_cidrs(rem, ver):
                    if net.prefixlen <= max_sub_pfx:
                        kept.append((int(net.network_address), int(net.broadcast_address)))
    return merge_ivs(kept)


def interval_to_cidrs_with_tag(
    ivs: list[tuple[int, int]],
    ver: int,
    tag: str,
) -> list[tuple[int, int, str]]:
    out: list[tuple[int, int, str]] = []
    for net in ivs_to_cidrs(ivs, ver):
        out.append((int(net.network_address), int(net.broadcast_address), tag))
    return out


# ---------------------------------------------------------------------------
# 5-Rule WAF Bundle Builder
# ---------------------------------------------------------------------------

_WF_COUNTRY_RE = re.compile(r"^[A-Z]{2}$")
_WF_HOST_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*$"
)
_WF_CTYPE_RE = re.compile(r"^[A-Za-z0-9!#$&^_.+-]+/[A-Za-z0-9!#$&^_.+-]+$")
_WF_LIST_NAME_RE = re.compile(r"^[a-z0-9_]{1,50}$")
RULE3_MAX_CHARS = 4096 - 150  # 3,946 chars (guarantees >= 150-char headroom below Cloudflare's 4,096 cap)


def _validate_wf_list_name(list_name: str) -> str:
    name = list_name.strip()
    if not _WF_LIST_NAME_RE.match(name):
        raise ValueError(
            f"Invalid Cloudflare list name: {list_name!r} (expected ^[a-z0-9_]{{1,50}}$)"
        )
    return name


def _validate_wf_path(path: str, label: str) -> str:
    p = path.strip()
    if not p.startswith("/") or any(
        ch in ('"', "\\", "{", "}") or ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in p
    ):
        raise ValueError(f"Invalid Wirefilter character in {label}: {path!r}")
    return p


def _validate_wf_country(code: str, zname: str) -> str:
    c = code.strip().upper()
    if not _WF_COUNTRY_RE.match(c):
        raise ValueError(f"Invalid ISO-2 country code for {zname}: {code!r}")
    return c


def _validate_wf_host(host: str, zname: str) -> str:
    h = host.strip().lower()
    if not h or len(h) > 253 or not _WF_HOST_RE.match(h):
        raise ValueError(f"Invalid hostname in WAF config for {zname}: {host!r}")
    return h


def _validate_wf_content_type(ctype: str, zname: str) -> str:
    c = ctype.strip().lower()
    if not _WF_CTYPE_RE.match(c):
        raise ValueError(f"Invalid content-type in endpoint_exceptions for {zname}: {ctype!r}")
    return c


def _build_endpoint_r1_clauses(zname: str, endpoint_exceptions: list[dict] | None) -> list[str]:
    clauses: list[str] = []
    for item in endpoint_exceptions or []:
        rules = item.get("rules")
        if rules is not None and 1 not in rules:
            continue
        host = _validate_wf_host(str(item["host"]), zname)
        method_parts: list[str] = []

        post_paths = [
            _validate_wf_path(str(p), f"endpoint_exceptions.post_paths for {zname}")
            for p in (item.get("post_paths") or [])
        ]
        if post_paths:
            if len(post_paths) == 1:
                path_expr = f'http.request.uri.path eq "{post_paths[0]}"'
            else:
                path_expr = "http.request.uri.path in {" + " ".join(f'"{p}"' for p in post_paths) + "}"
            ctypes = [
                _validate_wf_content_type(str(ct), zname)
                for ct in (item.get("post_content_types") or [])
            ]
            if ctypes:
                ct_parts = [
                    f'any(http.request.headers["content-type"][*] contains "{ct}")'
                    for ct in ctypes
                ]
                ct_expr = ct_parts[0] if len(ct_parts) == 1 else f"({' or '.join(ct_parts)})"
                method_parts.append(f'(http.request.method eq "POST" and {path_expr} and {ct_expr})')
            else:
                method_parts.append(f'(http.request.method eq "POST" and {path_expr})')

        any_ct_post_paths = [
            _validate_wf_path(str(p), f"endpoint_exceptions.any_ct_post_paths for {zname}")
            for p in (item.get("any_ct_post_paths") or [])
        ]
        if any_ct_post_paths:
            if len(any_ct_post_paths) == 1:
                ap_expr = f'http.request.uri.path eq "{any_ct_post_paths[0]}"'
            else:
                ap_expr = "http.request.uri.path in {" + " ".join(f'"{p}"' for p in any_ct_post_paths) + "}"
            method_parts.append(f'(http.request.method eq "POST" and {ap_expr})')

        delete_paths = [
            _validate_wf_path(str(p), f"endpoint_exceptions.delete_paths for {zname}")
            for p in (item.get("delete_paths") or [])
        ]
        if delete_paths:
            if len(delete_paths) == 1:
                dp_expr = f'http.request.uri.path eq "{delete_paths[0]}"'
            else:
                dp_expr = "http.request.uri.path in {" + " ".join(f'"{p}"' for p in delete_paths) + "}"
            method_parts.append(f'(http.request.method eq "DELETE" and {dp_expr})')

        patch_prefixes = [
            _validate_wf_path(str(p), f"endpoint_exceptions.patch_prefixes for {zname}")
            for p in (item.get("patch_prefixes") or [])
        ]
        for pfx in patch_prefixes:
            method_parts.append(
                f'(http.request.method eq "PATCH" and starts_with(http.request.uri.path, "{pfx}"))'
            )

        if item.get("allow_options"):
            method_parts.append('http.request.method eq "OPTIONS"')

        raw_methods = item.get("allow_methods") or []
        if raw_methods:
            valid_methods = {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}
            methods: list[str] = []
            for m in raw_methods:
                ms = str(m).strip().upper()
                if ms not in valid_methods:
                    raise ValueError(f"Invalid HTTP method in endpoint_exceptions.allow_methods for {zname}: {m!r}")
                if ms not in methods:
                    methods.append(ms)
            if len(methods) == 1:
                method_parts.append(f'http.request.method eq "{methods[0]}"')
            else:
                method_parts.append("http.request.method in {" + " ".join(f'"{m}"' for m in methods) + "}")

        if not method_parts:
            continue
        inner = method_parts[0] if len(method_parts) == 1 else f"({' or '.join(method_parts)})"
        clauses.append(f'(http.host eq "{host}" and {inner})')
    return clauses


def _build_endpoint_r1_path_lock_clauses(zname: str, endpoint_exceptions: list[dict] | None) -> list[str]:
    """Emit Rule 1 block clauses for hosts restricted strictly to an allowlist of exact paths."""
    clauses: list[str] = []
    for item in endpoint_exceptions or []:
        rules = item.get("rules")
        if rules is not None and 1 not in rules:
            continue
        allowed = [
            _validate_wf_path(str(p), f"endpoint_exceptions.allowed_paths_only for {zname}")
            for p in (item.get("allowed_paths_only") or [])
        ]
        if not allowed:
            continue
        host = _validate_wf_host(str(item["host"]), zname)
        if len(allowed) == 1:
            path_expr = f'http.request.uri.path ne "{allowed[0]}"'
        else:
            path_expr = "not http.request.uri.path in {" + " ".join(f'"{p}"' for p in allowed) + "}"
        clauses.append(f'(http.host eq "{host}" and {path_expr})')
    return clauses


def _build_endpoint_rule_guard(zname: str, endpoint_exceptions: list[dict] | None, rule_num: int) -> str:
    parts: list[str] = []
    for item in endpoint_exceptions or []:
        rules = item.get("rules")
        if rules is not None and rule_num not in rules:
            continue
        paths = [
            _validate_wf_path(str(p), f"endpoint_exceptions.paths for {zname}")
            for p in (item.get("paths") or [])
        ]
        if not paths:
            continue
        host = _validate_wf_host(str(item["host"]), zname)
        if len(paths) == 1:
            path_expr = f'http.request.uri.path eq "{paths[0]}"'
        else:
            path_expr = "http.request.uri.path in {" + " ".join(f'"{p}"' for p in paths) + "}"
        parts.append(f' and not (http.host eq "{host}" and {path_expr})')
    return "".join(parts)


def _copy_extra_rules(zname: str, extra_rules: list[dict] | None) -> list[dict]:
    copied: list[dict] = []
    for idx, raw_rule in enumerate(extra_rules or [], 1):
        if not isinstance(raw_rule, dict):
            raise ValueError(f"extra_rules[{idx}] for {zname} must be an object")
        for req_key in ("description", "expression", "action"):
            if not raw_rule.get(req_key):
                raise ValueError(f"extra_rules[{idx}] for {zname} missing required field {req_key!r}")
        rule: dict = {
            "description": str(raw_rule["description"]),
            "expression": str(raw_rule["expression"]),
            "action": str(raw_rule["action"]),
            "enabled": bool(raw_rule.get("enabled", True)),
        }
        if raw_rule.get("action_parameters") is not None:
            rule["action_parameters"] = dict(raw_rule["action_parameters"])
        if raw_rule.get("ref"):
            rule["ref"] = str(raw_rule["ref"])
        copied.append(rule)
    return copied


def trim_rule3_asns(
    asndrop_allowed: set[int],
    selected_hosting: list[int],
    zone_waf_configs: dict[str, dict] | None = None,
    max_chars: int = RULE3_MAX_CHARS,
) -> tuple[list[int], list[int]]:
    """Trim selected_hosting ASNs so the longest composed Rule 3 across default and all configured zones stays <= max_chars."""
    hosting = list(selected_hosting)
    while True:
        waf_blocked_asns = sorted(asndrop_allowed | set(hosting))
        bundle = build_waf_rules_bundle(
            waf_blocked_asns=waf_blocked_asns,
            list_name="us_ca_untrustworthy",
            generated_utc="1970-01-01 00:00:00 UTC",
            asndrop_count=len(asndrop_allowed),
            hosting_count=len(hosting),
            zone_waf_configs=zone_waf_configs,
            _enforce_limit=False,
        )
        max_r3_len = max(
            len(rules[2]["expression"])
            for rules in bundle["zones"].values()
            if len(rules) >= 3
        )
        if max_r3_len <= max_chars or not hosting:
            return waf_blocked_asns, hosting
        hosting.pop()


def build_waf_rules_bundle(
    waf_blocked_asns: list[int],
    list_name: str,
    generated_utc: str,
    asndrop_count: int,
    hosting_count: int,
    zone_extra_prefixes: dict[str, list[str]] | None = None,
    zone_waf_configs: dict[str, dict] | None = None,
    _enforce_limit: bool = True,
) -> dict:
    list_name = _validate_wf_list_name(list_name)
    asns_expr = " ".join(str(a) for a in sorted(waf_blocked_asns))
    default_discovery_paths = [
        "/robots.txt",
        "/llms.txt",
        "/llms-full.txt",
        "/.well-known/security.txt",
        "/sitemap.xml",
        "/sitemap-hub.xml",
    ]

    def build_r1(
        zname: str,
        extra_prefixes: list[str] | None = None,
        allow_zaraz_post: bool = True,
        allow_post_paths: list[str] | None = None,
        endpoint_exceptions: list[dict] | None = None,
        compact_method_exempt_hosts: list[str] | None = None,
    ) -> str:
        post_clauses: list[str] = []
        if allow_zaraz_post:
            post_clauses.append('starts_with(http.request.uri.path, "/cdn-cgi/zaraz/")')
        post_clauses.append('http.request.uri.path eq "/cdn-cgi/rum"')
        for p in allow_post_paths or []:
            vp = _validate_wf_path(p, f"allow_post_paths for {zname}")
            post_clauses.append(f'http.request.uri.path eq "{vp}"')
        post_expr = (
            post_clauses[0] if len(post_clauses) == 1 else f"({' or '.join(post_clauses)})"
        )
        method_guard = ""
        if compact_method_exempt_hosts:
            valid_hosts = [_validate_wf_host(h, zname) for h in compact_method_exempt_hosts if h and h.strip()]
            if len(valid_hosts) == 1:
                method_guard = f' and http.host ne "{valid_hosts[0]}"'
            elif valid_hosts:
                hosts_expr = " ".join(f'"{h}"' for h in sorted(dict.fromkeys(valid_hosts)))
                method_guard = f" and not http.host in {{{hosts_expr}}}"
        ep_r1_clauses = _build_endpoint_r1_clauses(zname, endpoint_exceptions)
        ep_r1_suffix = "".join(f" and not {c}" for c in ep_r1_clauses)
        r1 = (
            '((not http.request.method in {"GET" "HEAD"} '
            f'and not (http.request.method eq "POST" and {post_expr}){method_guard}{ep_r1_suffix}) '
            'or (starts_with(http.host, "mta-sts.") and http.request.uri.path ne "/.well-known/mta-sts.txt") '
            'or lower(http.request.uri.path) in {"/agents.md" "/readme.md" "/.gitignore" "/.gitattributes" "/_headers" "/_redirects" "/.env" "/.ds_store" "/wp-login.php" "/xmlrpc.php"} '
            'or lower(http.request.uri.path) contains "/.git/" '
            'or starts_with(lower(http.request.uri.path), "/.github/") '
            'or starts_with(lower(http.request.uri.path), "/.wrangler/") '
            'or lower(http.request.uri.path) contains "/.ds_store" '
            'or lower(http.request.uri.path) contains "/.env." '
            'or lower(http.request.uri.path) contains "/wp-admin" '
            'or lower(http.request.uri.path) contains "/wp-content" '
            'or lower(http.request.uri.path) contains "/wp-includes" '
            'or lower(http.request.uri.path) contains "/wp-json" '
            'or lower(http.request.uri.path) contains "wlwmanifest.xml" '
            'or starts_with(lower(http.request.uri.path), "/phpmyadmin") '
            'or starts_with(lower(http.request.uri.path), "/cgi-bin/") '
            'or starts_with(lower(http.request.uri.path), "/vendor/phpunit") '
            'or starts_with(lower(http.request.uri.path), "/actuator") '
            'or http.request.uri.path.extension in {"php" "asp" "aspx" "jsp" "sql" "bak"} '
            'or ends_with(lower(http.request.uri.path), ".env") '
            'or lower(http.request.uri.path) contains ".." '
            'or lower(http.request.uri.path) contains "%2e%2e" '
            'or lower(http.request.uri.query) contains "../" '
            'or lower(http.request.uri.query) contains "%2e%2e" '
            'or lower(http.request.uri.query) contains "<script" '
            'or lower(http.request.uri.query) contains "%3cscript" '
            'or lower(http.request.uri.query) contains "union+select" '
            'or lower(http.request.uri.query) contains "union%20select" '
            'or lower(http.request.uri.query) contains "union/*" '
            'or lower(http.user_agent) contains "sqlmap" '
            'or lower(http.user_agent) contains "nikto" '
            'or lower(http.user_agent) contains "nmap" '
            'or lower(http.user_agent) contains "masscan" '
            'or lower(http.user_agent) contains "zgrab" '
            'or lower(http.user_agent) contains "nuclei" '
            'or lower(http.user_agent) contains "acunetix" '
            'or lower(http.user_agent) contains "gobuster" '
            'or lower(http.user_agent) contains "dirbuster" '
            'or lower(http.user_agent) contains "ffuf" '
            'or lower(http.user_agent) contains "wpscan" '
            'or lower(http.user_agent) contains "l9scan" '
            'or starts_with(lower(http.user_agent), "http://") '
            'or starts_with(lower(http.user_agent), "https://")'
        )
        cleaned = [p.strip().lower() for p in (extra_prefixes or []) if p and p.strip()]
        tail_clauses: list[str] = []
        if cleaned:
            for p in cleaned:
                _validate_wf_path(p, f"WAF extra prefix for {zname}")
            tail_clauses.extend(f'or starts_with(lower(http.request.uri.path), "{p}")' for p in cleaned)
        for lock_clause in _build_endpoint_r1_path_lock_clauses(zname, endpoint_exceptions):
            tail_clauses.append(f"or {lock_clause}")
        if tail_clauses:
            return f"{r1} {' '.join(tail_clauses)})"
        return f"{r1})"

    def build_exempt_clause(zname: str, extra_exempt_paths: list[str] | None = None) -> str:
        paths = list(default_discovery_paths)
        for p in extra_exempt_paths or []:
            vp = _validate_wf_path(p, f"exempt_paths for {zname}")
            if vp not in paths:
                paths.append(vp)
        paths_expr = " ".join(f'"{p}"' for p in paths)
        return f"not http.request.uri.path in {{{paths_expr}}}"

    def build_host_guard(zname: str, skip_hosts: list[str] | None = None) -> str:
        hosts = [_validate_wf_host(h, zname) for h in (skip_hosts or []) if h and h.strip()]
        if not hosts:
            return ""
        if len(hosts) == 1:
            return f' and http.host ne "{hosts[0]}"'
        hosts_expr = " ".join(f'"{h}"' for h in hosts)
        return f" and not http.host in {{{hosts_expr}}}"

    def build_zone_rules(zname: str, extra_prefixes: list[str] | None, wcfg: dict | None) -> list[dict]:
        cfg = wcfg or {}
        profile = str(cfg.get("profile") or "strict").strip().lower()
        if profile not in ("strict", "open_source"):
            raise ValueError(f"Unsupported WAF profile for {zname}: {profile!r} (expected 'strict' or 'open_source')")

        allow_zaraz_post = bool(cfg.get("allow_zaraz_post", True))
        allow_post_paths = list(cfg.get("allow_post_paths") or [])
        endpoint_exceptions = list(cfg.get("endpoint_exceptions") or [])
        compact_method_exempt_hosts = list(cfg.get("compact_method_exempt_hosts") or [])
        extra_rules = _copy_extra_rules(zname, list(cfg.get("extra_rules") or []))
        r1_expr = build_r1(
            zname,
            extra_prefixes,
            allow_zaraz_post=allow_zaraz_post,
            allow_post_paths=allow_post_paths,
            endpoint_exceptions=endpoint_exceptions,
            compact_method_exempt_hosts=compact_method_exempt_hosts,
        )
        exempt_clause = build_exempt_clause(zname, list(cfg.get("exempt_paths") or []))
        skip_hosts_list = list(cfg.get("skip_hosts") or [])
        enforce_r2_set = {
            _validate_wf_host(h, zname)
            for h in (cfg.get("enforce_rule2_hosts") or [])
            if h and h.strip()
        }
        r2_skip_hosts = [
            h for h in skip_hosts_list
            if h and h.strip() and _validate_wf_host(h, zname) not in enforce_r2_set
        ]
        host_guard_r2 = build_host_guard(zname, r2_skip_hosts)
        host_guard = build_host_guard(zname, skip_hosts_list)
        ep_r2 = _build_endpoint_rule_guard(zname, endpoint_exceptions, 2)
        ep_r3 = _build_endpoint_rule_guard(zname, endpoint_exceptions, 3)
        ep_r4 = _build_endpoint_rule_guard(zname, endpoint_exceptions, 4)
        ep_r5 = _build_endpoint_rule_guard(zname, endpoint_exceptions, 5)

        if profile == "open_source":
            r2_expr = (
                f'((ip.src.continent eq "T1" or ip.src.country eq "XX" '
                f'or ip.src in ${list_name}) and {exempt_clause}{host_guard_r2}{ep_r2} and not cf.client.bot)'
            )
            r3_expr = f"(ip.src.asnum in {{{asns_expr}}} and {exempt_clause}{host_guard}{ep_r3} and not cf.client.bot)"
            r4_expr = (
                '((http.user_agent eq "" or http.request.version eq "HTTP/1.0" '
                'or lower(http.user_agent) contains "python-requests" '
                'or lower(http.user_agent) contains "python-urllib" '
                'or lower(http.user_agent) contains "aiohttp" '
                'or lower(http.user_agent) contains "httpx" '
                'or lower(http.user_agent) contains "go-http-client" '
                'or lower(http.user_agent) contains "scrapy" '
                'or lower(http.user_agent) contains "headlesschrome" '
                'or lower(http.user_agent) contains "phantomjs" '
                'or lower(http.user_agent) contains "libwww-perl") '
                f"and {exempt_clause}{host_guard}{ep_r4} and not cf.client.bot)"
            )
            rules_out = [
                {
                    "description": "Block Invalid Methods, Repo Metadata, Exploit Probes & Attack Tools",
                    "expression": r1_expr,
                    "action": "block",
                    "enabled": True,
                },
                {
                    "description": "Challenge Tor, Unknown Geo & IP Threat List (Global Open-Source Access)",
                    "expression": r2_expr,
                    "action": "managed_challenge",
                    "enabled": True,
                },
                {
                    "description": "Challenge High-Abuse Hosting, VPS, VPN & Scanner ASNs",
                    "expression": r3_expr,
                    "action": "managed_challenge",
                    "enabled": True,
                },
                {
                    "description": "Challenge Suspicious Clients (Empty UA, HTTP/1.0 & Scripted Scrapers)",
                    "expression": r4_expr,
                    "action": "managed_challenge",
                    "enabled": True,
                },
            ] + extra_rules
            return rules_out

        allowed_list = [
            _validate_wf_country(c, zname)
            for c in (cfg.get("allowed_countries") or ALLOWED_COUNTRIES)
        ]
        countries_expr = " ".join(f'"{c}"' for c in allowed_list)
        r2_expr = (
            f'((ip.src.continent eq "T1" or ip.src.country eq "XX" '
            f'or not ip.src.country in {{{countries_expr}}} '
            f'or ip.src in ${list_name}) and {exempt_clause}{host_guard_r2}{ep_r2} and not cf.client.bot)'
        )
        r3_expr = f"(ip.src.asnum in {{{asns_expr}}} and {exempt_clause}{host_guard}{ep_r3} and not cf.client.bot)"

        chal_countries = cfg.get("challenge_countries")
        if chal_countries:
            c_list = [_validate_wf_country(c, zname) for c in chal_countries]
            if len(c_list) == 1:
                r4_expr = f'(ip.src.country eq "{c_list[0]}" and {exempt_clause}{host_guard}{ep_r4} and not cf.client.bot)'
                r4_desc = f"Challenge {c_list[0]} Traffic"
            else:
                c_expr = " ".join(f'"{c}"' for c in c_list)
                r4_expr = f"(ip.src.country in {{{c_expr}}} and {exempt_clause}{host_guard}{ep_r4} and not cf.client.bot)"
                r4_desc = f"Challenge {'/'.join(c_list)} Traffic"
        else:
            r4_expr = f'(not ip.src.country in {{"CA" "US"}} and {exempt_clause}{host_guard}{ep_r4} and not cf.client.bot)'
            r4_desc = "Challenge Allied Non-CA/US Traffic"

        curl_clause = 'or lower(http.user_agent) contains "curl/" ' if cfg.get("challenge_curl") else ""
        r5_expr = (
            '((http.user_agent eq "" or http.request.version eq "HTTP/1.0" '
            f"{curl_clause}"
            'or lower(http.user_agent) contains "python-requests" '
            'or lower(http.user_agent) contains "python-urllib" '
            'or lower(http.user_agent) contains "aiohttp" '
            'or lower(http.user_agent) contains "httpx" '
            'or lower(http.user_agent) contains "go-http-client" '
            'or lower(http.user_agent) contains "scrapy" '
            'or lower(http.user_agent) contains "headlesschrome" '
            'or lower(http.user_agent) contains "phantomjs" '
            'or lower(http.user_agent) contains "libwww-perl" '
            'or lower(http.user_agent) contains "wget/") '
            f"and {exempt_clause}{host_guard}{ep_r5} and not cf.client.bot)"
        )
        r5_desc = (
            "Challenge Suspicious Clients (Empty UA, HTTP/1.0, curl & Scripted Scrapers)"
            if cfg.get("challenge_curl")
            else "Challenge Suspicious CA/US Clients (Empty UA, HTTP/1.0 & Scripted Scrapers)"
        )
        return [
            {
                "description": "Block Invalid Methods, Repo Metadata, Exploit Probes & Attack Tools",
                "expression": r1_expr,
                "action": "block",
                "enabled": True,
            },
            {
                "description": "Block Non-Allowed Countries, Tor, Unknown Geo & IP Threat List",
                "expression": r2_expr,
                "action": "block",
                "enabled": True,
            },
            {
                "description": "Block Global High-Abuse Hosting, VPS, VPN & Scanner ASNs",
                "expression": r3_expr,
                "action": "block",
                "enabled": True,
            },
            {
                "description": r4_desc,
                "expression": r4_expr,
                "action": "managed_challenge",
                "enabled": True,
            },
            {
                "description": r5_desc,
                "expression": r5_expr,
                "action": "managed_challenge",
                "enabled": True,
            },
        ] + extra_rules

    zones: dict[str, list[dict]] = {
        "default": build_zone_rules("default", None, None),
    }
    all_zone_names = sorted(set(zone_extra_prefixes or {}) | set(zone_waf_configs or {}))
    for zname in all_zone_names:
        zones[zname] = build_zone_rules(
            zname,
            (zone_extra_prefixes or {}).get(zname),
            (zone_waf_configs or {}).get(zname),
        )

    if _enforce_limit:
        for zname, rules in zones.items():
            if len(rules) > 5:
                raise ValueError(f"{zname} generated {len(rules)} custom WAF rules; Cloudflare Free-plan limit is <= 5")
            for i, rule in enumerate(rules, 1):
                elen = len(rule["expression"])
                if elen >= 4096:
                    # Explicit check (not assert) so it still runs under `python -O`.
                    raise ValueError(f"{zname} rule {i} expression is {elen} chars; Cloudflare's limit is < 4096")

    return {
        "generated_utc": generated_utc,
        "list_name": list_name,
        "allowed_countries": list(ALLOWED_COUNTRIES),
        "rule3_asn_count": len(waf_blocked_asns),
        "rule3_asndrop_count": asndrop_count,
        "rule3_hosting_vpn_count": hosting_count,
        "rule3_asns": sorted(waf_blocked_asns),
        "expression_lengths": {
            zname: [len(r["expression"]) for r in rules] for zname, rules in zones.items()
        },
        "zones": zones,
    }


# ---------------------------------------------------------------------------
# Main Build Pipeline
# ---------------------------------------------------------------------------

def build_blocklist(
    out_dir: Path,
    max_items: int = 9500,
    ipv6_tier3_cap: int = 1000,
    topup_reserve: int = 1200,
    list_name: str = "us_ca_untrustworthy",
    zone_extra_prefixes: dict[str, list[str]] | None = None,
    zone_waf_configs: dict[str, dict] | None = None,
    quiet: bool = False,
) -> dict[str, object]:
    if not (1 <= max_items < 10000):
        raise ValueError(f"--max-items must be in 1..9999 (Cloudflare non-Enterprise quota), got {max_items}")
    list_name = _validate_wf_list_name(list_name)

    t0 = time.time()
    out_dir.mkdir(parents=True, exist_ok=True)
    if not quiet:
        print("[1/6] Downloading live threat feeds, GeoIP, and cloud safe-lists...")
    raw, warnings = fetch_all_feeds()

    bogons4 = merge_ivs([cidr_to_iv(c, 4) for c in BOGON_CIDRS_V4])
    bogons6 = merge_ivs([cidr_to_iv(c, 6) for c in BOGON_CIDRS_V6])
    bog4_starts = [b[0] for b in bogons4]

    # 1. Parse Country GeoIP (US, CA, and Allowed 27 Countries) & ASN tables
    if not quiet:
        print("[2/6] Parsing GeoLite2 Country (US, CA, 27 Allied) & ASN tables...")
    us4_raw, ca4_raw, allowed4_raw = [], [], []
    for line in raw["geo_cc_v4"].splitlines():
        p = line.split(",")
        if len(p) >= 3:
            cc = p[2].strip().upper()
            try:
                if cc == "US":
                    iv = (ip4_int(p[0].strip()), ip4_int(p[1].strip()))
                    us4_raw.append(iv)
                    allowed4_raw.append(iv)
                elif cc == "CA":
                    iv = (ip4_int(p[0].strip()), ip4_int(p[1].strip()))
                    ca4_raw.append(iv)
                    allowed4_raw.append(iv)
                elif cc in ALLOWED_COUNTRY_SET:
                    allowed4_raw.append((ip4_int(p[0].strip()), ip4_int(p[1].strip())))
            except (ValueError, OSError):
                continue

    us6_raw, ca6_raw = [], []
    for line in raw["geo_cc_v6"].splitlines():
        p = line.split(",")
        if len(p) >= 3:
            cc = p[2].strip().upper()
            try:
                if cc == "US":
                    us6_raw.append((ip6_int(p[0].strip()), ip6_int(p[1].strip())))
                elif cc == "CA":
                    ca6_raw.append((ip6_int(p[0].strip()), ip6_int(p[1].strip())))
            except (ValueError, OSError):
                continue

    if not us4_raw or not ca4_raw:
        raise RuntimeError("Parsed empty US/CA IPv4 GeoIP ranges from geo_cc_v4 feed")

    us4 = subtract_ivs(merge_ivs(us4_raw), bogons4)
    ca4 = subtract_ivs(merge_ivs(ca4_raw), bogons4)
    usca4 = merge_ivs(us4 + ca4)
    allowed4 = subtract_ivs(merge_ivs(allowed4_raw), bogons4)
    us4s, ca4s, usca4s, allowed4s = (
        [x[0] for x in us4],
        [x[0] for x in ca4],
        [x[0] for x in usca4],
        [x[0] for x in allowed4],
    )

    us6 = subtract_ivs(merge_ivs(us6_raw), bogons6)
    ca6 = subtract_ivs(merge_ivs(ca6_raw), bogons6)
    usca6 = merge_ivs(us6 + ca6)
    us6s, ca6s, usca6s = [x[0] for x in us6], [x[0] for x in ca6], [x[0] for x in usca6]

    asn4_rows: list[tuple[int, int, int]] = []
    asn6_rows: list[tuple[int, int, int]] = []
    asn4_by_num: dict[int, list[tuple[int, int]]] = collections.defaultdict(list)
    asn6_by_num: dict[int, list[tuple[int, int]]] = collections.defaultdict(list)
    asn_v4_total: collections.Counter[int] = collections.Counter()
    asn_name: dict[int, str] = {}

    for line in raw["geo_asn_v4"].splitlines():
        p = line.split(",", 3)
        if len(p) >= 4:
            try:
                a = int(p[2].strip())
                s, e = ip4_int(p[0].strip()), ip4_int(p[1].strip())
            except (ValueError, OSError):
                continue
            asn_name[a] = p[3].strip('"')
            asn4_rows.append((s, e, a))
            asn4_by_num[a].append((s, e))
            asn_v4_total[a] += (e - s + 1)
    asn4_rows.sort()
    asn4_starts = [x[0] for x in asn4_rows]

    for line in raw["geo_asn_v6"].splitlines():
        p = line.split(",", 3)
        if len(p) >= 4:
            try:
                a = int(p[2].strip())
                s, e = ip6_int(p[0].strip()), ip6_int(p[1].strip())
            except (ValueError, OSError):
                continue
            asn_name.setdefault(a, p[3].strip('"'))
            asn6_rows.append((s, e, a))
            asn6_by_num[a].append((s, e))
    asn6_rows.sort()
    asn6_starts = [x[0] for x in asn6_rows]

    # 2. Build Safe-Lists
    if not quiet:
        print("[3/6] Building cloud/webhook safe-lists and residential/transit guards...")
    cloud4_raw: list[tuple[int, int]] = []
    cloud6_raw: list[tuple[int, int]] = []
    for a in CLOUD_SAFE_ASNS:
        cloud4_raw.extend(asn4_by_num.get(a, []))
        cloud6_raw.extend(asn6_by_num.get(a, []))

    if "safe_aws" in raw:
        aws = json.loads(raw["safe_aws"])
        for p in aws.get("prefixes", []):
            cloud4_raw.append(cidr_to_iv(p["ip_prefix"], 4))
        for p in aws.get("ipv6_prefixes", []):
            cloud6_raw.append(cidr_to_iv(p["ipv6_prefix"], 6))

    for k in ("safe_gcp", "safe_goog", "safe_bingbot"):
        if k in raw:
            for p in json.loads(raw[k]).get("prefixes", []):
                if "ipv4Prefix" in p:
                    cloud4_raw.append(cidr_to_iv(p["ipv4Prefix"], 4))
                if "ipv6Prefix" in p:
                    cloud6_raw.append(cidr_to_iv(p["ipv6Prefix"], 6))

    if "safe_cf_v4" in raw:
        for l in raw["safe_cf_v4"].splitlines():
            if l.strip():
                cloud4_raw.append(cidr_to_iv(l.strip(), 4))
    if "safe_cf_v6" in raw:
        for l in raw["safe_cf_v6"].splitlines():
            if l.strip():
                cloud6_raw.append(cidr_to_iv(l.strip(), 6))

    if "safe_stripe" in raw:
        for l in raw["safe_stripe"].splitlines():
            l = l.strip()
            if l and not l.startswith("#"):
                (cloud6_raw if ":" in l else cloud4_raw).append(cidr_to_iv(l, 6 if ":" in l else 4))

    if "safe_fastly" in raw:
        f = json.loads(raw["safe_fastly"])
        for p in f.get("addresses", []):
            cloud4_raw.append(cidr_to_iv(p, 4))
        for p in f.get("ipv6_addresses", []):
            cloud6_raw.append(cidr_to_iv(p, 6))

    if "safe_github" in raw:
        gh = json.loads(raw["safe_github"])
        for k in ("hooks", "web", "api", "git", "packages", "pages", "actions", "dependabot"):
            for p in gh.get(k, []):
                (cloud6_raw if ":" in p else cloud4_raw).append(cidr_to_iv(p, 6 if ":" in p else 4))

    cloud4 = merge_ivs(cloud4_raw)
    cloud6 = merge_ivs(cloud6_raw)
    cloud4s, cloud6s = [x[0] for x in cloud4], [x[0] for x in cloud6]

    isp4_raw: list[tuple[int, int]] = []
    isp6_raw: list[tuple[int, int]] = []
    for a in ISP_TRANSIT_SAFE_ASNS:
        isp4_raw.extend(asn4_by_num.get(a, []))
        isp6_raw.extend(asn6_by_num.get(a, []))
    isp4 = merge_ivs(isp4_raw)
    isp6 = merge_ivs(isp6_raw)

    all_safe_asns = CLOUD_SAFE_ASNS | ISP_TRANSIT_SAFE_ASNS

    # 3. Parse Live Abuse Telemetry (used for both Rule 3 ASN selection and Tier 3/4 IP scoring)
    if not quiet:
        print("[4/6] Selecting Rule 3 inline WAF ASNs & scoring live abuse telemetry...")

    ip_feeds: dict[int, int] = collections.defaultdict(int)
    ipsum_scores: dict[int, int] = {}
    abuse_14d_ips: set[int] = set()
    abuse_7d_ips: set[int] = set()
    fhl2_single_ips: set[int] = set()
    cins_ips: set[int] = set()
    allowed_asn_score: collections.Counter[int] = collections.Counter()

    for line in raw["ipsum"].splitlines():
        if not line or line.startswith("#"):
            continue
        p = line.split()
        if len(p) >= 2 and p[1].isdigit():
            sc = int(p[1])
            if sc >= 3:
                try:
                    v = ip4_int(p[0])
                    iv = (v, v)
                    if overlap_size(iv, cloud4, cloud4s) == 0 and overlap_size(iv, bogons4, bog4_starts) == 0:
                        if overlap_size(iv, allowed4, allowed4s) > 0:
                            a = lookup_asn(v, asn4_rows, asn4_starts)
                            if a and a not in all_safe_asns:
                                allowed_asn_score[a] += sc
                        if overlap_size(iv, usca4, usca4s) > 0:
                            ipsum_scores[v] = sc
                            ip_feeds[v] |= 1
                except OSError:
                    pass

    for line in raw["abuseipdb_14d"].splitlines():
        if not line or line.startswith("#"):
            continue
        ip_s = line.split()[0]
        try:
            v = ip4_int(ip_s)
            iv = (v, v)
            if overlap_size(iv, cloud4, cloud4s) == 0 and overlap_size(iv, bogons4, bog4_starts) == 0:
                if overlap_size(iv, allowed4, allowed4s) > 0:
                    a = lookup_asn(v, asn4_rows, asn4_starts)
                    if a and a not in all_safe_asns:
                        allowed_asn_score[a] += 1
                if overlap_size(iv, usca4, usca4s) > 0:
                    abuse_14d_ips.add(v)
                    ip_feeds[v] |= 2
        except OSError:
            pass

    if "abuseipdb_7d" in raw:
        for line in raw["abuseipdb_7d"].splitlines():
            if not line or line.startswith("#"):
                continue
            ip_s = line.split()[0]
            try:
                v = ip4_int(ip_s)
                iv = (v, v)
                if (
                    overlap_size(iv, usca4, usca4s) > 0
                    and overlap_size(iv, cloud4, cloud4s) == 0
                    and overlap_size(iv, bogons4, bog4_starts) == 0
                ):
                    abuse_7d_ips.add(v)
                    ip_feeds[v] |= 4
            except OSError:
                pass

    fhl2_extra_nets_v4: list[tuple[int, int]] = []
    if "firehol_l2" in raw:
        for line in raw["firehol_l2"].splitlines():
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            try:
                if "/" in line and int(line.split("/", 1)[1]) < 32:
                    fhl2_extra_nets_v4.append(cidr_to_iv(line, 4))
                else:
                    v = ip4_int(line.split("/", 1)[0])
                    iv = (v, v)
                    if (
                        overlap_size(iv, usca4, usca4s) > 0
                        and overlap_size(iv, cloud4, cloud4s) == 0
                        and overlap_size(iv, bogons4, bog4_starts) == 0
                    ):
                        fhl2_single_ips.add(v)
                        ip_feeds[v] |= 8
            except (ValueError, OSError):
                pass

    if "cins" in raw:
        for line in raw["cins"].splitlines():
            line = line.split("#", 1)[0].strip()
            if not line or "/" in line:
                continue
            try:
                v = ip4_int(line)
                iv = (v, v)
                if (
                    overlap_size(iv, usca4, usca4s) > 0
                    and overlap_size(iv, cloud4, cloud4s) == 0
                    and overlap_size(iv, bogons4, bog4_starts) == 0
                ):
                    cins_ips.add(v)
                    ip_feeds[v] |= 16
            except OSError:
                pass

    # Build Rule 3 Inline WAF ASN Set (Spamhaus ASN-DROP in 27 allowed countries + Top 250 clean hosting/VPN/scanner ASNs)
    asndrop_allowed: set[int] = set()
    for line in raw["spamhaus_asndrop"].splitlines():
        if not line.strip():
            continue
        obj = json.loads(line)
        if "asn" not in obj:
            continue
        a = int(obj["asn"])
        if a in all_safe_asns:
            continue
        if obj.get("cc") in ALLOWED_COUNTRY_SET:
            asndrop_allowed.add(a)
        else:
            for iv in asn4_by_num.get(a, []):
                if overlap_size(iv, allowed4, allowed4s) > 0:
                    asndrop_allowed.add(a)
                    break

    x4b_vpn_asns = parse_asn_txt(raw.get("x4b_vpn_asns"))
    x4b_dc_asns = parse_asn_txt(raw.get("x4b_dc_asns"))
    bad_asns: set[int] = set()
    if "bad_asn" in raw:
        for row in csv.reader(io.StringIO(raw["bad_asn"])):
            if row and row[0].strip().isdigit():
                a = int(row[0].strip())
                if a not in all_safe_asns:
                    bad_asns.add(a)

    emp_allowed = {
        a
        for a, sc in allowed_asn_score.items()
        if sc >= 50 and (sc * 1000.0 / max(asn_v4_total.get(a, 1), 1)) >= 0.7
    }

    hosting_pool: list[tuple[int, int, int, int, int, str]] = []
    for a in (x4b_vpn_asns | x4b_dc_asns | bad_asns | emp_allowed) - all_safe_asns - asndrop_allowed:
        nm = asn_name.get(a, "")
        if not nm:
            continue
        if any(kw in nm.lower() for kw in BAD_ORG_KEYWORDS):
            continue
        al_ips = sum(overlap_size(iv, allowed4, allowed4s) for iv in asn4_by_num.get(a, []))
        if al_ips == 0 and a not in x4b_vpn_asns:
            continue
        sc = allowed_asn_score.get(a, 0)
        cidrs_cnt = len(asn4_by_num.get(a, [])) + len(asn6_by_num.get(a, []))
        in_vpn = 1 if a in x4b_vpn_asns else 0
        rank_val = (in_vpn * 100000) + (sc * 50) + (cidrs_cnt * 20) + (al_ips // 500)
        hosting_pool.append((rank_val, a, sc, cidrs_cnt, al_ips, nm))

    hosting_pool.sort(reverse=True)
    selected_hosting = [x[1] for x in hosting_pool[:250]]

    # Enforce <= RULE3_MAX_CHARS (3,946) across fully composed Rule 3 on default and all configured zones
    waf_blocked_asns, selected_hosting = trim_rule3_asns(
        asndrop_allowed=asndrop_allowed,
        selected_hosting=selected_hosting,
        zone_waf_configs=zone_waf_configs,
        max_chars=RULE3_MAX_CHARS,
    )

    waf_asn_set = set(waf_blocked_asns)

    # Generate 5-Rule WAF Bundle
    now_str = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    waf_bundle = build_waf_rules_bundle(
        waf_blocked_asns=waf_blocked_asns,
        list_name=list_name,
        generated_utc=now_str,
        asndrop_count=len(asndrop_allowed),
        hosting_count=len(selected_hosting),
        zone_extra_prefixes=zone_extra_prefixes,
        zone_waf_configs=zone_waf_configs,
    )

    # 4. Build Deduplicated Global Tier 1 + US/CA Tiers 2-4 IP List
    if not quiet:
        print("[5/6] Building ASN-deduplicated Global Tier 1 + US/CA Tiers 2-4 IP list...")

    waf_asn4 = merge_ivs([iv for a in waf_asn_set for iv in asn4_by_num.get(a, [])])
    waf_asn6 = merge_ivs([iv for a in waf_asn_set for iv in asn6_by_num.get(a, [])])

    # Safe sets that subtract from Tier 1 (Cloud Safe + Rule-3 WAF ASNs) and Tiers 2-3 (+ Residential ISPs)
    t1_excl4 = merge_ivs(cloud4 + waf_asn4)
    t1_excl6 = merge_ivs(cloud6 + waf_asn6)
    t1_excl4s, t1_excl6s = [x[0] for x in t1_excl4], [x[0] for x in t1_excl6]

    t23_excl4 = merge_ivs(t1_excl4 + isp4)
    t23_excl6 = merge_ivs(t1_excl6 + isp6)
    t23_excl4s, t23_excl6s = [x[0] for x in t23_excl4], [x[0] for x in t23_excl6]

    # Tier 1: Global Confirmed Malicious (Spamhaus DROP v4/v6, DShield, FireHOL L1, ET)
    t1_v4_raw: list[tuple[int, int]] = []
    t1_v6_raw: list[tuple[int, int]] = []

    for line in raw["spamhaus_drop4"].splitlines():
        if not line.strip():
            continue
        obj = json.loads(line)
        if "cidr" in obj:
            t1_v4_raw.append(cidr_to_iv(obj["cidr"], 4))
    for line in raw["spamhaus_drop6"].splitlines():
        if not line.strip():
            continue
        obj = json.loads(line)
        if "cidr" in obj:
            t1_v6_raw.append(cidr_to_iv(obj["cidr"], 6))

    if "dshield" in raw:
        for line in raw["dshield"].splitlines():
            if not line or line.startswith("#") or line.startswith("Start"):
                continue
            parts = line.split("\t")
            if len(parts) >= 3:
                try:
                    t1_v4_raw.append(cidr_to_iv(f"{parts[0]}/{parts[2]}", 4))
                except ValueError:
                    pass

    t1_v4_raw.extend(parse_netset_ivs(raw["firehol_l1"], 4))
    if "et_block" in raw:
        t1_v4_raw.extend(parse_netset_ivs(raw["et_block"], 4))

    # Global Tier 1 (geo_ivs=None -> worldwide!) minus cloud safe, bogons, and Rule-3 WAF ASNs
    t1_v4 = filter_routed_ivs(t1_v4_raw, t1_excl4, t1_excl4s, bogons4, 4, geo_ivs=None, geo_starts=None, max_sub_pfx=None)
    t1_v6 = filter_routed_ivs(t1_v6_raw, t1_excl6, t1_excl6s, bogons6, 6, geo_ivs=None, geo_starts=None, max_sub_pfx=None)

    # Tier 2: Remaining US/CA Commercial VPNs (not already blocked by Rule 3 WAF ASNs or Tier 1)
    t2_vpn_v4_raw = parse_netset_ivs(raw["x4b_vpn_v4"], 4, max_prefix=24)
    t2_vpn_v4 = filter_routed_ivs(t2_vpn_v4_raw, t23_excl4, t23_excl4s, bogons4, 4, geo_ivs=usca4, geo_starts=usca4s, max_sub_pfx=24)
    t2_vpn_v4 = subtract_ivs(t2_vpn_v4, t1_v4)

    t2_vpn_v6_raw = parse_netset_ivs(raw["x4b_vpn_v6"], 6)
    t2_vpn_v6 = filter_routed_ivs(t2_vpn_v6_raw, t23_excl6, t23_excl6s, bogons6, 6, geo_ivs=usca6, geo_starts=usca6s, max_sub_pfx=48)
    t2_vpn_v6 = subtract_ivs(t2_vpn_v6, t1_v6)

    # US/CA Abuse telemetry per ASN (for Tier 3 scoring, excluding safe & Rule-3 ASNs)
    usca_asn_score: collections.Counter[int] = collections.Counter()
    all_abuse_pts = sorted(ip_feeds.keys())
    for v in all_abuse_pts:
        a = lookup_asn(v, asn4_rows, asn4_starts)
        if a and a not in all_safe_asns and a not in waf_asn_set:
            wt = ipsum_scores.get(v, 0)
            if v in abuse_14d_ips:
                wt += 1
            if v in fhl2_single_ips:
                wt += 2
            if v in cins_ips:
                wt += 1
            usca_asn_score[a] += max(wt, 1)

    emp_usca_bad = {
        a
        for a, sc in usca_asn_score.items()
        if sc >= 50 and (sc * 1000.0 / max(asn_v4_total.get(a, 1), 1)) >= 0.5
    }
    tier3_asns = (bad_asns | emp_usca_bad) - all_safe_asns - waf_asn_set

    # Tier 3 Pools (remaining US/CA hosting/DC/bad-ASN not in Rule 3)
    t3_v4_raw = parse_netset_ivs(raw["x4b_dc_v4"], 4, max_prefix=24)
    t3_v4_raw.extend(parse_netset_ivs(raw["x4b_vpn_v4"], 4))
    t3_v4_raw.extend(fhl2_extra_nets_v4)
    for a in tier3_asns:
        t3_v4_raw.extend(asn4_by_num.get(a, []))

    t3_v6_raw = parse_netset_ivs(raw["x4b_dc_v6"], 6)
    for a in tier3_asns:
        t3_v6_raw.extend(asn6_by_num.get(a, []))

    covered_pre_t3_v4 = merge_ivs(t1_v4 + t2_vpn_v4)
    covered_pre_t3_v6 = merge_ivs(t1_v6 + t2_vpn_v6)

    t3_v4_pool = subtract_ivs(
        filter_routed_ivs(t3_v4_raw, t23_excl4, t23_excl4s, bogons4, 4, geo_ivs=usca4, geo_starts=usca4s, max_sub_pfx=24),
        covered_pre_t3_v4,
    )
    t3_v6_pool = subtract_ivs(
        filter_routed_ivs(t3_v6_raw, t23_excl6, t23_excl6s, bogons6, 6, geo_ivs=usca6, geo_starts=usca6s, max_sub_pfx=48),
        covered_pre_t3_v6,
    )

    t1_v4_entries = interval_to_cidrs_with_tag(t1_v4, 4, "T1:Global-Malicious")
    t1_v6_entries = interval_to_cidrs_with_tag(t1_v6, 6, "T1:Global-Malicious")
    t2_vpn_v4_entries = interval_to_cidrs_with_tag(t2_vpn_v4, 4, "T2:VPN")
    t2_vpn_v6_entries = interval_to_cidrs_with_tag(t2_vpn_v6, 6, "T2:VPN")

    # Tier 3 IPv6 scoring
    t3_v6_scored: list[tuple[tuple[int, int, int], int, int, str]] = []
    for net in ivs_to_cidrs(t3_v6_pool, 6):
        if net.prefixlen > 48:
            continue
        s, e = int(net.network_address), int(net.broadcast_address)
        a = lookup_asn((s + e) // 2, asn6_rows, asn6_starts)
        is_bad = 1 if (a in tier3_asns) else 0
        sc = usca_asn_score.get(a, 0) if a else 0
        tag = "T3:Abusive-Host" if is_bad else "T3:Datacenter"
        t3_v6_scored.append(((is_bad, sc, -net.prefixlen), s, e, tag))
    t3_v6_scored.sort(key=lambda x: x[0], reverse=True)

    base_count = len(t1_v4_entries) + len(t1_v6_entries) + len(t2_vpn_v4_entries) + len(t2_vpn_v6_entries)
    t3_v6_limit = min(ipv6_tier3_cap, max(0, max_items - base_count - topup_reserve))
    selected_t3_v6 = [(s, e, tag) for _, s, e, tag in t3_v6_scored[:t3_v6_limit]]

    t3_v4_budget = max(0, max_items - base_count - len(selected_t3_v6) - topup_reserve)

    # Tier 3 IPv4 scoring
    t3_v4_scored: list[tuple[tuple[int, float, int, int], int, int, str]] = []
    for net in ivs_to_cidrs(t3_v4_pool, 4):
        if net.prefixlen > 24:
            continue
        s, e = int(net.network_address), int(net.broadcast_address)
        sz = e - s + 1
        hits = count_points_in_iv((s, e), all_abuse_pts)
        a = lookup_asn((s + e) // 2, asn4_rows, asn4_starts)
        asc = usca_asn_score.get(a, 0) if a else 0
        is_bad = (a in tier3_asns) or (asc >= 20)
        if hits > 0:
            rank = (3, hits * math.log2(sz + 1), asc, sz)
            tag = "T3:Abusive-Host"
        elif is_bad:
            rank = (2, math.log2(sz + 1) * math.log2(asc + 2), asc, sz)
            tag = "T3:Abusive-Host"
        else:
            rank = (1, float(sz), asc, sz)
            tag = "T3:Datacenter"
        t3_v4_scored.append((rank, s, e, tag))
    t3_v4_scored.sort(key=lambda x: x[0], reverse=True)
    selected_t3_v4 = [(s, e, tag) for _, s, e, tag in t3_v4_scored[:t3_v4_budget]]

    def collapse_tagged(entries: list[tuple[int, int, str]], ver: int) -> list[tuple[int, int, str]]:
        if not entries:
            return []
        merged = merge_ivs([(s, e) for s, e, _ in entries])
        sorted_src = sorted(entries, key=lambda x: (x[0], x[1]))
        out: list[tuple[int, int, str]] = []
        src_idx = 0
        nsrc = len(sorted_src)
        for ms, me in merged:
            while src_idx < nsrc and sorted_src[src_idx][1] < ms:
                src_idx += 1
            best_tag = "T3:Datacenter"
            best_prio = -1
            k = src_idx
            while k < nsrc and sorted_src[k][0] <= me:
                tg = sorted_src[k][2]
                pr = TIER_PRIORITY.get(tg, 0)
                if pr > best_prio:
                    best_prio = pr
                    best_tag = tg
                k += 1
            out.extend(interval_to_cidrs_with_tag([(ms, me)], ver, best_tag))
        return out

    pre_topup_v4 = collapse_tagged(t1_v4_entries + t2_vpn_v4_entries + selected_t3_v4, 4)
    pre_topup_v6 = collapse_tagged(t1_v6_entries + t2_vpn_v6_entries + selected_t3_v6, 6)

    # Tier 4: Active US/CA Attackers Top-Up (excluding Cloud Safe, Rule 3 WAF ASNs, and Tiers 1-3)
    cov_v4 = merge_ivs([(s, e) for s, e, _ in pre_topup_v4] + t1_excl4)
    cov_v4_starts = [x[0] for x in cov_v4]
    t23_all_safe4 = merge_ivs(t23_excl4)
    t23_all_safe4s = [x[0] for x in t23_all_safe4]

    rem_slots = max(0, max_items - (len(pre_topup_v4) + len(pre_topup_v6)))

    uncovered_pts = [v for v in all_abuse_pts if overlap_size((v, v), cov_v4, cov_v4_starts) == 0]
    slash24_counts: dict[int, list[int]] = collections.defaultdict(list)
    for v in uncovered_pts:
        slash24_counts[v & 0xFFFFFF00].append(v)

    t4_entries: list[tuple[int, int, str]] = []
    promoted_24s: list[tuple[int, int]] = []
    for net24, pts in sorted(slash24_counts.items(), key=lambda kv: len(kv[1]), reverse=True):
        if rem_slots <= 0 or len(pts) < 4:
            break
        iv24 = (net24, net24 + 255)
        if overlap_size(iv24, usca4, usca4s) < 128:
            continue
        if overlap_size(iv24, t23_all_safe4, t23_all_safe4s) > 0:
            continue
        if overlap_size(iv24, cov_v4, cov_v4_starts) > 0:
            rem24 = subtract_ivs([iv24], cov_v4)
            cidrs24 = ivs_to_cidrs(rem24, 4)
            if len(cidrs24) < len(pts) and len(cidrs24) <= rem_slots:
                for n in cidrs24:
                    t4_entries.append((int(n.network_address), int(n.broadcast_address), "T4:Active-Abuser"))
                    promoted_24s.append((int(n.network_address), int(n.broadcast_address)))
                rem_slots -= len(cidrs24)
        else:
            t4_entries.append((net24, net24 + 255, "T4:Active-Abuser"))
            promoted_24s.append(iv24)
            rem_slots -= 1

    cov_v4_after_promo = merge_ivs(cov_v4 + promoted_24s)
    cov_v4_promo_starts = [x[0] for x in cov_v4_after_promo]

    ranked_single_ips: list[tuple[tuple[int, int, int, int], int]] = []
    for v in uncovered_pts:
        if overlap_size((v, v), cov_v4_after_promo, cov_v4_promo_starts) > 0:
            continue
        mask = ip_feeds.get(v, 0)
        feed_cnt = mask.bit_count()
        isc = ipsum_scores.get(v, 0)
        in_7d = 1 if v in abuse_7d_ips else 0
        a = lookup_asn(v, asn4_rows, asn4_starts)
        asc = usca_asn_score.get(a, 0) if a else 0
        ranked_single_ips.append(((isc, feed_cnt, in_7d, asc), v))

    ranked_single_ips.sort(key=lambda x: x[0], reverse=True)
    for _, v in ranked_single_ips[:rem_slots]:
        t4_entries.append((v, v, "T4:Active-Abuser"))

    final_v4 = collapse_tagged(pre_topup_v4 + t4_entries, 4)
    final_v6 = collapse_tagged(pre_topup_v6, 6)

    if len(final_v4) + len(final_v6) > max_items:
        raise ValueError(f"Item budget exceeded: {len(final_v4) + len(final_v6)} > {max_items}")

    # 5. Annotate & Write Deliverables
    if not quiet:
        print("[6/6] Formatting and writing CSV, TXT, WAF bundle JSON, and audit report...")

    def classify_cc(iv: tuple[int, int], ver: int) -> str:
        if ver == 4:
            u = overlap_size(iv, us4, us4s)
            c = overlap_size(iv, ca4, ca4s)
        else:
            u = overlap_size(iv, us6, us6s)
            c = overlap_size(iv, ca6, ca6s)
        if u > 0 and c > 0:
            return "US/CA"
        if u > 0:
            return "US"
        if c > 0:
            return "CA"
        return "GLOBAL"

    tier_counts = collections.Counter()
    cc_counts = collections.Counter()
    asn_v4_ips: collections.Counter[int] = collections.Counter()
    asn_cidr_cnt: collections.Counter[int] = collections.Counter()

    csv_rows: list[tuple[str, str]] = []
    txt_lines: list[str] = []

    def append_entries(entries: list[tuple[int, int, str]], ver: int) -> None:
        cls = ipaddress.IPv4Address if ver == 4 else ipaddress.IPv6Address
        rows, starts = (asn4_rows, asn4_starts) if ver == 4 else (asn6_rows, asn6_starts)
        for s, e, tag in sorted(entries, key=lambda x: x[0]):
            for net in ipaddress.summarize_address_range(cls(s), cls(e)):
                cf_ip = format_cf_ip(net)
                cc = classify_cc((int(net.network_address), int(net.broadcast_address)), ver)
                net_start = int(net.network_address)
                net_end = int(net.broadcast_address)
                a_start = lookup_asn(net_start, rows, starts)
                a_end = lookup_asn(net_end, rows, starts)
                a_mid = lookup_asn((net_start + net_end) // 2, rows, starts)
                if a_start is not None and a_start == a_end == a_mid:
                    a = a_start
                    org = asn_name.get(a, "Unknown")
                    as_label = f"AS{a} {org}"
                elif a_start is None and a_end is None and a_mid is None:
                    a = None
                    as_label = "AS-Unknown"
                else:
                    a = None
                    as_label = "AS-Mixed"
                desc = sanitize_desc(f"{tag} | {cc} | {as_label}")
                csv_rows.append((cf_ip, desc))
                txt_lines.append(cf_ip)
                tier_counts[tag] += 1
                cc_counts[cc] += 1
                if a is not None:
                    asn_cidr_cnt[a] += 1
                    if ver == 4:
                        asn_v4_ips[a] += net.num_addresses

    append_entries(final_v4, 4)
    append_entries(final_v6, 6)

    csv_path = out_dir / "cloudflare_us_ca_blocklist.csv"
    txt_path = out_dir / "cloudflare_us_ca_blocklist.txt"
    waf_path = out_dir / "waf_rules_bundle.json"
    rep_path = out_dir / "cloudflare_us_ca_blocklist_report.md"

    with open(csv_path, "w", encoding="utf-8", newline="\n") as fh:
        for ip_s, desc in csv_rows:
            fh.write(f"{ip_s},{desc}\n")

    with open(txt_path, "w", encoding="utf-8", newline="\n") as fh:
        for ip_s in txt_lines:
            fh.write(f"{ip_s}\n")

    waf_path.write_text(json.dumps(waf_bundle, indent=2) + "\n", encoding="utf-8", newline="\n")

    total_v4_addrs = sum(e - s + 1 for s, e, _ in final_v4)
    elapsed = time.time() - t0

    report_lines = [
        "# Cloudflare WAF 5-Rule Stack & Deduplicated IP Threat List Report",
        "",
        f"- **Generated (UTC):** `{now_str}`",
        f"- **Build Duration:** `{elapsed:.2f}s`",
        f"- **WAF Rule 3 Inline Blocked ASNs:** `{len(waf_blocked_asns):,}` (`{len(asndrop_allowed)}` Spamhaus ASN-DROP + `{len(selected_hosting)}` high-abuse hosting/VPS/VPN/scanner ASNs, `ip.src.asnum` expr = `{waf_bundle['expression_lengths']['default'][2]}` / 4,096 chars)",
        f"- **Total IP List Entries (`${list_name}`):** `{len(csv_rows):,}` (deduplicated against Rule 3 ASNs, strictly under Cloudflare's 10,000-item quota)",
        f"- **IPv4 Entries:** `{len(final_v4):,}` (covering `{total_v4_addrs:,}` IPv4 addresses)",
        f"- **IPv6 Entries:** `{len(final_v6):,}`",
        "",
        "## IP List Geo & Tier Breakdown",
        "",
        "| Country Tag | Entries |",
        "| --- | ---: |",
    ]
    for cc_k in ("US", "CA", "US/CA", "GLOBAL"):
        report_lines.append(f"| `{cc_k}` | {cc_counts.get(cc_k, 0):,} |")

    report_lines.extend([
        "",
        "| Tier Tag | Entries | Description |",
        "| --- | ---: | --- |",
        f"| `T1:Global-Malicious` | {tier_counts.get('T1:Global-Malicious', 0):,} | Worldwide Spamhaus DROP v4/v6, FireHOL L1, DShield Top 20, Emerging Threats (minus Rule 3 ASNs) |",
        f"| `T2:VPN` | {tier_counts.get('T2:VPN', 0):,} | Remaining US & CA X4BNet commercial VPN IPv4 (`<= /24`) & IPv6 (`<= /48`) blocks |",
        f"| `T3:Abusive-Host` | {tier_counts.get('T3:Abusive-Host', 0):,} | Remaining US & CA `bad-asn` / empirically abusive hosting & scanners |",
        f"| `T3:Datacenter` | {tier_counts.get('T3:Datacenter', 0):,} | Remaining US & CA non-residential VPS/datacenter blocks by volume efficiency |",
        f"| `T4:Active-Abuser` | {tier_counts.get('T4:Active-Abuser', 0):,} | Promoted US/CA abusive `/24`s & top-scored IPsum / AbuseIPDB / FireHOL L2 / CINS IPs |",
        "",
        "## Top 25 ASNs Offloaded to WAF Rule 3 (`ip.src.asnum` Global Block)",
        "",
        "| ASN | Organization | Abuse Score (27 Allowed Countries) | Allowed-Country IPv4 IPs |",
        "| --- | --- | ---: | ---: |",
    ])
    for _, a, sc, _, ips, nm in hosting_pool[:25]:
        if a in waf_asn_set:
            report_lines.append(f"| `AS{a}` | {sanitize_desc(nm, 60)} | {sc:,} | {ips:,} |")

    report_lines.extend([
        "",
        "## Top 25 Remaining Blocked ASNs in IP List (by IPv4 Address Volume)",
        "",
        "| ASN | Organization | Entries | IPv4 Addresses | Live US/CA Score |",
        "| --- | --- | ---: | ---: | ---: |",
    ])
    for a, v4_cnt in asn_v4_ips.most_common(25):
        org = sanitize_desc(asn_name.get(a, "Unknown"), 60)
        report_lines.append(
            f"| `AS{a}` | {org} | {asn_cidr_cnt[a]:,} | {v4_cnt:,} | {usca_asn_score.get(a, 0):,} |"
        )

    report_lines.extend([
        "",
        "## Safeguarded Exclusions (Never Blocked in Broad Tiers)",
        "",
        f"- **Global Cloud / CDN / Webhook Safe-List ({len(CLOUD_SAFE_ASNS)} ASNs + official feeds):** AWS, Google/GCP/Googlebot, Microsoft/Azure/Bingbot, Cloudflare, Fastly, GitHub, Stripe Webhooks, Apple, Meta, Akamai CDN (`AS20940, 16625, 32787, 36183, 35994, 34164` — Linode `AS63949` kept blockable), Imperva, PayPal, Salesforce, Netflix, Cisco OpenDNS, Twitch, X/Twitter, Proton AG (`AS208172`).",
        f"- **Residential / Eyeball & Tier-1 Business Transit Guard ({len(ISP_TRANSIT_SAFE_ASNS)} ASNs):** `{', '.join(f'AS{a}' for a in sorted(ISP_TRANSIT_SAFE_ASNS))}`.",
    ])

    if warnings:
        report_lines.extend(["", "## Feed Warnings", ""])
        for w in warnings:
            report_lines.append(f"- {w}")

    rep_path.write_text("\n".join(report_lines) + "\n", encoding="utf-8", newline="\n")

    if not quiet:
        print(
            f"Done in {elapsed:.1f}s: WAF Rule 3={len(waf_blocked_asns)} ASNs "
            f"({waf_bundle['expression_lengths']['default'][2]} chars), "
            f"IP list={len(csv_rows):,} items ({len(final_v4):,} IPv4 [{total_v4_addrs:,} addrs] + {len(final_v6):,} IPv6)"
        )

    return {
        "total": len(csv_rows),
        "ipv4_count": len(final_v4),
        "ipv6_count": len(final_v6),
        "ipv4_addrs": total_v4_addrs,
        "waf_rule3_asns": len(waf_blocked_asns),
        "csv_path": str(csv_path),
        "txt_path": str(txt_path),
        "waf_path": str(waf_path),
        "report_path": str(rep_path),
        "warnings": warnings,
    }


def _resolve_cli_zone_options(
    config_path: Path | None,
    zone_extra_args: list[str] | None,
    cli_list_name: str | None,
) -> tuple[dict[str, list[str]], str]:
    zone_extras: dict[str, list[str]] = {}
    resolved_list_name = cli_list_name or "us_ca_untrustworthy"
    if config_path is not None:
        if not config_path.exists():
            raise FileNotFoundError(f"Config file not found: {config_path}")
        cfg = json.loads(config_path.read_text(encoding="utf-8"))
        if cli_list_name is None and cfg.get("list_name"):
            resolved_list_name = str(cfg["list_name"]).strip()
        for z in cfg.get("zones") or []:
            zname = (z.get("name") or "").strip()
            if zname:
                prefixes = list((z.get("waf") or {}).get("extra_blocked_prefixes") or [])
                zone_extras[zname] = prefixes

    for spec in zone_extra_args or []:
        if "=" not in spec:
            raise ValueError(f"Invalid --zone-extra-paths value {spec!r}; expected ZONE=/prefix1/,/prefix2/")
        zname, raw_prefixes = spec.split("=", 1)
        zname = zname.strip()
        if not zname:
            raise ValueError(f"Empty zone name in --zone-extra-paths: {spec!r}")
        parsed = [p.strip() for p in raw_prefixes.split(",") if p.strip()]
        merged = list(zone_extras.get(zname, []))
        for p in parsed:
            if p not in merged:
                merged.append(p)
        zone_extras[zname] = merged
    return zone_extras, resolved_list_name


def _load_zone_waf_configs(config_path: Path | None) -> dict[str, dict]:
    if config_path is None:
        return {}
    if not config_path.exists():
        raise FileNotFoundError(f"Config file not found: {config_path}")
    cfg = json.loads(config_path.read_text(encoding="utf-8"))
    out: dict[str, dict] = {}
    for z in cfg.get("zones") or []:
        zname = (z.get("name") or "").strip()
        wcfg = z.get("waf")
        if zname and isinstance(wcfg, dict):
            out[zname] = dict(wcfg)
    return out


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Build 5-rule Cloudflare WAF bundle + deduplicated <10,000-item IP threat list."
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=Path(__file__).resolve().parent.parent / "output",
        help="Output directory (default: ../output)",
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=None,
        help="Optional JSON config file reading list_name and per-zone waf.extra_blocked_prefixes",
    )
    parser.add_argument(
        "--zone-extra-paths",
        action="append",
        default=None,
        help="Optional per-zone extra Rule-1 blocked prefixes, e.g. app.example.com=/docs/,/scripts/ (repeatable)",
    )
    parser.add_argument(
        "--max-items",
        type=int,
        default=9500,
        help="Maximum total IP list entries, strictly < 10000 (default: 9500)",
    )
    parser.add_argument(
        "--ipv6-tier3-cap",
        type=int,
        default=1000,
        help="Maximum Tier 3 IPv6 datacenter/abusive-host CIDRs (default: 1000)",
    )
    parser.add_argument(
        "--topup-reserve",
        type=int,
        default=1200,
        help="Slots reserved for Tier 4 active US/CA attacker top-up (default: 1200)",
    )
    parser.add_argument(
        "--list-name",
        default=None,
        help="Cloudflare custom IP list name referenced in Rule 2 (defaults to config list_name or us_ca_untrustworthy)",
    )
    parser.add_argument("--quiet", action="store_true", help="Suppress progress output")
    args = parser.parse_args()

    try:
        zone_extras, resolved_list_name = _resolve_cli_zone_options(
            config_path=args.config,
            zone_extra_args=args.zone_extra_paths,
            cli_list_name=args.list_name,
        )
        zone_waf_cfgs = _load_zone_waf_configs(args.config)
        build_blocklist(
            out_dir=args.out_dir,
            max_items=args.max_items,
            ipv6_tier3_cap=args.ipv6_tier3_cap,
            topup_reserve=args.topup_reserve,
            list_name=resolved_list_name,
            zone_extra_prefixes=zone_extras,
            zone_waf_configs=zone_waf_cfgs,
            quiet=args.quiet,
        )
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
