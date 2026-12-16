#!/usr/bin/env python3
"""
Independent verifier for the generated Cloudflare WAF Custom IP List AND
5-Rule Free-plan WAF bundle (`output/waf_rules_bundle.json`).
"""

from __future__ import annotations

import argparse
import bisect
import collections
import ipaddress
import json
import sys
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import build_blocklist as bb


def _require(condition: bool, message: str) -> None:
    """Enforce a verification invariant even when Python runs with -O / -OO."""
    if not condition:
        raise AssertionError(message)


def verify_outputs(
    out_dir: Path,
    max_items: int = 9500,
    min_items: int = 5000,
    min_v6: int = 200,
) -> None:
    csv_path = out_dir / "cloudflare_us_ca_blocklist.csv"
    txt_path = out_dir / "cloudflare_us_ca_blocklist.txt"
    waf_path = out_dir / "waf_rules_bundle.json"

    _require(csv_path.exists(), f"Missing CSV: {csv_path}")
    _require(txt_path.exists(), f"Missing TXT: {txt_path}")
    _require(waf_path.exists(), f"Missing WAF bundle: {waf_path}")

    raw_csv_bytes = csv_path.read_bytes()
    _require(b"\r\n" not in raw_csv_bytes, "CSV contains CRLF line endings; expected LF only")
    _require(b"\r" not in raw_csv_bytes, "CSV contains stray CR characters")

    csv_lines = raw_csv_bytes.decode("utf-8").splitlines()
    txt_lines = txt_path.read_text(encoding="utf-8").splitlines()

    _require(
        len(csv_lines) == len(txt_lines),
        f"CSV line count ({len(csv_lines)}) != TXT line count ({len(txt_lines)})",
    )
    _require(
        min_items <= len(csv_lines) <= max_items < 10000,
        f"Line count {len(csv_lines)} outside expected [{min_items}, {max_items}] (< 10000)",
    )

    v4_ivs: list[tuple[int, int, str]] = []
    v6_ivs: list[tuple[int, int, str]] = []
    seen_ips: set[str] = set()
    tier_counts: collections.Counter[str] = collections.Counter()

    for idx, (cline, tline) in enumerate(zip(csv_lines, txt_lines), start=1):
        _require(cline == cline.rstrip(), f"Line {idx} has trailing whitespace: {cline!r}")
        _require(cline != "", f"Line {idx} is empty")
        _require(cline.isascii(), f"Line {idx} contains non-ASCII characters: {cline!r}")

        parts = cline.split(",")
        _require(len(parts) == 2, f"Line {idx} must have exactly 2 comma fields: {cline!r}")
        ip_str, desc = parts
        _require(ip_str == tline, f"Line {idx}: CSV IP {ip_str!r} != TXT IP {tline!r}")
        _require(1 <= len(desc) <= 500, f"Line {idx}: description length {len(desc)} out of 1..500")
        _require(ip_str not in seen_ips, f"Duplicate entry on line {idx}: {ip_str}")
        seen_ips.add(ip_str)

        if idx == 1:
            _require(ip_str.lower() not in ("ip", "value", "cidr"), "Header row detected on line 1")

        tier_counts[desc.split("|")[0].strip()] += 1

        if ":" in ip_str:
            net = ipaddress.IPv6Network(ip_str, strict=True)
            _require(12 <= net.prefixlen <= 128, f"Line {idx}: IPv6 prefix /{net.prefixlen} out of /12../128")
            expected = net.network_address.compressed if net.prefixlen == 128 else f"{net.network_address.compressed}/{net.prefixlen}"
            _require(ip_str == expected, f"Line {idx}: IPv6 not canonical RFC5952 compressed ({ip_str} != {expected})")
            _require(net.is_global and not net.is_multicast, f"Line {idx}: non-global IPv6 {ip_str}")
            v6_ivs.append((int(net.network_address), int(net.broadcast_address), ip_str))
        else:
            net = ipaddress.IPv4Network(ip_str, strict=True)
            _require(8 <= net.prefixlen <= 32, f"Line {idx}: IPv4 prefix /{net.prefixlen} out of /8../32")
            expected = str(net.network_address) if net.prefixlen == 32 else net.with_prefixlen
            _require(ip_str == expected, f"Line {idx}: IPv4 not canonical ({ip_str} != {expected})")
            _require(net.is_global and not net.is_multicast, f"Line {idx}: non-global IPv4 {ip_str}")
            v4_ivs.append((int(net.network_address), int(net.broadcast_address), ip_str))

    _require(len(v6_ivs) >= min_v6, f"IPv6 count {len(v6_ivs)} < minimum {min_v6}")

    # Verify zero overlapping CIDRs
    v4_ivs.sort()
    for i in range(1, len(v4_ivs)):
        _require(v4_ivs[i - 1][1] < v4_ivs[i][0], f"Overlapping IPv4 entries: {v4_ivs[i - 1][2]} and {v4_ivs[i][2]}")
    v6_ivs.sort()
    for i in range(1, len(v6_ivs)):
        _require(v6_ivs[i - 1][1] < v6_ivs[i][0], f"Overlapping IPv6 entries: {v6_ivs[i - 1][2]} and {v6_ivs[i][2]}")

    v4_starts = [x[0] for x in v4_ivs]
    v6_starts = [x[0] for x in v6_ivs]

    def contains_ip(ip_s: str) -> bool:
        addr = ipaddress.ip_address(ip_s)
        val = int(addr)
        ivs, starts = (v4_ivs, v4_starts) if addr.version == 4 else (v6_ivs, v6_starts)
        idx = bisect.bisect_right(starts, val) - 1
        return idx >= 0 and ivs[idx][0] <= val <= ivs[idx][1]

    # Canary Safe IPs (must NEVER be present)
    safe_canaries = {
        "AWS EC2": "3.5.140.2",
        "AWS CloudFront/S3": "52.95.110.1",
        "Google DNS": "8.8.8.8",
        "Googlebot": "66.249.66.1",
        "Google Cloud US": "34.64.4.1",
        "Cloudflare DNS": "1.1.1.1",
        "Cloudflare Proxy": "104.16.132.229",
        "Cloudflare DNS v6": "2606:4700:4700::1111",
        "Azure US": "20.112.52.29",
        "GitHub": "140.82.121.4",
        "Stripe Webhook": "3.18.12.63",
        "Apple": "17.253.144.10",
        "Comcast US": "73.0.0.1",
        "Rogers CA": "99.224.0.1",
        "Bell CA": "70.24.0.1",
        "Telus CA": "154.5.0.1",
        "Windstream US": "71.28.0.1",
        "Charter AS33363 US": "67.8.0.1",
        "RCN US": "209.6.0.1",
    }
    for label, ip_s in safe_canaries.items():
        _require(not contains_ip(ip_s), f"False positive! Safe canary {label} ({ip_s}) matched blocklist!")

    # Verify residential ISPs do not appear in broad T2/T3 ranges
    for cline in csv_lines:
        if ",T2:" in cline or ",T3:" in cline:
            for res_asn in ("AS7029 ", "AS33363 ", "AS6079 "):
                _require(res_asn not in cline, f"Residential {res_asn.strip()} found in broad tier: {cline}")

    # Verify Global Tier 1 presence
    _require(
        tier_counts.get("T1:Global-Malicious", 0) >= 3000,
        f"Expected >= 3,000 Global Tier-1 entries after ASN deduplication, got {tier_counts.get('T1:Global-Malicious', 0)}",
    )

    # Validate 5-Rule WAF Bundle
    bundle = json.loads(waf_path.read_text(encoding="utf-8"))
    rule3_asns = set(bundle.get("rule3_asns") or [])
    _require(len(rule3_asns) >= 300, f"Expected >= 300 Rule 3 ASNs, got {len(rule3_asns)}")
    _require(63949 in rule3_asns, "Expected Linode AS63949 in Rule 3 blocked ASNs")

    # Zero safe cloud or residential/transit ASNs in Rule 3
    leaked_cloud = rule3_asns & bb.CLOUD_SAFE_ASNS
    leaked_isp = rule3_asns & bb.ISP_TRANSIT_SAFE_ASNS
    _require(not leaked_cloud, f"Cloud safe ASNs leaked into Rule 3: {leaked_cloud}")
    _require(not leaked_isp, f"ISP/transit safe ASNs leaked into Rule 3: {leaked_isp}")

    zones_map = bundle.get("zones") or {}
    _require("default" in zones_map, "WAF bundle missing required 'default' zone rule profile")
    for zname, rules in zones_map.items():
        _require(4 <= len(rules) <= 5, f"{zname} expected 4 or 5 rules, got {len(rules)}")
        for i, r in enumerate(rules, 1):
            _require(len(r["expression"]) < 4096, f"{zname} rule {i} expression >= 4096 chars")
        if zname == "default":
            _require(
                'starts_with(http.request.uri.path, "/cdn-cgi/zaraz/")' in rules[0]["expression"],
                f"{zname} Rule 1 missing /cdn-cgi/zaraz/ POST exemption",
            )
        _require(
            'http.request.uri.path eq "/cdn-cgi/rum"' in rules[0]["expression"],
            f"{zname} Rule 1 missing /cdn-cgi/rum POST exemption",
        )
        _require('ip.src.continent eq "T1"' in rules[1]["expression"], f"{zname} Rule 2 missing global Tor T1 block")
        _require(f"${bundle['list_name']}" in rules[1]["expression"], f"{zname} Rule 2 missing IP list ref")
        _require("ip.src.asnum in {" in rules[2]["expression"], f"{zname} Rule 3 missing ip.src.asnum set")
        _require(
            any("/sitemap-hub.xml" in r["expression"] and "/llms.txt" in r["expression"] for r in rules[3:]),
            f"{zname} missing discovery file exemptions in scraper/client rule",
        )

    # Verify zero Rule 3 ASN labels remain in CSV Tiers 2-3 (deduplicated cleanly)
    csv_t23_asns = set()
    for cline in csv_lines:
        if ",T2:" in cline or ",T3:" in cline:
            parts = cline.split("|")
            if len(parts) >= 3:
                tok = parts[2].strip().split()[0]
                if tok.startswith("AS") and tok[2:].isdigit():
                    csv_t23_asns.add(int(tok[2:]))
    dup_asns = csv_t23_asns & rule3_asns
    _require(not dup_asns, f"Rule 3 ASNs duplicated in CSV Tiers 2-3: {sorted(dup_asns)[:10]}")

    print(
        f"VERIFIED PASS: {len(csv_lines):,} IP list items "
        f"({len(v4_ivs):,} IPv4 + {len(v6_ivs):,} IPv6), "
        f"0 overlaps, 0 canary false positives, "
        f"WAF profiles={list(zones_map)}, "
        f"Rule 3={len(rule3_asns)} ASNs (0 safe leaks, 0 CSV duplication), "
        f"tiers={dict(tier_counts)}"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify Cloudflare WAF IP list & 5-rule bundle.")
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=Path(__file__).resolve().parent.parent / "output",
    )
    parser.add_argument("--max-items", type=int, default=9500)
    parser.add_argument("--min-items", type=int, default=5000)
    parser.add_argument("--min-v6", type=int, default=200)
    args = parser.parse_args()

    try:
        verify_outputs(
            out_dir=args.out_dir,
            max_items=args.max_items,
            min_items=args.min_items,
            min_v6=args.min_v6,
        )
    except AssertionError as exc:
        print(f"VERIFICATION FAILED: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
