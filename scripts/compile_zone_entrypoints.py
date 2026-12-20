#!/usr/bin/env python3
"""Offline declarative compiler for titanhold.ca Free-tier Cloudflare phase entrypoints.

Merges zones/titanhold.ca.d/*.json with a live WAF backup (to preserve ceh_waf_5 byte-for-byte),
compresses ceh_waf_1 static-origin method exemptions into a single `http.host in {...}` set,
asserts Free-tier length and respect_origin TTL invariants, and prints cf 1.1 or 1.2 apply commands.

No network calls or Cloudflare tokens are ever used here.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import apply_hardening as ah
import build_blocklist as bb
import sync_cloudflare as sc

CEH_WAF_1_MAX_CHARS = 2400
CF_EXPR_MAX_CHARS = 4096


def load_zone_fragments(fragments_dir: Path) -> dict:
    files = sorted(fragments_dir.glob("*.json"))
    if not files:
        raise ValueError(f"no JSON fragments found in {fragments_dir}")
    merged: dict = {
        "compact_method_exempt_hosts": [],
        "skip_hosts": [],
        "exempt_paths": [],
        "bic_exempt_endpoints": [],
        "cache_rules": [],
        "request_transform_rules": [],
        "response_headers_rules": [],
    }
    for f in files:
        data = json.loads(f.read_text(encoding="utf-8"))
        for key in (
            "compact_method_exempt_hosts",
            "skip_hosts",
            "exempt_paths",
            "bic_exempt_endpoints",
            "cache_rules",
            "request_transform_rules",
            "response_headers_rules",
        ):
            for item in data.get(key) or []:
                if key in ("compact_method_exempt_hosts", "skip_hosts", "exempt_paths"):
                    if item not in merged[key]:
                        merged[key].append(item)
                else:
                    merged[key].append(item)
    return merged


def extract_live_rule_by_ref(backup_payload: dict, ref: str) -> dict:
    rs = backup_payload.get("result") or backup_payload
    for rule in rs.get("rules") or []:
        if rule.get("ref") == ref:
            return {k: v for k, v in rule.items() if k not in ("id", "version", "last_updated")}
    raise ValueError(f"required live rule {ref!r} not found in backup payload")


def compile_zone_entrypoints(
    zone_name: str,
    fragments_dir: Path,
    live_waf_backup: dict,
    *,
    base_skip_hosts: list[str] | None = None,
    extra_prefixes: list[str] | None = None,
    asns: list[int] | None = None,
    list_name: str = "us_ca_untrustworthy",
) -> dict[str, list[dict]]:
    frag = load_zone_fragments(fragments_dir)
    waf5 = extract_live_rule_by_ref(live_waf_backup, "ceh_waf_5")
    skip_hosts = list(dict.fromkeys([*(base_skip_hosts or ["agy-ssh.titanhold.ca"]), *frag["skip_hosts"]]))
    exempt_paths = list(dict.fromkeys(["/.well-known/mta-sts.txt", *frag["exempt_paths"]]))

    z_cfg = {
        "name": zone_name,
        "waf": {
            "profile": "open_source",
            "allow_zaraz_post": False,
            "skip_hosts": skip_hosts,
            "exempt_paths": exempt_paths,
            "compact_method_exempt_hosts": sorted(frag["compact_method_exempt_hosts"]),
            "extra_rules": [waf5],
        },
        "rum_config_rule": {
            "disable_rum_all": True,
            "bic_exempt_endpoints": frag["bic_exempt_endpoints"],
        },
    }
    asn_list = sorted(asns) if asns is not None else [14061, 16276, 24940]
    bundle = bb.build_waf_rules_bundle(
        waf_blocked_asns=asn_list,
        list_name=list_name,
        generated_utc="offline",
        asndrop_count=0,
        hosting_count=len(asn_list),
        zone_extra_prefixes={zone_name: extra_prefixes if extra_prefixes is not None else ["/scripts/"]},
        zone_waf_configs={zone_name: z_cfg["waf"]},
    )
    waf_rules = sc.tag_managed_rules(bundle["zones"][zone_name], "waf")

    # Fail-closed WAF invariants
    if len(waf_rules) != 5:
        raise ValueError(f"expected exactly 5 WAF rules for {zone_name}, got {len(waf_rules)}")
    if waf_rules[4].get("ref") != "ceh_waf_5" or waf_rules[4]["expression"] != waf5["expression"]:
        raise ValueError("ceh_waf_5 byte-equality assertion failed")
    for r in waf_rules:
        if len(r["expression"]) >= CF_EXPR_MAX_CHARS:
            raise ValueError(f"rule {r.get('ref')} exceeds {CF_EXPR_MAX_CHARS} chars ({len(r['expression'])})")
    if len(waf_rules[0]["expression"]) >= CEH_WAF_1_MAX_CHARS:
        raise ValueError(
            f"ceh_waf_1 length {len(waf_rules[0]['expression'])} >= {CEH_WAF_1_MAX_CHARS} target"
        )

    cfg_rules = dict(ah._desired_zone_phase_rules(z_cfg))["http_config_settings"]
    if [r.get("ref") for r in cfg_rules[:2]] != ["ceh_cfg_1", "ceh_cfg_2"]:
        raise ValueError("http_config_settings must order ceh_cfg_1 strictly before ceh_cfg_2")
    if cfg_rules[0].get("action_parameters", {}).get("disable_rum") is not True:
        raise ValueError("ceh_cfg_1 must enforce disable_rum: true")

    # Fail-closed cache TTL invariant for eyeeh-data
    for cr in frag["cache_rules"]:
        if cr.get("ref") == "ceh_cache_eyeeh_data":
            ap = cr.get("action_parameters") or {}
            if (ap.get("edge_ttl") or {}).get("mode") != "respect_origin":
                raise ValueError("ceh_cache_eyeeh_data must set edge_ttl.mode = 'respect_origin'")
            if (ap.get("browser_ttl") or {}).get("mode") != "respect_origin":
                raise ValueError("ceh_cache_eyeeh_data must set browser_ttl.mode = 'respect_origin'")

    return {
        "http_request_firewall_custom": waf_rules,
        "http_config_settings": cfg_rules,
        "http_request_cache_settings": frag["cache_rules"],
        "http_request_transform": frag["request_transform_rules"],
        "http_response_headers_transform": frag["response_headers_rules"],
    }


def format_cf_commands(zone_name: str, out_dir: Path, cf_version: str) -> list[str]:
    cmds: list[str] = []
    for phase in (
        "http_request_firewall_custom",
        "http_config_settings",
        "http_request_cache_settings",
        "http_request_transform",
        "http_response_headers_transform",
    ):
        fp = (out_dir / f"{zone_name}-{phase}.json").as_posix()
        if cf_version == "1.1":
            cmds.append(f'cf rulesets entrypoint replace {phase} --zone {zone_name} --validate-only --body "$(cat {fp})"')
            cmds.append(f'cf rulesets entrypoint replace {phase} --zone {zone_name} --body "$(cat {fp})"')
        else:
            cmds.append(f"cf rulesets entrypoint replace --zone-name {zone_name} --phase {phase} --validate-only --file {fp}")
            cmds.append(f"cf rulesets entrypoint replace --zone-name {zone_name} --phase {phase} --file {fp}")
    return cmds


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--zone", default="titanhold.ca")
    ap.add_argument("--fragments-dir", type=Path, default=SCRIPTS_DIR.parent / "zones" / "titanhold.ca.d")
    ap.add_argument("--live-backup", type=Path, required=True, help="Live WAF entrypoint backup JSON (preserving ceh_waf_5)")
    ap.add_argument("--out-dir", type=Path, default=SCRIPTS_DIR.parent / "output")
    ap.add_argument("--cf-cli-version", choices=["1.1", "1.2"], default="1.1")
    args = ap.parse_args(argv)

    live_waf = json.loads(args.live_backup.read_text(encoding="utf-8"))
    compiled = compile_zone_entrypoints(args.zone, args.fragments_dir, live_waf)
    args.out_dir.mkdir(parents=True, exist_ok=True)
    for phase, rules in compiled.items():
        if not rules:
            continue
        dest = args.out_dir / f"{args.zone}-{phase}.json"
        dest.write_bytes((json.dumps({"rules": rules}, indent=2) + "\n").encode("utf-8"))
    print(f"Compiled {args.zone}: ceh_waf_1={len(compiled['http_request_firewall_custom'][0]['expression'])} chars (<{CEH_WAF_1_MAX_CHARS})")
    for cmd in format_cf_commands(args.zone, args.out_dir, args.cf_cli_version):
        print(cmd)
    return 0


if __name__ == "__main__":
    sys.exit(main())
