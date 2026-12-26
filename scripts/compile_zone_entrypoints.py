#!/usr/bin/env python3
"""Offline declarative compiler for titanhold.ca Free-tier Cloudflare phase entrypoints.

Merges zones/<zone>.d/*.json with a live WAF backup (preserving ceh_waf_5 byte-for-byte
on zones that carry it and extracting the live ceh_waf_3 ASN blocklist unless --waf-bundle
is supplied), compresses ceh_waf_1 API-host method exemptions into a single
`http.host in {...}` set alongside explicit path-lock endpoint_exceptions, asserts Free-tier
length, header ordering, BIC prefix, EyeEh E4/E8 GET/HEAD + respect_origin + query_string
cache key, and live-ref superset invariants, and prints cf 1.1 or 1.2 apply commands.

No network calls or Cloudflare tokens are ever used here.
"""

from __future__ import annotations

import argparse
import json
import re
import shlex
import sys
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import apply_hardening as ah
import build_blocklist as bb
import sync_cloudflare as sc

CEH_WAF_1_MAX_CHARS = 3600
CF_EXPR_MAX_CHARS = 4096
DEFAULT_MIN_ASNS = 100
COMPILED_PHASES = (
    "http_request_firewall_custom",
    "http_config_settings",
    "http_request_cache_settings",
    "http_request_transform",
    "http_response_headers_transform",
)
_ASN_SET_RE = re.compile(r"ip\.src\.asnum\s+in\s+\{([0-9\s]+)\}")


def load_zone_fragments(fragments_dir: Path) -> dict:
    files = sorted(fragments_dir.glob("*.json"))
    if not files:
        raise ValueError(f"no JSON fragments found in {fragments_dir}")
    merged: dict = {
        "compact_method_exempt_hosts": [],
        "skip_hosts": [],
        "enforce_rule2_hosts": [],
        "exempt_paths": [],
        "extra_blocked_prefixes": [],
        "endpoint_exceptions": [],
        "extra_rules": [],
        "bic_exempt_endpoints": [],
        "cache_rules": [],
        "request_transform_rules": [],
        "response_headers_rules": [],
    }
    dedup_keys = (
        "compact_method_exempt_hosts",
        "skip_hosts",
        "enforce_rule2_hosts",
        "exempt_paths",
        "extra_blocked_prefixes",
    )
    list_keys = (
        "endpoint_exceptions",
        "extra_rules",
        "bic_exempt_endpoints",
        "cache_rules",
        "request_transform_rules",
        "response_headers_rules",
    )
    for f in files:
        data = json.loads(f.read_text(encoding="utf-8"))
        for key in dedup_keys:
            for item in data.get(key) or []:
                if item not in merged[key]:
                    merged[key].append(item)
        for key in list_keys:
            for item in data.get(key) or []:
                merged[key].append(item)
    return merged


def extract_live_rule_by_ref(backup_payload: dict, ref: str) -> dict:
    rs = backup_payload.get("result") or backup_payload
    for rule in rs.get("rules") or []:
        if rule.get("ref") == ref:
            return {k: v for k, v in rule.items() if k not in ("id", "version", "last_updated")}
    raise ValueError(f"required live rule {ref!r} not found in backup payload")


def extract_live_asns(backup_payload: dict) -> list[int]:
    """Extract sorted ASN integers from live ceh_waf_3 expression in backup_payload."""
    waf3 = extract_live_rule_by_ref(backup_payload, "ceh_waf_3")
    expr = str(waf3.get("expression") or "")
    m = _ASN_SET_RE.search(expr)
    if not m:
        raise ValueError("could not extract ip.src.asnum set from live ceh_waf_3 expression")
    asns = sorted({int(tok) for tok in m.group(1).split()})
    if not asns:
        raise ValueError("extracted ASN set from live ceh_waf_3 is empty")
    return asns


def load_asns_from_bundle(bundle_path: Path) -> list[int]:
    """Load sorted ASN integers from a build_blocklist.py waf_rules_bundle.json file."""
    data = json.loads(bundle_path.read_text(encoding="utf-8"))
    raw = data.get("rule3_asns")
    if isinstance(raw, list) and raw:
        return sorted({int(a) for a in raw})
    raise ValueError(f"no non-empty 'rule3_asns' list found in bundle {bundle_path}")


def verify_live_ref_superset(
    compiled: dict[str, list[dict]],
    live_phase_backups: dict[str, dict],
    allow_drop_refs: set[str] | None = None,
) -> None:
    """Fail closed if any live ceh_* rule ref would be dropped by compiled phases."""
    allowed = allow_drop_refs or set()
    for phase, backup_payload in live_phase_backups.items():
        if phase not in compiled:
            continue
        rs = backup_payload.get("result") or backup_payload
        live_ceh_refs = {
            str(r.get("ref"))
            for r in (rs.get("rules") or [])
            if str(r.get("ref") or "").startswith("ceh_")
        }
        desired_ceh_refs = {
            str(r.get("ref"))
            for r in (compiled.get(phase) or [])
            if str(r.get("ref") or "").startswith("ceh_")
        }
        missing = sorted((live_ceh_refs - desired_ceh_refs) - allowed)
        if missing:
            raise ValueError(
                f"phase {phase} would drop live ceh_* rule ref(s): {', '.join(missing)}"
            )


def load_phase_backups_dir(backups_dir: Path, zone_name: str) -> dict[str, dict]:
    """Discover per-phase backup JSONs inside backups_dir for zone_name."""
    short = zone_name.split(".")[0]
    found: dict[str, dict] = {}
    for phase in COMPILED_PHASES:
        candidates = (
            backups_dir / f"{zone_name}-{phase}-backup.json",
            backups_dir / f"{short}-{phase}-backup.json",
            backups_dir / f"{zone_name}-{phase}.json",
            backups_dir / f"{short}-{phase}.json",
        )
        for cand in candidates:
            if cand.is_file():
                found[phase] = json.loads(cand.read_text(encoding="utf-8"))
                break
    return found


def compile_zone_entrypoints(
    zone_name: str,
    fragments_dir: Path,
    live_waf_backup: dict,
    *,
    base_skip_hosts: list[str] | None = None,
    extra_prefixes: list[str] | None = None,
    asns: list[int] | None = None,
    min_asns: int = DEFAULT_MIN_ASNS,
    list_name: str = "us_ca_untrustworthy",
    live_phase_backups: dict[str, dict] | None = None,
    allow_drop_refs: set[str] | None = None,
) -> dict[str, list[dict]]:
    frag = load_zone_fragments(fragments_dir)
    frag_extra_rules = [dict(r) for r in (frag.get("extra_rules") or [])]
    extra_rules: list[dict] = []
    waf5: dict | None = None
    if frag_extra_rules:
        extra_rules.extend(frag_extra_rules)
    else:
        try:
            waf5 = extract_live_rule_by_ref(live_waf_backup, "ceh_waf_5")
            extra_rules.append(waf5)
        except ValueError:
            waf5 = None
    skip_hosts = list(dict.fromkeys([*(base_skip_hosts or []), *frag["skip_hosts"]]))
    enforce_rule2_hosts = list(dict.fromkeys(frag["enforce_rule2_hosts"]))
    exempt_paths = list(dict.fromkeys(frag["exempt_paths"]))
    resolved_extra_prefixes = (
        list(extra_prefixes)
        if extra_prefixes is not None
        else list(frag["extra_blocked_prefixes"])
    )

    compact_method_hosts = sorted(frag["compact_method_exempt_hosts"])
    for eyeeh_data_host in ("data.eyeeh.ca", "eyeeh-data.titanhold.ca"):
        if eyeeh_data_host in compact_method_hosts:
            raise ValueError(
                f"{eyeeh_data_host} must NOT be in compact_method_exempt_hosts (EyeEh E4/E8 requires GET/HEAD-only)"
            )

    if asns is not None:
        asn_list = sorted({int(a) for a in asns})
    else:
        asn_list = extract_live_asns(live_waf_backup)

    if len(asn_list) < min_asns:
        raise ValueError(
            f"ASN list has only {len(asn_list)} entries (< min_asns={min_asns}); refusing to compile"
        )

    z_cfg = {
        "name": zone_name,
        "waf": {
            "profile": "open_source",
            "allow_zaraz_post": False,
            "skip_hosts": skip_hosts,
            "enforce_rule2_hosts": enforce_rule2_hosts,
            "exempt_paths": exempt_paths,
            "endpoint_exceptions": frag["endpoint_exceptions"],
            "compact_method_exempt_hosts": compact_method_hosts,
            "extra_rules": extra_rules,
        },
        "rum_config_rule": {
            "disable_rum_all": True,
            "bic_exempt_endpoints": frag["bic_exempt_endpoints"],
        },
    }
    bundle = bb.build_waf_rules_bundle(
        waf_blocked_asns=asn_list,
        list_name=list_name,
        generated_utc="offline",
        asndrop_count=0,
        hosting_count=len(asn_list),
        zone_extra_prefixes={zone_name: resolved_extra_prefixes},
        zone_waf_configs={zone_name: z_cfg["waf"]},
    )
    waf_rules = sc.tag_managed_rules(bundle["zones"][zone_name], "waf")

    # Fail-closed WAF invariants
    expected_waf_count = 4 + len(extra_rules)
    if len(waf_rules) != expected_waf_count or len(waf_rules) > 5:
        raise ValueError(f"expected {expected_waf_count} (<=5) WAF rules for {zone_name}, got {len(waf_rules)}")
    if frag_extra_rules:
        for idx, expected_rule in enumerate(frag_extra_rules):
            compiled_rule = waf_rules[4 + idx]
            expected_ref = expected_rule.get("ref") or f"ceh_waf_{5 + idx}"
            if compiled_rule.get("ref") != expected_ref or compiled_rule["expression"] != expected_rule["expression"]:
                raise ValueError(f"{expected_ref} declarative rule mismatch")
    elif waf5 is not None:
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
    if frag["bic_exempt_endpoints"]:
        if [r.get("ref") for r in cfg_rules[:2]] != ["ceh_cfg_1", "ceh_cfg_2"]:
            raise ValueError("http_config_settings must order ceh_cfg_1 strictly before ceh_cfg_2")
        if "*" in str(cfg_rules[1].get("expression") or ""):
            raise ValueError("ceh_cfg_2 expression must not contain literal '*' wildcards")
    else:
        if not cfg_rules or cfg_rules[0].get("ref") != "ceh_cfg_1":
            raise ValueError("http_config_settings must begin with ceh_cfg_1")
    if cfg_rules[0].get("action_parameters", {}).get("disable_rum") is not True:
        raise ValueError("ceh_cfg_1 must enforce disable_rum: true")

    hdr_rules = frag["response_headers_rules"]
    if hdr_rules and hdr_rules[0].get("ref") != "ceh_hdr_1":
        raise ValueError(
            f"http_response_headers_transform must order ceh_hdr_1 strictly first (got {hdr_rules[0].get('ref')!r})"
        )

    # Fail-closed cache TTL & query-string shield invariants for eyeeh-data (EyeEh E4)
    for cr in frag["cache_rules"]:
        if cr.get("ref") == "ceh_cache_eyeeh_data":
            ap = cr.get("action_parameters") or {}
            if ap.get("cache") is not True:
                raise ValueError("ceh_cache_eyeeh_data must set cache = true")
            if (ap.get("edge_ttl") or {}).get("mode") != "respect_origin":
                raise ValueError("ceh_cache_eyeeh_data must set edge_ttl.mode = 'respect_origin'")
            if (ap.get("browser_ttl") or {}).get("mode") != "respect_origin":
                raise ValueError("ceh_cache_eyeeh_data must set browser_ttl.mode = 'respect_origin'")
            qs_excl = (((ap.get("cache_key") or {}).get("custom_key") or {}).get("query_string") or {}).get("exclude") or {}
            if qs_excl.get("all") is not True:
                raise ValueError("ceh_cache_eyeeh_data must set cache_key.custom_key.query_string.exclude.all = true")

    compiled = {
        "http_request_firewall_custom": waf_rules,
        "http_config_settings": cfg_rules,
        "http_request_cache_settings": frag["cache_rules"],
        "http_request_transform": frag["request_transform_rules"],
        "http_response_headers_transform": hdr_rules,
    }
    for phase_name, rules_list in compiled.items():
        for r in rules_list:
            expr = r.get("expression") or ""
            if len(expr) >= CF_EXPR_MAX_CHARS:
                raise ValueError(
                    f"rule {r.get('ref')} in {phase_name} exceeds {CF_EXPR_MAX_CHARS} chars ({len(expr)})"
                )

    backups_to_check = dict(live_phase_backups or {})
    backups_to_check.setdefault("http_request_firewall_custom", live_waf_backup)
    verify_live_ref_superset(compiled, backups_to_check, allow_drop_refs=allow_drop_refs)

    return compiled


def format_cf_commands(
    zone_name: str,
    out_dir: Path,
    cf_version: str,
    phases: list[str] | tuple[str, ...] | None = None,
) -> list[str]:
    safe_zone = bb._validate_wf_host(zone_name, "--zone")
    q_zone = shlex.quote(safe_zone)
    cmds: list[str] = []
    target_phases = COMPILED_PHASES if phases is None else phases
    for phase in target_phases:
        fp = (out_dir / f"{safe_zone}-{phase}.json").as_posix()
        q_fp = shlex.quote(fp)
        if cf_version == "1.1":
            cmds.append(f'cf rulesets entrypoint replace {phase} --zone {q_zone} --validate-only --body "$(cat {q_fp})"')
            cmds.append(f'cf rulesets entrypoint replace {phase} --zone {q_zone} --body "$(cat {q_fp})"')
        else:
            cmds.append(f"cf rulesets entrypoint replace --zone-name {q_zone} --phase {phase} --validate-only --file {q_fp}")
            cmds.append(f"cf rulesets entrypoint replace --zone-name {q_zone} --phase {phase} --file {q_fp}")
    return cmds


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--zone", default="titanhold.ca")
    ap.add_argument("--fragments-dir", type=Path, default=SCRIPTS_DIR.parent / "zones" / "titanhold.ca.d")
    ap.add_argument("--live-backup", type=Path, required=True, help="Live WAF entrypoint backup JSON (preserving ceh_waf_5 and ceh_waf_3 ASNs)")
    ap.add_argument("--live-backups-dir", type=Path, default=None, help="Optional directory containing per-phase live backups for ref-superset checks")
    ap.add_argument("--waf-bundle", type=Path, default=None, help="Optional waf_rules_bundle.json supplying rule3_asns instead of extracting from --live-backup")
    ap.add_argument("--min-asns", type=int, default=DEFAULT_MIN_ASNS, help=f"Minimum ASN count guard (default: {DEFAULT_MIN_ASNS})")
    ap.add_argument("--allow-drop-refs", action="append", default=[], help="Explicitly allow dropping a retired ceh_* rule ref during migration")
    ap.add_argument("--out-dir", type=Path, default=SCRIPTS_DIR.parent / "output")
    ap.add_argument("--cf-cli-version", choices=["1.1", "1.2"], default="1.1")
    args = ap.parse_args(argv)
    safe_zone = bb._validate_wf_host(args.zone, "--zone")

    live_waf = json.loads(args.live_backup.read_text(encoding="utf-8"))
    asns = load_asns_from_bundle(args.waf_bundle) if args.waf_bundle is not None else None
    phase_backups = load_phase_backups_dir(args.live_backups_dir, safe_zone) if args.live_backups_dir is not None else None

    compiled = compile_zone_entrypoints(
        safe_zone,
        args.fragments_dir,
        live_waf,
        asns=asns,
        min_asns=args.min_asns,
        live_phase_backups=phase_backups,
        allow_drop_refs=set(args.allow_drop_refs),
    )
    args.out_dir.mkdir(parents=True, exist_ok=True)
    out_root = args.out_dir.resolve()
    written_phases: list[str] = []
    for phase, rules in compiled.items():
        if not rules:
            continue
        dest = (args.out_dir / f"{safe_zone}-{phase}.json").resolve()
        if not dest.is_relative_to(out_root):
            raise ValueError(f"Refusing to write outside --out-dir: {dest}")
        dest.write_bytes((json.dumps({"rules": rules}, indent=2) + "\n").encode("utf-8"))
        written_phases.append(phase)

    r1_len = len(compiled["http_request_firewall_custom"][0]["expression"])
    r3_expr = compiled["http_request_firewall_custom"][2]["expression"]
    r3_asns = len(extract_live_asns({"rules": compiled["http_request_firewall_custom"]}))
    checked = sorted(set((phase_backups or {}).keys()) | {"http_request_firewall_custom"})
    print(
        f"Compiled {safe_zone}: ceh_waf_1={r1_len} chars (<{CEH_WAF_1_MAX_CHARS}), "
        f"ceh_waf_3={len(r3_expr)} chars ({r3_asns} ASNs), "
        f"ref-superset verified={len(checked)} phase(s)"
    )
    for cmd in format_cf_commands(safe_zone, args.out_dir, args.cf_cli_version, phases=written_phases):
        print(cmd)
    return 0


if __name__ == "__main__":
    sys.exit(main())
