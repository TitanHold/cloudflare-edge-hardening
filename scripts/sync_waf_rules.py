#!/usr/bin/env python3
"""
Deploy the generated 5-rule Free-plan Cloudflare WAF Custom Rules bundle
(`output/waf_rules_bundle.json`) to target Cloudflare zones via the Rulesets API.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from sync_cloudflare import (  # noqa: E402
    DEFAULT_BASE_URL,
    CloudflareClient,
    UnmanagedRulesError,
    find_dropped_managed_refs,
    find_unmanaged_rules,
    guard_entrypoint_put,
    tag_managed_rules,
)

WAF_PHASE = "http_request_firewall_custom"


def cf_request(
    token: str,
    method: str,
    path: str,
    payload: object | None = None,
    base_url: str = DEFAULT_BASE_URL,
) -> dict:
    """Single Cloudflare API call with the shared client's retry/backoff handling."""
    return CloudflareClient(token=token, base_url=base_url, timeout=30).request(method, path, payload=payload)


def resolve_target_zones(
    zone_names: list[str] | None,
    config_path: Path | None,
) -> list[str]:
    ordered: list[str] = []
    if config_path is not None:
        if not config_path.exists():
            raise FileNotFoundError(f"Config file not found: {config_path}")
        cfg = json.loads(config_path.read_text(encoding="utf-8"))
        for z in cfg.get("zones") or []:
            name = (z.get("name") or "").strip()
            if name and name not in ordered:
                ordered.append(name)
    for name in zone_names or []:
        cleaned = name.strip()
        if cleaned and cleaned not in ordered:
            ordered.append(cleaned)
    if not ordered:
        raise ValueError("No target zones specified. Pass --zones <zone...> or --config <config.json>.")
    return ordered


def sync_waf_rules(
    bundle_path: Path,
    zone_names: list[str],
    account_id: str | None = None,
    token: str | None = None,
    dry_run: bool = False,
    base_url: str = DEFAULT_BASE_URL,
    force: bool = False,
    check_live: bool = False,
) -> dict[str, list[dict]]:
    if not bundle_path.exists():
        raise FileNotFoundError(f"WAF bundle not found: {bundle_path}")

    bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
    zones_cfg: dict[str, list[dict]] = bundle.get("zones") or {}

    resolved_rules: dict[str, tuple[str, list[dict]]] = {}
    for zname in zone_names:
        if zname in zones_cfg:
            profile_name = zname
            rules = zones_cfg[zname]
        elif "default" in zones_cfg:
            profile_name = "default"
            rules = zones_cfg["default"]
        else:
            raise KeyError(
                f"Neither {zname!r} nor 'default' profile present in {bundle_path} (available: {list(zones_cfg)})"
            )

        if not rules:
            raise ValueError(f"Zone {zname} ({profile_name}) has no rules; refusing to wipe its WAF custom rules")
        if len(rules) > 5:
            raise ValueError(f"Zone {zname} ({profile_name}) has {len(rules)} rules (exceeds Free-plan cap of 5)")
        for idx, r in enumerate(rules, 1):
            elen = len(r["expression"])
            if elen >= 4096:
                raise ValueError(f"{zname} ({profile_name}) rule #{idx} expression length {elen} >= 4096 limit")
        resolved_rules[zname] = (profile_name, rules)

    if dry_run or check_live:
        print(
            f"DRY RUN: {bundle_path} (generated {bundle.get('generated_utc')}, "
            f"Rule 3 ASNs={bundle.get('rule3_asn_count')})"
        )
        for zname, (profile_name, rules) in resolved_rules.items():
            print(f"  Zone: {zname} (profile={profile_name}, {len(rules)} rules)")
            for idx, r in enumerate(rules, 1):
                print(f"    [{idx}] action={r['action']:17s} len={len(r['expression']):4d} | {r['description']}")
        if check_live:
            resolved_token = (token or os.environ.get("CLOUDFLARE_API_TOKEN", "")).strip()
            resolved_account = (account_id or os.environ.get("CLOUDFLARE_ACCOUNT_ID", "")).strip()
            if not resolved_token:
                raise ValueError("Missing CLOUDFLARE_API_TOKEN or --token for --check-live")
            if not resolved_account:
                raise ValueError("Missing CLOUDFLARE_ACCOUNT_ID or --account-id for --check-live")
            client = CloudflareClient(token=resolved_token, base_url=base_url, timeout=30)
            zone_id_map = client.list_account_zones(resolved_account)
            findings: list[str] = []
            for zname, (_, rules) in resolved_rules.items():
                if zname not in zone_id_map:
                    raise RuntimeError(f"Zone {zname!r} not found in account {resolved_account}")
                existing = client.get_phase_entrypoint(f"/zones/{zone_id_map[zname]}", WAF_PHASE)
                managed_rules = tag_managed_rules(rules, "waf")
                unmanaged = find_unmanaged_rules(existing, managed_rules)
                dropped_refs = find_dropped_managed_refs(existing, managed_rules)
                if unmanaged:
                    print(f"  [UNMANAGED] {zname} ({WAF_PHASE}): {len(unmanaged)} rule(s):")
                    for r in unmanaged:
                        print(f"    - id={r.get('id')} action={r.get('action')} description={r.get('description')!r}")
                if dropped_refs:
                    print(
                        f"  [DROPPED REF] {zname} ({WAF_PHASE}): "
                        f"live managed ceh_ ref(s) missing from desired payload: {', '.join(dropped_refs)}"
                    )
                if unmanaged or dropped_refs:
                    findings.append(zname)
            if findings and not force:
                raise UnmanagedRulesError(f"Live WAF preflight found unmanaged/dropped rules in zone(s): {', '.join(findings)}")
            if findings:
                print(f"  Live WAF preflight WARNING (--force): {len(findings)} zone(s) have unmanaged or dropped custom WAF rules.")
            else:
                print("  Live WAF preflight OK: 0 unmanaged custom WAF rules.")
        return {z: rules for z, (_, rules) in resolved_rules.items()}

    resolved_token = (token or os.environ.get("CLOUDFLARE_API_TOKEN", "")).strip()
    resolved_account = (account_id or os.environ.get("CLOUDFLARE_ACCOUNT_ID", "")).strip()
    if not resolved_token:
        raise ValueError("Missing CLOUDFLARE_API_TOKEN or --token")
    if not resolved_account:
        raise ValueError("Missing CLOUDFLARE_ACCOUNT_ID or --account-id")

    client = CloudflareClient(token=resolved_token, base_url=base_url, timeout=30)
    zone_id_map = client.list_account_zones(resolved_account)

    # Preflight ALL target zones before issuing any PUT so a missing zone or
    # unmanaged rule on a later zone never leaves earlier zones partially updated.
    missing_zones = [zname for zname in resolved_rules if zname not in zone_id_map]
    if missing_zones:
        raise RuntimeError(f"Zone(s) not found in account {resolved_account}: {', '.join(missing_zones)}")

    prepared: list[tuple[str, str, str, list[dict]]] = []
    for zname, (profile_name, rules) in resolved_rules.items():
        zid = zone_id_map[zname]
        managed_rules = tag_managed_rules(rules, "waf")
        # A full-replace PUT deletes every rule in the phase, including dashboard-made ones.
        guard_entrypoint_put(client, f"/zones/{zid}", WAF_PHASE, managed_rules, force, zname)
        prepared.append((zname, profile_name, zid, managed_rules))

    deployed: dict[str, list[dict]] = {}
    for zname, profile_name, zid, managed_rules in prepared:
        payload = {
            "name": "default",
            "rules": managed_rules,
        }
        res = client.request(
            "PUT",
            f"/zones/{zid}/rulesets/phases/{WAF_PHASE}/entrypoint",
            payload=payload,
        )
        rules_out = (res.get("result") or {}).get("rules") or []
        deployed[zname] = rules_out
        print(f"DEPLOYED {zname} (zone_id={zid}, profile={profile_name}): {len(rules_out)} WAF custom rules active")
        for idx, r in enumerate(rules_out, 1):
            print(
                f"  [{idx}] id={r.get('id')} action={r.get('action'):17s} "
                f"enabled={r.get('enabled')} | {r.get('description')}"
            )
    return deployed


def main() -> int:
    parser = argparse.ArgumentParser(description="Deploy 5-rule WAF custom ruleset bundle to Cloudflare zones.")
    parser.add_argument(
        "--bundle",
        type=Path,
        default=Path(__file__).resolve().parent.parent / "output" / "waf_rules_bundle.json",
        help="Path to waf_rules_bundle.json",
    )
    parser.add_argument(
        "--zones",
        nargs="*",
        default=None,
        help="Target Cloudflare zone names (falls back to 'default' bundle profile if no per-zone override exists)",
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=None,
        help="Optional config JSON containing zones[].name (used if --zones is omitted or in addition to --zones)",
    )
    parser.add_argument("--account-id", default=None, help="Cloudflare Account ID")
    parser.add_argument("--token", default=None, help="Cloudflare API Token")
    parser.add_argument("--dry-run", action="store_true", help="Validate bundle without calling Cloudflare API")
    parser.add_argument(
        "--check-live",
        action="store_true",
        help="Read-only live preflight (GET only): inspect live custom WAF rules and report unmanaged rules without mutating Cloudflare",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Replace the WAF custom ruleset even if it holds rules this toolkit does not manage (they will be deleted)",
    )
    args = parser.parse_args()

    try:
        zones = resolve_target_zones(args.zones, args.config)
        sync_waf_rules(
            bundle_path=args.bundle,
            zone_names=zones,
            account_id=args.account_id,
            token=args.token,
            dry_run=args.dry_run,
            force=args.force,
            check_live=args.check_live,
        )
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
