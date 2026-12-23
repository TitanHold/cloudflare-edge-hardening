#!/usr/bin/env python3
"""
Apply declarative Cloudflare Free-plan security, performance, bot, DNS CAA,
Bulk Redirect, and Pages hardening settings from a JSON configuration file.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from sync_cloudflare import (  # noqa: E402
    DEFAULT_BASE_URL,
    CloudflareAPIError,
    CloudflareClient,
    UnmanagedRulesError,
    find_dropped_managed_refs,
    find_unmanaged_rules,
    guard_entrypoint_put,
    tag_managed_rules,
)

ACCOUNT_HEX_RE = re.compile(r"^[0-9a-f]{32}$")
PLACEHOLDER_ACCOUNT_ID = "0" * 32
WIREFILTER_HOST_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*$")
WIREFILTER_PATH_RE = re.compile(r"^/[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]*$")
LIST_NAME_RE = re.compile(r"^[a-z0-9_]{1,50}$")


def _validate_wirefilter_host(host: str) -> str:
    h = host.strip()
    if not h or len(h) > 253 or not WIREFILTER_HOST_RE.match(h):
        raise ValueError(f"Invalid hostname for Wirefilter expression: {host!r}")
    return h


def _validate_wirefilter_path(path: str, label: str = "path") -> str:
    if not path or not WIREFILTER_PATH_RE.match(path) or any(ch in path for ch in ('"', "\\", "{", "}")):
        raise ValueError(f"Invalid Wirefilter {label}: {path!r}")
    return path


def _validate_list_name(name: str) -> str:
    n = name.strip()
    if not LIST_NAME_RE.match(n):
        raise ValueError(f"Invalid Cloudflare list name: {name!r} (expected ^[a-z0-9_]{{1,50}}$)")
    return n


def _resolve_zone_ids(client: CloudflareClient, account_id: str, zone_names: list[str]) -> dict[str, str]:
    found = client.list_account_zones(account_id)
    missing = [name for name in zone_names if name not in found]
    if missing:
        raise CloudflareAPIError(f"Zones not found in account {account_id}: {', '.join(missing)}")
    return found


def _put_zone_entrypoint(
    client: CloudflareClient,
    zone_id: str,
    phase: str,
    payload: dict[str, Any],
    ref_prefix: str,
    force: bool,
    label: str,
    legacy_descriptions: set[str] | None = None,
) -> dict:
    """Full-replace PUT of a zone phase entrypoint, refusing to delete unmanaged rules unless forced."""
    payload = dict(payload, rules=tag_managed_rules(payload["rules"], ref_prefix))
    guard_entrypoint_put(
        client,
        f"/zones/{zone_id}",
        phase,
        payload["rules"],
        force,
        label,
        legacy_descriptions=legacy_descriptions,
    )
    return client.request("PUT", f"/zones/{zone_id}/rulesets/phases/{phase}/entrypoint", payload=payload)["result"]


def _apply_zone_settings(client: CloudflareClient, zone_id: str, settings: dict[str, Any]) -> list[str]:
    applied: list[str] = []
    for setting_id, value in settings.items():
        client.request("PATCH", f"/zones/{zone_id}/settings/{setting_id}", payload={"value": value})
        applied.append(setting_id)
    return applied


def _apply_bot_management(client: CloudflareClient, zone_id: str, bot_cfg: dict[str, Any]) -> dict:
    payload = {k: v for k, v in bot_cfg.items() if v is not None}
    return client.request("PUT", f"/zones/{zone_id}/bot_management", payload=payload)["result"]


def _apply_managed_headers(client: CloudflareClient, zone_id: str, mh_cfg: dict[str, Any]) -> dict | None:
    if "remove_x_powered_by" not in mh_cfg:
        return None
    payload = {
        "managed_response_headers": [
            {"id": "remove_x-powered-by_header", "enabled": bool(mh_cfg["remove_x_powered_by"])},
        ],
    }
    return client.request("PATCH", f"/zones/{zone_id}/managed_headers", payload=payload)["result"]


def _response_headers_legacy_descriptions(headers_cfg: dict[str, str]) -> set[str]:
    """Recognize pre-ref-tagging two-header descriptions ('Set A and B') alongside 'Set A, B'."""
    names = list(headers_cfg)
    if len(names) == 2:
        return {f"Set {names[0]} and {names[1]}"}
    return set()


def _apply_response_headers(
    client: CloudflareClient, zone_id: str, headers_cfg: dict[str, str], force: bool = False, label: str = ""
) -> dict:
    headers_param = {
        name: {"operation": "set", "value": str(val)}
        for name, val in headers_cfg.items()
    }
    payload = {
        "name": "Zone Security Response Headers",
        "description": "Enforce edge security response headers",
        "rules": [
            {
                "action": "rewrite",
                "action_parameters": {"headers": headers_param},
                "description": f"Set {', '.join(headers_cfg)}",
                "enabled": True,
                "expression": "true",
            }
        ],
    }
    return _put_zone_entrypoint(
        client,
        zone_id,
        "http_response_headers_transform",
        payload,
        "hdr",
        force,
        label,
        legacy_descriptions=_response_headers_legacy_descriptions(headers_cfg),
    )


def _apply_rate_limit(
    client: CloudflareClient, zone_id: str, rl_cfg: dict[str, Any], force: bool = False, label: str = ""
) -> dict:
    payload = {
        "name": "Zone Rate Limiting",
        "description": "Free-plan edge rate limit",
        "rules": [
            {
                "action": rl_cfg.get("action", "block"),
                "description": rl_cfg.get("description", "Rate limit excessive requests per IP"),
                "enabled": bool(rl_cfg.get("enabled", True)),
                "expression": rl_cfg.get("expression", "(not cf.client.bot)"),
                "ratelimit": {
                    "characteristics": list(rl_cfg.get("characteristics") or ["cf.colo.id", "ip.src"]),
                    "period": int(rl_cfg.get("period", 10)),
                    "requests_per_period": int(rl_cfg.get("requests_per_period", 100)),
                    "mitigation_timeout": int(rl_cfg.get("mitigation_timeout", 10)),
                },
            }
        ],
    }
    return _put_zone_entrypoint(client, zone_id, "http_ratelimit", payload, "rl", force, label)


def _apply_url_rewrites(
    client: CloudflareClient, zone_id: str, rewrites: list[dict[str, Any]], force: bool = False, label: str = ""
) -> dict:
    rules = []
    for item in rewrites:
        host = _validate_wirefilter_host(str(item["host"]))
        prefix = _validate_wirefilter_path(str(item["target_prefix"]), "target_prefix")
        paths = [_validate_wirefilter_path(str(p), "path") for p in (item.get("paths") or ["/"])]
        paths_expr = " ".join(f'"{p}"' for p in paths)
        rules.append(
            {
                "action": "rewrite",
                "action_parameters": {
                    "uri": {
                        "path": {
                            "expression": f'concat("{prefix}", http.request.uri.path)',
                        }
                    }
                },
                "description": item.get("description", f"Rewrite {host} paths to {prefix}"),
                "enabled": True,
                "expression": f'(http.host eq "{host}" and http.request.uri.path in {{{paths_expr}}})',
            }
        )
    payload = {"name": "default", "description": "Subdomain path rewrites", "rules": rules}
    return _put_zone_entrypoint(client, zone_id, "http_request_transform", payload, "rw", force, label)


def _build_config_rules(rum_cfg: dict[str, Any]) -> list[dict[str, Any]]:
    """Build ordered http_config_settings rules (ceh_cfg_1 first, optional ceh_cfg_2 second)."""
    rules: list[dict[str, Any]] = []
    disable_rum_all = bool(rum_cfg.get("disable_rum_all"))
    allowed_hosts = [
        _validate_wirefilter_host(str(h))
        for h in (rum_cfg.get("allow_auto_rum_hosts") or [])
        if str(h).strip()
    ]
    if disable_rum_all:
        rules.append(
            {
                "action": "set_config",
                "action_parameters": {"disable_rum": True},
                "description": "Disable auto-RUM zone-wide",
                "enabled": True,
                "expression": "true",
            }
        )
    elif allowed_hosts:
        if len(allowed_hosts) == 1:
            expr = f'(http.host ne "{allowed_hosts[0]}")'
        else:
            hosts_expr = " ".join(f'"{h}"' for h in allowed_hosts)
            expr = f"(not http.host in {{{hosts_expr}}})"
        rules.append(
            {
                "action": "set_config",
                "action_parameters": {"disable_rum": True},
                "description": f"Disable zone auto-RUM outside {', '.join(allowed_hosts)}",
                "enabled": True,
                "expression": expr,
            }
        )

    bic_endpoints = rum_cfg.get("bic_exempt_endpoints") or []
    if bic_endpoints:
        ep_clauses: list[str] = []
        ep_hosts: list[str] = []
        for item in bic_endpoints:
            host = _validate_wirefilter_host(str(item["host"]))
            all_paths = bool(item.get("all_paths"))
            raw_paths = [str(p) for p in (item.get("paths") or [])]
            raw_prefixes = [str(p) for p in (item.get("path_prefixes") or [])]
            for p in raw_paths:
                if "*" in p:
                    raise ValueError(
                        f"Wildcard '*' is not supported in Wirefilter exact bic_exempt_endpoints.paths for {host}: {p!r}; "
                        "use path_prefixes instead"
                    )
            for p in raw_prefixes:
                if "*" in p:
                    raise ValueError(
                        f"Wildcard '*' is not supported in bic_exempt_endpoints.path_prefixes for {host}: {p!r}"
                    )
            paths = [_validate_wirefilter_path(p, "bic_exempt_endpoints.paths") for p in raw_paths]
            prefixes = [_validate_wirefilter_path(p, "bic_exempt_endpoints.path_prefixes") for p in raw_prefixes]
            if not all_paths and not paths and not prefixes:
                raise ValueError(
                    f"bic_exempt_endpoints entry for {host} must specify paths, path_prefixes, or all_paths=true"
                )
            ep_hosts.append(host)
            if all_paths:
                ep_clauses.append(f'http.host eq "{host}"')
            else:
                match_parts: list[str] = []
                if len(paths) == 1:
                    match_parts.append(f'http.request.uri.path eq "{paths[0]}"')
                elif paths:
                    paths_expr = " ".join(f'"{p}"' for p in paths)
                    match_parts.append(f"http.request.uri.path in {{{paths_expr}}}")
                for pfx in prefixes:
                    match_parts.append(f'starts_with(http.request.uri.path, "{pfx}")')
                path_expr = match_parts[0] if len(match_parts) == 1 else f"({' or '.join(match_parts)})"
                ep_clauses.append(f'(http.host eq "{host}" and {path_expr})')
        bic_expr = ep_clauses[0] if len(ep_clauses) == 1 else f"({' or '.join(ep_clauses)})"
        rules.append(
            {
                "action": "set_config",
                "action_parameters": {"bic": False, "disable_rum": True},
                "description": f"Disable BIC and auto-RUM on {', '.join(ep_hosts)} API endpoints",
                "enabled": True,
                "expression": bic_expr,
            }
        )
    return rules


def _apply_config_rules(
    client: CloudflareClient, zone_id: str, rum_cfg: dict[str, Any], force: bool = False, label: str = ""
) -> dict | None:
    rules = _build_config_rules(rum_cfg)
    if not rules:
        return None
    payload = {
        "name": "Zone Configuration Rules",
        "description": "Enforce zone auto-RUM and endpoint BIC configuration",
        "rules": rules,
    }
    try:
        return _put_zone_entrypoint(client, zone_id, "http_config_settings", payload, "cfg", force, label)
    except CloudflareAPIError as exc:
        if exc.status_code != 404:
            raise
        create_payload = dict(payload, rules=tag_managed_rules(payload["rules"], "cfg"), kind="zone", phase="http_config_settings")
        return client.request("POST", f"/zones/{zone_id}/rulesets", payload=create_payload)["result"]


_apply_rum_config_rule = _apply_config_rules


def _apply_caa_records(client: CloudflareClient, zone_id: str, zone_name: str, desired: list[dict[str, str]]) -> int:
    # Key on (name, tag, value): the same CAA tag/value on the apex must not hide a
    # missing record on a subdomain (or vice versa). Names are compared case-insensitively
    # without a trailing dot, and "@" means the zone apex.
    def _norm_name(name: str | None) -> str:
        n = (name or zone_name).strip().rstrip(".").lower()
        return zone_name.lower() if n in ("", "@") else n

    existing_keys: set[tuple[str, str, str]] = set()
    page = 1
    while True:
        existing_resp = client.request("GET", f"/zones/{zone_id}/dns_records?type=CAA&per_page=100&page={page}")
        batch = existing_resp.get("result") or []
        for rec in batch:
            data = rec.get("data") or {}
            if "tag" in data and "value" in data:
                existing_keys.add((_norm_name(rec.get("name")), str(data["tag"]), str(data["value"])))
        info = existing_resp.get("result_info") or {}
        total_pages = int(info.get("total_pages") or 1)
        if page >= total_pages or not batch:
            break
        page += 1

    created = 0
    for rec in desired:
        tag = str(rec["tag"])
        val = str(rec["value"])
        name = _norm_name(rec.get("name"))
        if (name, tag, val) in existing_keys:
            continue
        client.request(
            "POST",
            f"/zones/{zone_id}/dns_records",
            payload={
                "type": "CAA",
                "name": name,
                "ttl": int(rec.get("ttl", 1)),
                "data": {"flags": int(rec.get("flags", 0)), "tag": tag, "value": val},
            },
        )
        existing_keys.add((name, tag, val))
        created += 1
    return created


def _apply_bulk_redirects(
    client: CloudflareClient, account_id: str, br_cfg: dict[str, Any], force: bool = False
) -> dict:
    list_name = _validate_list_name(str(br_cfg.get("list_name", "pages_dev_redirects")))
    description = br_cfg.get("description", "Redirect default hostnames to canonical custom domains")
    rs_payload = {
        "name": "Bulk Redirects",
        "description": description,
        "rules": [
            {
                "action": "redirect",
                "action_parameters": {"from_list": {"key": "http.request.full_uri", "name": list_name}},
                "description": br_cfg.get("rule_description", "Redirect *.pages.dev mirrors to custom domains"),
                "enabled": True,
                "expression": f"http.request.full_uri in ${list_name}",
            }
        ],
    }
    rs_payload["rules"] = tag_managed_rules(rs_payload["rules"], "bulkredir")
    # Guard the ACCOUNT-wide entrypoint BEFORE creating or mutating the redirect list so a
    # refused overwrite leaves zero partial mutations behind.
    guard_entrypoint_put(
        client, f"/accounts/{account_id}", "http_request_redirect", rs_payload["rules"], force, f"account {account_id}"
    )

    lists = client.list_rules_lists(account_id)
    target_list = next((lst for lst in lists if lst.get("name") == list_name), None)
    if target_list is None:
        target_list = client.request(
            "POST",
            f"/accounts/{account_id}/rules/lists",
            payload={"name": list_name, "description": description[:500], "kind": "redirect"},
        )["result"]
    elif target_list.get("kind") != "redirect":
        raise CloudflareAPIError(f"List '{list_name}' has kind={target_list.get('kind')!r}, expected 'redirect'")

    items = []
    for redir in br_cfg.get("redirects") or []:
        entry = {
            "source_url": redir["source_url"],
            "target_url": redir["target_url"],
            "status_code": int(redir.get("status_code", 301)),
            "include_subdomains": bool(redir.get("include_subdomains", True)),
            "subpath_matching": bool(redir.get("subpath_matching", True)),
            "preserve_query_string": bool(redir.get("preserve_query_string", True)),
            "preserve_path_suffix": bool(redir.get("preserve_path_suffix", True)),
        }
        items.append({"redirect": entry})

    if items:
        client.sync_items(account_id, target_list["id"], items, batch_size=0)

    try:
        ruleset = client.request(
            "PUT",
            f"/accounts/{account_id}/rulesets/phases/http_request_redirect/entrypoint",
            payload=rs_payload,
        )["result"]
    except CloudflareAPIError as exc:
        if exc.status_code != 404:
            raise
        create_payload = dict(rs_payload, kind="root", phase="http_request_redirect")
        ruleset = client.request("POST", f"/accounts/{account_id}/rulesets", payload=create_payload)["result"]

    return {"list_id": target_list["id"], "redirect_count": len(items), "ruleset_id": ruleset.get("id")}


def _apply_pages_projects(client: CloudflareClient, account_id: str, projects: list[dict[str, str]]) -> list[dict]:
    updated = []
    for proj in projects:
        name = proj["name"]
        compat = proj["compatibility_date"]
        # PATCH only compatibility_date. Echoing the whole GET'd deployment_configs back
        # would resend env_vars, and the API returns secret_text values masked/empty, which
        # can blank or break secrets. The PATCH merges, so other settings are untouched.
        res = client.request(
            "PATCH",
            f"/accounts/{account_id}/pages/projects/{name}",
            payload={
                "deployment_configs": {
                    "production": {"compatibility_date": compat},
                    "preview": {"compatibility_date": compat},
                }
            },
        )["result"]
        updated.append(
            {
                "name": name,
                "production": res.get("deployment_configs", {}).get("production", {}).get("compatibility_date"),
                "preview": res.get("deployment_configs", {}).get("preview", {}).get("compatibility_date"),
            }
        )
    return updated


def _desired_zone_phase_rules(z: dict[str, Any]) -> list[tuple[str, list[dict[str, Any]]]]:
    """Return (phase, tagged_desired_rules) pairs that apply_hardening_config would full-replace on a zone."""
    phases: list[tuple[str, list[dict[str, Any]]]] = []
    if z.get("response_headers"):
        headers_cfg = z["response_headers"]
        phases.append(
            (
                "http_response_headers_transform",
                tag_managed_rules([{"description": f"Set {', '.join(headers_cfg)}"}], "hdr"),
            )
        )
    if z.get("rate_limit"):
        rl_cfg = z["rate_limit"]
        phases.append(
            (
                "http_ratelimit",
                tag_managed_rules(
                    [{"description": rl_cfg.get("description", "Rate limit excessive requests per IP")}], "rl"
                ),
            )
        )
    if z.get("url_rewrites"):
        rw_rules = [
            {
                "description": item.get(
                    "description",
                    f"Rewrite {_validate_wirefilter_host(item['host'])} paths to {_validate_wirefilter_path(item['target_prefix'])}",
                )
            }
            for item in z["url_rewrites"]
        ]
        phases.append(("http_request_transform", tag_managed_rules(rw_rules, "rw")))
    if z.get("rum_config_rule"):
        cfg_rules = _build_config_rules(z["rum_config_rule"])
        if cfg_rules:
            phases.append(("http_config_settings", tag_managed_rules(cfg_rules, "cfg")))
    return phases


def _legacy_zone_phase_descriptions(z: dict[str, Any], phase: str) -> set[str]:
    if phase == "http_response_headers_transform" and z.get("response_headers"):
        return _response_headers_legacy_descriptions(z["response_headers"])
    return set()


def _check_live_unmanaged_hardening(
    client: CloudflareClient,
    account_id: str,
    zones_cfg: list[dict[str, Any]],
    br_cfg: dict[str, Any] | None,
) -> dict[str, list[dict[str, Any]]]:
    """Read-only GET audit of every phase apply_hardening_config would replace; never mutates Cloudflare."""
    zone_names = [z["name"] for z in zones_cfg]
    zone_ids = _resolve_zone_ids(client, account_id, zone_names) if zone_names else {}
    findings: dict[str, list[dict[str, Any]]] = {}
    for z in zones_cfg:
        zname = z["name"]
        zid = zone_ids[zname]
        for phase, desired in _desired_zone_phase_rules(z):
            existing = client.get_phase_entrypoint(f"/zones/{zid}", phase)
            legacy = _legacy_zone_phase_descriptions(z, phase)
            unmanaged = find_unmanaged_rules(existing, desired, legacy_descriptions=legacy)
            dropped_refs = find_dropped_managed_refs(existing, desired)
            if unmanaged:
                print(f"  [UNMANAGED] {zname} ({phase}): {len(unmanaged)} rule(s):")
                for r in unmanaged:
                    print(f"    - id={r.get('id')} action={r.get('action')} description={r.get('description')!r}")
            if dropped_refs:
                print(
                    f"  [DROPPED REF] {zname} ({phase}): "
                    f"live managed ceh_ ref(s) missing from desired payload: {', '.join(dropped_refs)}"
                )
            if unmanaged or dropped_refs:
                findings[f"{zname}:{phase}"] = list(unmanaged) + [
                    {"ref": ref, "dropped": True} for ref in dropped_refs
                ]
    if br_cfg and br_cfg.get("redirects"):
        br_rules = tag_managed_rules(
            [{"description": br_cfg.get("rule_description", "Redirect *.pages.dev mirrors to custom domains")}],
            "bulkredir",
        )
        existing_br = client.get_phase_entrypoint(f"/accounts/{account_id}", "http_request_redirect")
        unmanaged_br = find_unmanaged_rules(existing_br, br_rules)
        dropped_br = find_dropped_managed_refs(existing_br, br_rules)
        if unmanaged_br:
            print(f"  [UNMANAGED] account Bulk Redirects (http_request_redirect): {len(unmanaged_br)} rule(s):")
            for r in unmanaged_br:
                print(f"    - id={r.get('id')} action={r.get('action')} description={r.get('description')!r}")
        if dropped_br:
            print(
                "  [DROPPED REF] account Bulk Redirects (http_request_redirect): "
                f"live managed ceh_ ref(s) missing from desired payload: {', '.join(dropped_br)}"
            )
        if unmanaged_br or dropped_br:
            findings["account:http_request_redirect"] = list(unmanaged_br) + [
                {"ref": ref, "dropped": True} for ref in dropped_br
            ]
    return findings


def apply_hardening_config(
    config: dict[str, Any],
    account_id: str | None = None,
    token: str | None = None,
    dry_run: bool = False,
    base_url: str = DEFAULT_BASE_URL,
    poll_interval: float = 1.5,
    force: bool = False,
    check_live: bool = False,
) -> dict[str, Any]:
    zones_cfg = config.get("zones") or []
    br_cfg = config.get("bulk_redirects")
    pages_cfg = config.get("pages_projects") or []

    if dry_run or check_live:
        summary: dict[str, Any] = {
            "dry_run": True,
            "zones": [],
            "bulk_redirects": 0,
            "pages_projects": [],
            "unmanaged": {},
        }
        print("DRY RUN: Planned Cloudflare hardening operations")
        for z in zones_cfg:
            zname = z["name"]
            ops = [
                k
                for k in (
                    "settings",
                    "bot_management",
                    "managed_headers",
                    "response_headers",
                    "rate_limit",
                    "url_rewrites",
                    "rum_config_rule",
                    "caa_records",
                )
                if z.get(k)
            ]
            summary["zones"].append({"name": zname, "operations": ops})
            print(f"  Zone {zname}: {', '.join(ops) or 'none'}")
        if br_cfg and br_cfg.get("redirects"):
            summary["bulk_redirects"] = len(br_cfg["redirects"])
            print(f"  Account Bulk Redirects ({br_cfg.get('list_name', 'pages_dev_redirects')}): {len(br_cfg['redirects'])} rules")
        if pages_cfg:
            summary["pages_projects"] = [p["name"] for p in pages_cfg]
            print(f"  Pages Projects: {', '.join(summary['pages_projects'])}")
        if check_live:
            resolved_token = (token or os.environ.get("CLOUDFLARE_API_TOKEN", "")).strip()
            if not resolved_token:
                raise ValueError("Missing Cloudflare API token for --check-live. Set CLOUDFLARE_API_TOKEN or pass --token.")
            client = CloudflareClient(token=resolved_token, base_url=base_url, poll_interval=poll_interval)
            cfg_acc = (config.get("account_id") or "").strip()
            resolved_acc = (account_id or os.environ.get("CLOUDFLARE_ACCOUNT_ID", "")).strip()
            if not resolved_acc and cfg_acc and cfg_acc != PLACEHOLDER_ACCOUNT_ID and ACCOUNT_HEX_RE.match(cfg_acc):
                resolved_acc = cfg_acc
            if not resolved_acc:
                resolved_acc = client.discover_account_id()
            findings = _check_live_unmanaged_hardening(client, resolved_acc, zones_cfg, br_cfg)
            summary["unmanaged"] = findings
            if findings and not force:
                raise UnmanagedRulesError(
                    f"Live preflight found unmanaged rules in {len(findings)} phase(s): {', '.join(findings)}"
                )
            if findings:
                print(f"  Live preflight WARNING (--force): {len(findings)} phase(s) have unmanaged rules.")
            else:
                print("  Live preflight OK: 0 unmanaged rules across all configured phases.")
        return summary

    resolved_token = (token or os.environ.get("CLOUDFLARE_API_TOKEN", "")).strip()
    if not resolved_token:
        raise ValueError("Missing Cloudflare API token. Set CLOUDFLARE_API_TOKEN or pass --token.")

    client = CloudflareClient(token=resolved_token, base_url=base_url, poll_interval=poll_interval)

    cfg_acc = (config.get("account_id") or "").strip()
    resolved_acc = (account_id or os.environ.get("CLOUDFLARE_ACCOUNT_ID", "")).strip()
    if not resolved_acc and cfg_acc and cfg_acc != PLACEHOLDER_ACCOUNT_ID and ACCOUNT_HEX_RE.match(cfg_acc):
        resolved_acc = cfg_acc
    if not resolved_acc:
        resolved_acc = client.discover_account_id()

    zone_names = [z["name"] for z in zones_cfg]
    zone_ids = _resolve_zone_ids(client, resolved_acc, zone_names) if zone_names else {}

    # Preflight all configured phases BEFORE applying any mutation so an unmanaged ruleset on a
    # later zone or account Bulk Redirects never leaves earlier zones partially mutated.
    if not force:
        findings = _check_live_unmanaged_hardening(client, resolved_acc, zones_cfg, br_cfg)
        if findings:
            raise UnmanagedRulesError(
                f"Preflight found unmanaged rules in {len(findings)} phase(s): {', '.join(findings)}"
            )

    report: dict[str, Any] = {"account_id": resolved_acc, "zones": {}, "bulk_redirects": None, "pages_projects": []}
    for z in zones_cfg:
        zname = z["name"]
        zid = zone_ids[zname]
        zres: dict[str, Any] = {"zone_id": zid}
        if z.get("settings"):
            zres["settings"] = _apply_zone_settings(client, zid, z["settings"])
        if z.get("bot_management"):
            zres["bot_management"] = _apply_bot_management(client, zid, z["bot_management"])
        if z.get("managed_headers"):
            zres["managed_headers"] = _apply_managed_headers(client, zid, z["managed_headers"])
        if z.get("response_headers"):
            zres["response_headers"] = _apply_response_headers(client, zid, z["response_headers"], force, zname).get("id")
        if z.get("rate_limit"):
            zres["rate_limit"] = _apply_rate_limit(client, zid, z["rate_limit"], force, zname).get("id")
        if z.get("url_rewrites"):
            zres["url_rewrites"] = len(z["url_rewrites"])
            _apply_url_rewrites(client, zid, z["url_rewrites"], force, zname)
        if z.get("rum_config_rule"):
            res_rum = _apply_config_rules(client, zid, z["rum_config_rule"], force, zname)
            zres["rum_config_rule"] = res_rum.get("id") if res_rum else None
        if z.get("caa_records"):
            zres["caa_created"] = _apply_caa_records(client, zid, zname, z["caa_records"])
        report["zones"][zname] = zres
        print(f"HARDENED {zname} (zone_id={zid}): {json.dumps(zres)}")

    if br_cfg and br_cfg.get("redirects"):
        report["bulk_redirects"] = _apply_bulk_redirects(client, resolved_acc, br_cfg, force)
        print(f"BULK REDIRECTS: {json.dumps(report['bulk_redirects'])}")

    if pages_cfg:
        report["pages_projects"] = _apply_pages_projects(client, resolved_acc, pages_cfg)
        print(f"PAGES PROJECTS: {json.dumps(report['pages_projects'])}")

    return report


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Apply declarative Cloudflare Free-plan security, performance, DNS CAA, Redirect, and Pages hardening."
    )
    parser.add_argument("--config", type=Path, required=True, help="Path to JSON configuration file")
    parser.add_argument("--account-id", default=None, help="Cloudflare Account ID (overrides config / env var)")
    parser.add_argument("--token", default=None, help="Cloudflare API Token (defaults to CLOUDFLARE_API_TOKEN)")
    parser.add_argument("--dry-run", action="store_true", help="Print planned changes without calling Cloudflare API")
    parser.add_argument(
        "--check-live",
        action="store_true",
        help="Read-only live preflight (GET only): inspect configured phases and report any unmanaged rules without mutating Cloudflare",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Replace rulesets even if they hold rules this toolkit does not manage (those rules will be deleted)",
    )
    parser.add_argument("--base-url", default=DEFAULT_BASE_URL, help=argparse.SUPPRESS)
    args = parser.parse_args()

    try:
        if not args.config.exists():
            raise FileNotFoundError(f"Config file not found: {args.config}")
        cfg = json.loads(args.config.read_text(encoding="utf-8"))
        apply_hardening_config(
            config=cfg,
            account_id=args.account_id,
            token=args.token,
            dry_run=args.dry_run,
            base_url=args.base_url,
            force=args.force,
            check_live=args.check_live,
        )
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
