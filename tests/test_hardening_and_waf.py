#!/usr/bin/env python3
"""
Unit & mock-server integration tests for build_waf_rules_bundle,
sync_waf_rules, and apply_hardening.
"""

from __future__ import annotations

import copy
import http.server
import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

ROOT_DIR = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = ROOT_DIR / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import apply_hardening as ah
import build_blocklist as bb
import sync_cloudflare as sc
import sync_waf_rules as swr


class MockHardeningState:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.calls: list[tuple[str, str, object]] = []
        self.lists: dict[str, dict] = {}
        self.bulk_ops: dict[str, int] = {}
        self.op_counter = 0
        self.pages: dict[str, dict] = {
            "example-site": {
                "name": "example-site",
                "deployment_configs": {
                    "production": {
                        "compatibility_date": "2025-01-01",
                        "env_vars": {
                            "KEEP_ME": {"type": "plain_text", "value": "yes"},
                            "API_SECRET": {"type": "secret_text", "value": "s3cr3t-real-value"},
                        },
                    },
                    "preview": {"compatibility_date": "2025-01-01"},
                },
            },
            "docs-example": {
                "name": "docs-example",
                "deployment_configs": {
                    "production": {"compatibility_date": "2025-01-01"},
                    "preview": {"compatibility_date": "2025-01-01"},
                },
            },
        }
        self.caa_records: dict[str, list[dict]] = {
            "zone_example_001": [{"id": "caa_1", "type": "CAA", "data": {"flags": 0, "tag": "issue", "value": "letsencrypt.org"}}],
            "zone_app_002": [],
        }
        self.has_config_ruleset: set[str] = set()
        # Live phase entrypoints keyed by "<scope path>|<phase>", e.g. "/zones/zone_example_001|http_ratelimit"
        self.entrypoints: dict[str, dict] = {}
        self.zones = [
            {"id": "zone_example_001", "name": "example.com"},
            {"id": "zone_app_002", "name": "app.example.com"},
        ]
        self.zones_per_page: int | None = None  # set to force pagination of GET /zones


def _masked_project(project: dict) -> dict:
    """Mimic the Pages API: secret_text env var values are never returned by GET."""
    out = copy.deepcopy(project)
    for env in (out.get("deployment_configs") or {}).values():
        for var in (env.get("env_vars") or {}).values():
            if var.get("type") == "secret_text":
                var["value"] = ""
    return out


def _merge_deployment_configs(current: dict, patch: dict) -> dict:
    """Mimic the Pages API PATCH: per-environment keys merge; env_vars merge by name."""
    merged = copy.deepcopy(current)
    for env_name, env_patch in (patch or {}).items():
        env = merged.setdefault(env_name, {})
        for key, val in env_patch.items():
            if key == "env_vars" and isinstance(val, dict):
                env.setdefault("env_vars", {}).update(copy.deepcopy(val))
            else:
                env[key] = copy.deepcopy(val)
    return merged


def make_mock_handler(state: MockHardeningState):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def _send_json(self, code: int, payload: dict) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _read_json(self):
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b""
            return json.loads(raw.decode("utf-8")) if raw else None

        def do_GET(self) -> None:
            split = urlsplit(self.path)
            path = split.path
            query = parse_qs(split.query)
            with state.lock:
                state.calls.append(("GET", path, None))
                if path == "/zones":
                    zones = state.zones
                    per_page = state.zones_per_page or len(zones) or 1
                    page = int((query.get("page") or ["1"])[0])
                    total_pages = max(1, (len(zones) + per_page - 1) // per_page)
                    chunk = zones[(page - 1) * per_page : page * per_page]
                    self._send_json(
                        200,
                        {
                            "success": True,
                            "result": chunk,
                            "result_info": {"page": page, "per_page": per_page, "total_pages": total_pages, "total_count": len(zones)},
                        },
                    )
                    return
                parts = path.strip("/").split("/")
                if len(parts) == 6 and parts[2:4] == ["rulesets", "phases"] and parts[5] == "entrypoint":
                    key = f"/{parts[0]}/{parts[1]}|{parts[4]}"
                    if key in state.entrypoints:
                        self._send_json(200, {"success": True, "result": state.entrypoints[key]})
                    else:
                        self._send_json(404, {"success": False, "errors": [{"code": 10003, "message": "No entrypoint"}]})
                    return
                if len(parts) == 3 and parts[0] == "zones" and parts[2] == "dns_records":
                    zid = parts[1]
                    self._send_json(200, {"success": True, "result": state.caa_records.get(zid, [])})
                    return
                if len(parts) == 4 and parts[0] == "accounts" and parts[2:] == ["rules", "lists"]:
                    self._send_json(200, {"success": True, "result": list(state.lists.values())})
                    return
                if len(parts) == 6 and parts[2:5] == ["rules", "lists", "bulk_operations"]:
                    op_id = parts[5]
                    state.bulk_ops[op_id] = state.bulk_ops.get(op_id, 0) + 1
                    st = "completed" if state.bulk_ops[op_id] >= 2 else "running"
                    self._send_json(200, {"success": True, "result": {"id": op_id, "status": st}})
                    return
                if len(parts) == 5 and parts[0] == "accounts" and parts[2:4] == ["pages", "projects"]:
                    pname = parts[4]
                    self._send_json(200, {"success": True, "result": _masked_project(state.pages[pname])})
                    return
            self._send_json(404, {"success": False, "errors": [{"message": f"Unhandled GET {path}"}]})

        def do_PATCH(self) -> None:
            path = self.path.split("?", 1)[0]
            body = self._read_json()
            with state.lock:
                state.calls.append(("PATCH", path, body))
                parts = path.strip("/").split("/")
                if len(parts) == 4 and parts[0] == "zones" and parts[2] == "settings":
                    self._send_json(200, {"success": True, "result": {"id": parts[3], "value": body["value"]}})
                    return
                if len(parts) == 3 and parts[0] == "zones" and parts[2] == "managed_headers":
                    self._send_json(200, {"success": True, "result": body})
                    return
                if len(parts) == 5 and parts[0] == "accounts" and parts[2:4] == ["pages", "projects"]:
                    pname = parts[4]
                    state.pages[pname]["deployment_configs"] = _merge_deployment_configs(
                        state.pages[pname]["deployment_configs"], body["deployment_configs"]
                    )
                    self._send_json(200, {"success": True, "result": _masked_project(state.pages[pname])})
                    return
            self._send_json(404, {"success": False, "errors": [{"message": f"Unhandled PATCH {path}"}]})

        def do_PUT(self) -> None:
            path = self.path.split("?", 1)[0]
            body = self._read_json()
            with state.lock:
                state.calls.append(("PUT", path, body))
                parts = path.strip("/").split("/")
                if len(parts) == 3 and parts[0] == "zones" and parts[2] == "bot_management":
                    self._send_json(200, {"success": True, "result": body})
                    return
                if len(parts) == 6 and parts[0] == "zones" and parts[2:4] == ["rulesets", "phases"] and parts[5] == "entrypoint":
                    zid, phase = parts[1], parts[4]
                    if phase == "http_config_settings" and zid not in state.has_config_ruleset:
                        self._send_json(404, {"success": False, "errors": [{"code": 10003, "message": "No entrypoint"}]})
                        return
                    rules = [dict(r, id=f"rule_{phase}_{i}", enabled=r.get("enabled", True)) for i, r in enumerate(body.get("rules", []), 1)]
                    result = {"id": f"rs_{phase}_{zid}", "rules": rules}
                    state.entrypoints[f"/zones/{zid}|{phase}"] = result
                    self._send_json(200, {"success": True, "result": result})
                    return
                if len(parts) == 6 and parts[2:4] == ["rules", "lists"] and parts[5] == "items":
                    state.op_counter += 1
                    op_id = f"op_{state.op_counter:028d}"
                    state.bulk_ops[op_id] = 0
                    self._send_json(200, {"success": True, "result": {"operation_id": op_id}})
                    return
                if len(parts) == 6 and parts[0] == "accounts" and parts[2:4] == ["rulesets", "phases"] and parts[5] == "entrypoint":
                    result = {"id": "rs_acc_redirect", "rules": body.get("rules", [])}
                    state.entrypoints[f"/accounts/{parts[1]}|{parts[4]}"] = result
                    self._send_json(200, {"success": True, "result": result})
                    return
            self._send_json(404, {"success": False, "errors": [{"message": f"Unhandled PUT {path}"}]})

        def do_POST(self) -> None:
            path = self.path.split("?", 1)[0]
            body = self._read_json()
            with state.lock:
                state.calls.append(("POST", path, body))
                parts = path.strip("/").split("/")
                if len(parts) == 3 and parts[0] == "zones" and parts[2] == "dns_records":
                    zid = parts[1]
                    state.caa_records.setdefault(zid, []).append(body)
                    self._send_json(200, {"success": True, "result": body})
                    return
                if len(parts) == 3 and parts[0] == "zones" and parts[2] == "rulesets":
                    state.has_config_ruleset.add(parts[1])
                    self._send_json(200, {"success": True, "result": {"id": f"rs_created_{parts[1]}"}})
                    return
                if len(parts) == 4 and parts[0] == "accounts" and parts[2:] == ["rules", "lists"]:
                    lid = "list_redirect_001"
                    lst = {"id": lid, "name": body["name"], "kind": body["kind"], "num_items": 0}
                    state.lists[lid] = lst
                    self._send_json(200, {"success": True, "result": lst})
                    return
            self._send_json(404, {"success": False, "errors": [{"message": f"Unhandled POST {path}"}]})

    return Handler


class TestWafBundleAndSync(unittest.TestCase):
    def test_waf_bundle_default_and_zone_overrides(self) -> None:
        bundle = bb.build_waf_rules_bundle(
            waf_blocked_asns=[63949, 14061],
            list_name="us_ca_untrustworthy",
            generated_utc="2026-11-23 00:00:00 UTC",
            asndrop_count=1,
            hosting_count=1,
            zone_extra_prefixes={"app.example.com": ["/docs/", "/scripts/"]},
        )
        self.assertIn("default", bundle["zones"])
        self.assertIn("app.example.com", bundle["zones"])
        self.assertEqual(len(bundle["zones"]["default"]), 5)
        self.assertEqual(len(bundle["zones"]["app.example.com"]), 5)

        default_r1 = bundle["zones"]["default"][0]["expression"]
        app_r1 = bundle["zones"]["app.example.com"][0]["expression"]
        self.assertIn("/cdn-cgi/zaraz/", default_r1)
        self.assertIn('http.request.uri.path eq "/cdn-cgi/rum"', default_r1)
        self.assertNotIn("/docs/", default_r1)
        self.assertIn("/docs/", app_r1)
        self.assertIn("/scripts/", app_r1)

        default_r5 = bundle["zones"]["default"][4]["expression"]
        self.assertIn("/sitemap-hub.xml", default_r5)
        self.assertIn("/llms.txt", default_r5)

        # Strict profile Rules 2-5 must all exempt public discovery endpoints so global AI/security fetchers stay reachable
        for idx in (1, 2, 3, 4):
            expr = bundle["zones"]["default"][idx]["expression"]
            for discovery_path in ("/robots.txt", "/sitemap.xml", "/llms.txt", "/llms-full.txt", "/.well-known/security.txt"):
                self.assertIn(discovery_path, expr, f"strict rule {idx + 1} missing discovery exemption {discovery_path}")
            self.assertLess(len(expr), 4096)

    def test_sync_waf_rules_default_fallback_and_custom_override(self) -> None:
        bundle = bb.build_waf_rules_bundle(
            waf_blocked_asns=[63949],
            list_name="us_ca_untrustworthy",
            generated_utc="2026-11-23 00:00:00 UTC",
            asndrop_count=0,
            hosting_count=1,
            zone_extra_prefixes={"app.example.com": ["/scripts/"]},
        )
        state = MockHardeningState()
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), make_mock_handler(state))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as td:
                bpath = Path(td) / "waf_rules_bundle.json"
                bpath.write_text(json.dumps(bundle), encoding="utf-8")
                dry = swr.sync_waf_rules(bpath, zone_names=["example.com", "app.example.com"], dry_run=True)
                self.assertNotIn("/scripts/", dry["example.com"][0]["expression"])
                self.assertIn("/scripts/", dry["app.example.com"][0]["expression"])

                deployed = swr.sync_waf_rules(
                    bpath,
                    zone_names=["example.com", "app.example.com"],
                    account_id="acc_test_12345",
                    token="cf_test_token_123456",
                    base_url=f"http://127.0.0.1:{server.server_address[1]}",
                )
                self.assertEqual(len(deployed["example.com"]), 5)
                self.assertEqual(len(deployed["app.example.com"]), 5)
                puts = [c for c in state.calls if c[0] == "PUT" and "http_request_firewall_custom" in c[1]]
                self.assertEqual(len(puts), 2)
        finally:
            server.shutdown()
            server.server_close()


class TestApplyHardening(unittest.TestCase):
    def test_dry_run_and_full_mock_apply(self) -> None:
        cfg = json.loads((ROOT_DIR / "config.example.json").read_text(encoding="utf-8"))
        dry = ah.apply_hardening_config(cfg, dry_run=True)
        self.assertTrue(dry["dry_run"])
        self.assertEqual(len(dry["zones"]), 2)
        self.assertEqual(dry["bulk_redirects"], 2)
        self.assertEqual(dry["pages_projects"], ["example-site", "docs-example"])

        state = MockHardeningState()
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), make_mock_handler(state))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            res = ah.apply_hardening_config(
                cfg,
                account_id="1234567890abcdef1234567890abcdef",
                token="cf_test_token_123456",
                base_url=f"http://127.0.0.1:{server.server_address[1]}",
                poll_interval=0.01,
            )
            self.assertEqual(res["zones"]["example.com"]["caa_created"], 4)
            self.assertEqual(res["zones"]["app.example.com"]["caa_created"], 5)
            self.assertEqual(res["bulk_redirects"]["redirect_count"], 2)

            # Confirm Pages compatibility_date updated while env_vars (incl. secrets) preserved
            prod_cfg = state.pages["example-site"]["deployment_configs"]["production"]
            self.assertEqual(prod_cfg["compatibility_date"], "2026-11-22")
            self.assertEqual(prod_cfg["env_vars"]["KEEP_ME"]["value"], "yes")
            self.assertEqual(prod_cfg["env_vars"]["API_SECRET"]["value"], "s3cr3t-real-value")
            pages_patches = [c for c in state.calls if c[0] == "PATCH" and "/pages/projects/" in c[1]]
            for _, _, body in pages_patches:
                for env in body["deployment_configs"].values():
                    self.assertEqual(set(env), {"compatibility_date"})

            # Every managed rule carries a toolkit ref so later runs can tell it from dashboard rules
            for key, rs in state.entrypoints.items():
                for rule in rs["rules"]:
                    self.assertTrue(rule.get("ref", "").startswith("ceh_"), f"{key} rule missing ceh_ ref")


            # Confirm http_config_settings POST fallback executed for app.example.com
            cfg_posts = [c for c in state.calls if c[0] == "POST" and c[1] == "/zones/zone_app_002/rulesets"]
            self.assertEqual(len(cfg_posts), 1)
            self.assertTrue(cfg_posts[0][2]["rules"][0]["action_parameters"]["disable_rum"])

            # Confirm Free-plan ratelimit characteristics include cf.colo.id and ip.src
            rl_puts = [c for c in state.calls if c[0] == "PUT" and "http_ratelimit" in c[1]]
            self.assertEqual(len(rl_puts), 2)
            self.assertEqual(rl_puts[0][2]["rules"][0]["ratelimit"]["characteristics"], ["cf.colo.id", "ip.src"])

            # Confirm rewrite rule on example.com includes /llms.txt
            rw_puts = [c for c in state.calls if c[0] == "PUT" and "http_request_transform" in c[1]]
            self.assertEqual(len(rw_puts), 1)
            self.assertIn('"/llms.txt"', rw_puts[0][2]["rules"][0]["expression"])

            # A second run is idempotent: the guard sees only toolkit-managed rules
            ah.apply_hardening_config(
                cfg,
                account_id="1234567890abcdef1234567890abcdef",
                token="cf_test_token_123456",
                base_url=f"http://127.0.0.1:{server.server_address[1]}",
                poll_interval=0.01,
            )
        finally:
            server.shutdown()
            server.server_close()

    def test_endpoint_exceptions_extra_rules_and_560_asn_trim(self) -> None:
        mcp_gemini_paths = [
            "/.well-known/oauth-protected-resource",
            "/.well-known/oauth-protected-resource/mcp",
            "/.well-known/oauth-authorization-server",
            "/.well-known/openid-configuration",
            "/oauth/token",
            "/oauth/revoke",
            "/mcp",
        ]
        zone_cfg = {
            "example.com": {
                "profile": "open_source",
                "allow_zaraz_post": False,
                "skip_hosts": ["ssh.example.com", "intake.example.com", "mcp-gateway.example.com", "mcp-internal.example.com"],
                "exempt_paths": ["/.well-known/mta-sts.txt", "/.well-known/agent-intake.json"],
                "endpoint_exceptions": [
                    {
                        "host": "intake.example.com",
                        "post_paths": ["/v1/reports", "/mcp"],
                        "patch_prefixes": ["/v1/admin/reports/"],
                        "allow_options": True,
                        "rules": [1],
                    },
                    {
                        "host": "ops.example.com",
                        "paths": ["/webhooks/github", "/mcp", "/intake/analyze", "/analytics/export", "/healthz"],
                        "post_paths": ["/webhooks/github", "/mcp", "/intake/analyze"],
                        "post_content_types": ["application/json"],
                        "any_ct_post_paths": ["/oauth/authorize"],
                        "rules": [1, 2, 3, 4],
                    },
                    {
                        "host": "mcp-gateway.example.com",
                        "post_paths": ["/oauth/token", "/oauth/revoke", "/mcp"],
                        "delete_paths": ["/mcp"],
                        "allowed_paths_only": mcp_gemini_paths,
                        "rules": [1],
                    },
                    {
                        "host": "mcp-internal.example.com",
                        "allow_methods": ["POST", "DELETE", "OPTIONS"],
                        "rules": [1],
                    },
                ],
                "extra_rules": [
                    {
                        "ref": "ceh_waf_5",
                        "description": "Restrict ssh, mcp-internal, and mcp-gateway",
                        "action": "block",
                        "enabled": True,
                        "expression": '((http.host in {"ssh.example.com" "mcp-internal.example.com"} and (not ip.src.asnum in {812 3602 6327 13335 15169 19527 36040 132892 209242 395747 396982} or not ip.src.country in {"CA" "US"})) or (http.host eq "mcp-gateway.example.com" and not ip.src.asnum in {15169 19527 36040 396982}))',
                    }
                ],
            }
        }
        asndrop = {10000 + i for i in range(100)}
        hosting = [20000 + i for i in range(500)]  # 600 total ASNs (>= 560)
        trimmed_asns, _ = bb.trim_rule3_asns(asndrop, hosting, zone_waf_configs=zone_cfg)
        bundle = bb.build_waf_rules_bundle(
            waf_blocked_asns=trimmed_asns,
            list_name="us_ca_untrustworthy",
            generated_utc="2026-12-18 00:00:00 UTC",
            asndrop_count=len(asndrop),
            hosting_count=len(trimmed_asns) - len(asndrop),
            zone_waf_configs=zone_cfg,
        )
        rules = sc.tag_managed_rules(bundle["zones"]["example.com"], "waf")
        self.assertEqual(len(rules), 5)
        self.assertEqual([r["ref"] for r in rules], ["ceh_waf_1", "ceh_waf_2", "ceh_waf_3", "ceh_waf_4", "ceh_waf_5"])
        for r in rules:
            self.assertLessEqual(len(r["expression"]), 4096)
        self.assertLessEqual(len(rules[2]["expression"]), bb.RULE3_MAX_CHARS)
        self.assertIn('http.host eq "intake.example.com"', rules[0]["expression"])
        self.assertIn('starts_with(http.request.uri.path, "/v1/admin/reports/")', rules[0]["expression"])
        self.assertIn('http.host eq "ops.example.com"', rules[0]["expression"])
        self.assertIn('any(http.request.headers["content-type"][*] contains "application/json")', rules[0]["expression"])
        self.assertIn('(http.request.method eq "POST" and http.request.uri.path eq "/oauth/authorize")', rules[0]["expression"])
        self.assertIn('(http.request.method eq "DELETE" and http.request.uri.path eq "/mcp")', rules[0]["expression"])
        self.assertIn('(http.host eq "mcp-gateway.example.com" and not http.request.uri.path in {', rules[0]["expression"])
        self.assertIn('(http.host eq "mcp-internal.example.com" and http.request.method in {"POST" "DELETE" "OPTIONS"})', rules[0]["expression"])
        self.assertIn('"mcp-gateway.example.com"', rules[1]["expression"])
        self.assertIn('"mcp-internal.example.com"', rules[1]["expression"])
        self.assertIn('"mcp-internal.example.com"', rules[2]["expression"])
        self.assertIn('"mcp-internal.example.com"', rules[4]["expression"])
        self.assertIn('/.well-known/mta-sts.txt', rules[1]["expression"])
        self.assertIn('/.well-known/agent-intake.json', rules[1]["expression"])
        self.assertIn('http.host eq "ops.example.com"', rules[2]["expression"])

    def test_config_rules_ceh_cfg_1_and_2_and_guard_dropped_ceh_ref(self) -> None:
        z_cfg = {
            "name": "example.com",
            "rum_config_rule": {
                "disable_rum_all": True,
                "bic_exempt_endpoints": [
                    {"host": "ops.example.com", "paths": ["/webhooks/github", "/mcp", "/healthz"]},
                    {"host": "intake.example.com", "paths": ["/v1/reports", "/mcp"]},
                    {"host": "mcp-gateway.example.com", "paths": ["/.well-known/oauth-authorization-server", "/oauth/token", "/mcp"]},
                    {"host": "mcp-internal.example.com", "all_paths": True},
                ],
            },
        }
        phases = dict(ah._desired_zone_phase_rules(z_cfg))
        cfg_rules = phases["http_config_settings"]
        self.assertEqual([r["ref"] for r in cfg_rules], ["ceh_cfg_1", "ceh_cfg_2"])
        self.assertEqual(cfg_rules[0]["expression"], "true")
        self.assertEqual(cfg_rules[0]["action_parameters"], {"disable_rum": True})
        self.assertEqual(cfg_rules[1]["action_parameters"], {"bic": False, "disable_rum": True})
        self.assertIn('http.host eq "ops.example.com"', cfg_rules[1]["expression"])
        self.assertIn('http.host eq "intake.example.com"', cfg_rules[1]["expression"])
        self.assertIn('http.host eq "mcp-gateway.example.com"', cfg_rules[1]["expression"])
        self.assertIn('or http.host eq "mcp-internal.example.com")', cfg_rules[1]["expression"])

        # Verify guard_entrypoint_put refuses dropping live ceh_waf_5
        state = MockHardeningState()
        state.entrypoints["/zones/zone_example_001|http_request_firewall_custom"] = {
            "id": "rs_live",
            "rules": [
                {"id": f"r{i}", "ref": f"ceh_waf_{i}", "action": "block", "description": f"Rule {i}"}
                for i in range(1, 6)
            ],
        }
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), make_mock_handler(state))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            client = sc.CloudflareClient(token="cf_test_token_123456", base_url=f"http://127.0.0.1:{server.server_address[1]}")
            four_rules = [{"ref": f"ceh_waf_{i}", "description": f"Rule {i}"} for i in range(1, 5)]
            with self.assertRaises(sc.UnmanagedRulesError) as ctx:
                sc.guard_entrypoint_put(
                    client,
                    "/zones/zone_example_001",
                    "http_request_firewall_custom",
                    four_rules,
                    force=False,
                    label="example.com",
                )
            self.assertIn("ceh_waf_5", str(ctx.exception))
        finally:
            server.shutdown()
            server.server_close()

    def test_compact_method_exempt_hosts_and_declarative_zone_compiler(self) -> None:
        import compile_zone_entrypoints as cze

        synthetic_asns = list(range(10001, 10121))
        synthetic_w3_expr = f"(ip.src.asnum in {{{' '.join(str(a) for a in synthetic_asns)}}} and not cf.client.bot)"
        synthetic_w5_expr = '(http.host eq "ssh.example.com" and not ip.src.asnum in {812 13335 15169})'
        backup = {
            "result": {
                "rules": [
                    {
                        "id": "r3",
                        "ref": "ceh_waf_3",
                        "description": "Challenge High-Abuse Hosting ASNs",
                        "action": "managed_challenge",
                        "enabled": True,
                        "expression": synthetic_w3_expr,
                    },
                    {
                        "id": "r5",
                        "ref": "ceh_waf_5",
                        "description": "Restrict ssh.example.com to vetted ASNs",
                        "action": "block",
                        "enabled": True,
                        "expression": synthetic_w5_expr,
                    },
                ]
            }
        }
        frags_dir = ROOT_DIR / "zones" / "titanhold.ca.d"
        compiled = cze.compile_zone_entrypoints("titanhold.ca", frags_dir, backup)
        waf_rules = compiled["http_request_firewall_custom"]
        self.assertEqual(len(waf_rules), 5)
        self.assertEqual(waf_rules[4]["ref"], "ceh_waf_5")
        self.assertEqual(waf_rules[4]["expression"], synthetic_w5_expr)

        r1 = waf_rules[0]["expression"]
        self.assertLess(len(r1), cze.CEH_WAF_1_MAX_CHARS, f"ceh_waf_1 too long: {len(r1)}")
        self.assertIn('http.host ne "intake.titanhold.ca"', r1)
        # EyeEh has moved to dedicated zone eyeeh.ca (data.eyeeh.ca)
        self.assertNotIn("eyeeh-data.titanhold.ca", r1)
        for must_block in ('lower(http.request.uri.path) contains "/.git/"', '"/.env."', '"wlwmanifest.xml"', '"sqlmap"', '"/scripts/"'):
            self.assertIn(must_block, r1)

        # Rules 2-4 must preserve extracted ASNs, enforcing Rule 2 (Tor + IP threat list)
        # on public intake endpoint while skipping Rules 3-4 for intake.titanhold.ca.
        self.assertEqual(cze.extract_live_asns({"rules": waf_rules}), synthetic_asns)
        self.assertNotIn('"intake.titanhold.ca"', waf_rules[1]["expression"])
        self.assertIn('"intake.titanhold.ca"', waf_rules[2]["expression"])
        self.assertIn('"intake.titanhold.ca"', waf_rules[3]["expression"])

        # http_config_settings: ceh_cfg_1 before ceh_cfg_2, zero literal '*'
        cfg_rules = compiled["http_config_settings"]
        self.assertEqual([r["ref"] for r in cfg_rules], ["ceh_cfg_1", "ceh_cfg_2"])
        self.assertTrue(cfg_rules[0]["action_parameters"]["disable_rum"])
        cfg2_expr = cfg_rules[1]["expression"]
        self.assertNotIn("*", cfg2_expr)
        self.assertIn('http.host eq "intake.titanhold.ca"', cfg2_expr)
        self.assertIn('"/v1/challenge"', cfg2_expr)
        self.assertIn('"/v1/reports"', cfg2_expr)

        # Synthetic multi-host fragment directory (ops.example.com + mcp-gateway.example.com)
        with tempfile.TemporaryDirectory() as td:
            synth_dir = Path(td)
            (synth_dir / "00-base.json").write_text(
                (frags_dir / "00-base.json").read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            (synth_dir / "ops.json").write_text(
                json.dumps(
                    {
                        "service": "ops",
                        "compact_method_exempt_hosts": ["ops.example.com"],
                        "skip_hosts": ["ops.example.com"],
                        "exempt_paths": [],
                        "bic_exempt_endpoints": [
                            {
                                "host": "ops.example.com",
                                "paths": ["/webhooks/github", "/healthz"],
                                "path_prefixes": ["/api/", "/jobs/"],
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            (synth_dir / "mcp.json").write_text(
                json.dumps(
                    {
                        "service": "mcp",
                        "compact_method_exempt_hosts": ["mcp-gateway.example.com"],
                        "skip_hosts": ["mcp-gateway.example.com"],
                        "exempt_paths": [],
                        "endpoint_exceptions": [
                            {
                                "host": "mcp-gateway.example.com",
                                "allowed_paths_only": ["/.well-known/oauth-authorization-server", "/mcp"],
                                "rules": [1],
                            }
                        ],
                        "bic_exempt_endpoints": [
                            {
                                "host": "mcp-gateway.example.com",
                                "paths": ["/.well-known/oauth-authorization-server", "/mcp"],
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            synth_compiled = cze.compile_zone_entrypoints("example.com", synth_dir, backup)
            synth_r1 = synth_compiled["http_request_firewall_custom"][0]["expression"]
            self.assertIn('not http.host in {"mcp-gateway.example.com" "ops.example.com"}', synth_r1)
            self.assertIn('(http.host eq "mcp-gateway.example.com" and not http.request.uri.path in {', synth_r1)
            for idx in (1, 2, 3):
                for host in ("mcp-gateway.example.com", "ops.example.com"):
                    self.assertIn(f'"{host}"', synth_compiled["http_request_firewall_custom"][idx]["expression"])
            synth_cfg2 = synth_compiled["http_config_settings"][1]["expression"]
            self.assertIn('starts_with(http.request.uri.path, "/api/")', synth_cfg2)
            self.assertIn('starts_with(http.request.uri.path, "/jobs/")', synth_cfg2)
            self.assertIn('"/.well-known/oauth-authorization-server"', synth_cfg2)

        # EyeEh cache/transform/hdr_2 removed from titanhold.ca
        self.assertEqual(compiled["http_request_cache_settings"], [])
        self.assertEqual(compiled["http_request_transform"], [])
        hdr_rules = compiled["http_response_headers_transform"]
        self.assertEqual([r["ref"] for r in hdr_rules], ["ceh_hdr_1"])
        self.assertEqual(hdr_rules[0]["expression"], "true")

        # Dedicated eyeeh.ca zone: 5-rule WAF (ceh_waf_5 Canada-only), data.eyeeh.ca E4/E8 locks, geo rewrite, cache bypass, ceh_cfg_1 only, ceh_hdr_1..2
        eyeeh_backup = {
            "result": {
                "rules": [
                    {
                        "id": "er3",
                        "ref": "ceh_waf_3",
                        "description": "Challenge hosting/VPN ASNs",
                        "action": "managed_challenge",
                        "enabled": True,
                        "expression": f"(ip.src.asnum in {{{' '.join(str(a) for a in synthetic_asns)}}} and not cf.client.bot)",
                    },
                    {
                        "id": "er5-old",
                        "ref": "ceh_waf_5",
                        "description": "Old stale rule 5 should be overridden by declarative extra_rules",
                        "action": "block",
                        "enabled": True,
                        "expression": '(http.host eq "eyeeh.ca" and ip.src.country eq "ZZ")',
                    },
                ]
            }
        }
        eyeeh_compiled = cze.compile_zone_entrypoints("eyeeh.ca", ROOT_DIR / "zones" / "eyeeh.ca.d", eyeeh_backup)
        ewaf = eyeeh_compiled["http_request_firewall_custom"]
        self.assertEqual(len(ewaf), 5)
        er1 = ewaf[0]["expression"]
        self.assertLess(len(er1), cze.CEH_WAF_1_MAX_CHARS)
        self.assertIn('(http.host eq "data.eyeeh.ca" and not http.request.uri.path in {', er1)
        self.assertIn('"/v1/breaches.json"', er1)
        self.assertIn('"/badges/microsoft-365.svg"', er1)
        self.assertIn('"/badges/cra.svg"', er1)
        self.assertNotIn('"data.eyeeh.ca"', ewaf[1]["expression"])
        self.assertIn('"data.eyeeh.ca"', ewaf[2]["expression"])
        self.assertIn('"data.eyeeh.ca"', ewaf[3]["expression"])
        self.assertEqual(ewaf[4]["ref"], "ceh_waf_5")
        self.assertEqual(ewaf[4]["action"], "block")
        self.assertIn('ip.src.country ne "CA"', ewaf[4]["expression"])
        self.assertIn('"/region-unavailable/"', ewaf[4]["expression"])
        self.assertIn('"/assets/css/eyeeh.css"', ewaf[4]["expression"])
        self.assertIn('"/robots.txt"', ewaf[4]["expression"])
        self.assertEqual([r["ref"] for r in eyeeh_compiled["http_config_settings"]], ["ceh_cfg_1"])
        self.assertEqual(
            [r["ref"] for r in eyeeh_compiled["http_request_cache_settings"]],
            ["ceh_cache_eyeeh_data", "ceh_cache_eyeeh_notice_bypass", "ceh_cache_eyeeh_pages"],
        )
        eyeeh_cache = eyeeh_compiled["http_request_cache_settings"][0]["action_parameters"]
        self.assertTrue(eyeeh_cache["cache"])
        self.assertTrue(eyeeh_cache["cache_key"]["custom_key"]["query_string"]["exclude"]["all"])
        self.assertEqual(eyeeh_cache["edge_ttl"]["mode"], "respect_origin")
        self.assertEqual(eyeeh_cache["browser_ttl"]["mode"], "respect_origin")
        self.assertFalse(eyeeh_compiled["http_request_cache_settings"][1]["action_parameters"]["cache"])
        self.assertIn('ip.src.country eq "CA"', eyeeh_compiled["http_request_cache_settings"][2]["expression"])
        erw_rules = eyeeh_compiled["http_request_transform"]
        self.assertEqual([r["ref"] for r in erw_rules], ["ceh_rw_eyeeh_strip_qs", "ceh_rw_eyeeh_geo_notice"])
        self.assertEqual(erw_rules[1]["action_parameters"]["uri"]["path"]["value"], "/region-unavailable/")
        self.assertEqual(erw_rules[1]["action_parameters"]["uri"]["query"]["value"], "")
        self.assertIn('not lower(http.request.uri.path) contains "/."', erw_rules[1]["expression"])
        self.assertIn('not starts_with(http.request.uri.path, "/assets/")', erw_rules[1]["expression"])
        ehdr_rules = eyeeh_compiled["http_response_headers_transform"]
        self.assertEqual([r["ref"] for r in ehdr_rules], ["ceh_hdr_1", "ceh_hdr_2", "ceh_hdr_4"])
        self.assertEqual(ehdr_rules[1]["expression"], '(http.host eq "data.eyeeh.ca")')
        self.assertEqual(ehdr_rules[2]["expression"], '(http.host eq "intake.eyeeh.ca")')

        cmds_11 = cze.format_cf_commands("titanhold.ca", Path("output"), "1.1")
        cmds_12 = cze.format_cf_commands("titanhold.ca", Path("output"), "1.2")
        self.assertTrue(cmds_11[0].startswith("cf rulesets entrypoint replace http_request_firewall_custom --zone titanhold.ca --validate-only"))
        self.assertTrue(cmds_12[0].startswith("cf rulesets entrypoint replace --zone-name titanhold.ca --phase http_request_firewall_custom --validate-only"))

        # CLI main() must only emit cf apply commands for phases actually written to disk
        import contextlib
        import io

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            backup_path = td_path / "backup.json"
            backup_path.write_text(json.dumps(backup), encoding="utf-8")
            out_path = td_path / "out"
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cze.main(
                    [
                        "--zone",
                        "titanhold.ca",
                        "--fragments-dir",
                        str(frags_dir),
                        "--live-backup",
                        str(backup_path),
                        "--out-dir",
                        str(out_path),
                    ]
                )
            self.assertEqual(rc, 0)
            stdout = buf.getvalue()
            self.assertIn("titanhold.ca-http_request_firewall_custom.json", stdout)
            self.assertIn("titanhold.ca-http_config_settings.json", stdout)
            self.assertIn("titanhold.ca-http_response_headers_transform.json", stdout)
            self.assertNotIn("titanhold.ca-http_request_cache_settings.json", stdout)
            self.assertNotIn("titanhold.ca-http_request_transform.json", stdout)
            self.assertFalse((out_path / "titanhold.ca-http_request_cache_settings.json").exists())
            self.assertFalse((out_path / "titanhold.ca-http_request_transform.json").exists())

    def test_compiler_and_bic_fail_closed_guards(self) -> None:
        import compile_zone_entrypoints as cze

        # 1. BIC paths must reject literal '*' wildcards
        with self.assertRaises(ValueError) as ctx:
            ah._build_config_rules({
                "disable_rum_all": True,
                "bic_exempt_endpoints": [{"host": "ops.example.com", "paths": ["/api/*"]}],
            })
        self.assertIn("path_prefixes", str(ctx.exception))

        # 2. Compiler refuses toy ASN counts below min_asns
        frags_dir = ROOT_DIR / "zones" / "eyeeh.ca.d"
        tiny_backup = {
            "rules": [
                {"ref": "ceh_waf_3", "expression": "(ip.src.asnum in {14061 16276 24940})", "action": "managed_challenge", "description": "r3", "enabled": True},
            ]
        }
        with self.assertRaises(ValueError) as ctx2:
            cze.compile_zone_entrypoints("eyeeh.ca", frags_dir, tiny_backup)
        self.assertIn("min_asns", str(ctx2.exception))

        # 3. verify_live_ref_superset refuses dropping any live ceh_* rule ref (unless explicitly allowed)
        with self.assertRaises(ValueError) as ctx3:
            cze.verify_live_ref_superset(
                {"http_response_headers_transform": [{"ref": "ceh_hdr_2"}]},
                {"http_response_headers_transform": {"rules": [{"ref": "ceh_hdr_1"}, {"ref": "ceh_hdr_2"}]}},
            )
        self.assertIn("ceh_hdr_1", str(ctx3.exception))
        cze.verify_live_ref_superset(
            {"http_response_headers_transform": [{"ref": "ceh_hdr_1"}]},
            {"http_response_headers_transform": {"rules": [{"ref": "ceh_hdr_1"}, {"ref": "ceh_hdr_2"}]}},
            allow_drop_refs={"ceh_hdr_2"},
        )

        # 4. Reject data.eyeeh.ca method exemption or missing query_string.exclude.all
        synthetic_asns = list(range(10001, 10121))
        ok_backup = {
            "rules": [
                {"ref": "ceh_waf_3", "expression": f"(ip.src.asnum in {{{' '.join(str(a) for a in synthetic_asns)}}})", "action": "managed_challenge", "description": "r3", "enabled": True},
            ]
        }
        with tempfile.TemporaryDirectory() as td:
            bad_dir = Path(td)
            for p in frags_dir.glob("*.json"):
                (bad_dir / p.name).write_text(p.read_text(encoding="utf-8"), encoding="utf-8")
            bad_eyeeh = json.loads((bad_dir / "eyeeh.json").read_text(encoding="utf-8"))
            bad_eyeeh["compact_method_exempt_hosts"] = ["data.eyeeh.ca"]
            (bad_dir / "eyeeh.json").write_text(json.dumps(bad_eyeeh), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "data.eyeeh.ca must NOT be in compact_method_exempt_hosts"):
                cze.compile_zone_entrypoints("eyeeh.ca", bad_dir, ok_backup)

            bad_eyeeh["compact_method_exempt_hosts"] = []
            bad_eyeeh["cache_rules"][0]["action_parameters"].pop("cache_key", None)
            (bad_dir / "eyeeh.json").write_text(json.dumps(bad_eyeeh), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "query_string.exclude.all = true"):
                cze.compile_zone_entrypoints("eyeeh.ca", bad_dir, ok_backup)

    def test_exact_discovery_exemptions_encoded_sqli_zone_validation_and_feed_bounds(self) -> None:
        import build_blocklist as bb
        import compile_zone_entrypoints as cze

        bundle = bb.build_waf_rules_bundle(
            waf_blocked_asns=[14061],
            list_name="us_ca_untrustworthy",
            generated_utc="2026-12-26 00:00:00 UTC",
            asndrop_count=1,
            hosting_count=0,
            zone_waf_configs={"example.com": {"profile": "strict"}},
        )
        rules = bundle["zones"]["example.com"]
        r1 = rules[0]["expression"]
        self.assertNotIn('"union select"', r1)
        self.assertIn('"union+select"', r1)
        self.assertIn('"union%20select"', r1)
        self.assertIn('"union/*"', r1)
        self.assertIn('lower(http.request.uri.path) contains "%2e%2e"', r1)
        self.assertIn('lower(http.request.uri.query) contains "%2e%2e"', r1)
        self.assertIn('lower(http.request.uri.query) contains "%3cscript"', r1)
        for rule in rules[1:]:
            expr = rule["expression"]
            self.assertNotIn('ends_with(lower(http.request.uri.path), "/llms.txt")', expr)
            self.assertNotIn('ends_with(lower(http.request.uri.path), "/sitemap.xml")', expr)
            self.assertIn('"/llms.txt"', expr)
            self.assertIn('"/sitemap.xml"', expr)

        with self.assertRaises(ValueError):
            cze.format_cf_commands("../evil", Path("output"), "1.1")
        cmds_quoted = cze.format_cf_commands("example.com", Path("out dir/sub"), "1.2")
        self.assertTrue(any("'out dir/sub/example.com-http_request_firewall_custom.json'" in c for c in cmds_quoted))

        _, data, err = bb.fetch_one("insecure", "http://example.com/feed.txt")
        self.assertIsNone(data)
        self.assertIn("non-HTTPS", err or "")


if __name__ == "__main__":
    unittest.main()
