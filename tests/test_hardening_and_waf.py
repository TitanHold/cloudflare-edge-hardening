#!/usr/bin/env python3
"""
Unit & mock-server integration tests for build_waf_rules_bundle,
sync_waf_rules, and apply_hardening.
"""

from __future__ import annotations

import http.server
import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = ROOT_DIR / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import apply_hardening as ah
import build_blocklist as bb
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
                    "production": {"compatibility_date": "2025-01-01", "env_vars": {"KEEP_ME": {"value": "yes"}}},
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
            path = self.path.split("?", 1)[0]
            with state.lock:
                state.calls.append(("GET", path, None))
                if path == "/zones":
                    self._send_json(
                        200,
                        {
                            "success": True,
                            "result": [
                                {"id": "zone_example_001", "name": "example.com"},
                                {"id": "zone_app_002", "name": "app.example.com"},
                            ],
                        },
                    )
                    return
                parts = path.strip("/").split("/")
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
                    self._send_json(200, {"success": True, "result": state.pages[pname]})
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
                    state.pages[pname]["deployment_configs"] = body["deployment_configs"]
                    self._send_json(200, {"success": True, "result": state.pages[pname]})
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
                    self._send_json(200, {"success": True, "result": {"id": f"rs_{phase}_{zid}", "rules": rules}})
                    return
                if len(parts) == 6 and parts[2:4] == ["rules", "lists"] and parts[5] == "items":
                    state.op_counter += 1
                    op_id = f"op_{state.op_counter:028d}"
                    state.bulk_ops[op_id] = 0
                    self._send_json(200, {"success": True, "result": {"operation_id": op_id}})
                    return
                if len(parts) == 6 and parts[0] == "accounts" and parts[2:4] == ["rulesets", "phases"] and parts[5] == "entrypoint":
                    self._send_json(200, {"success": True, "result": {"id": "rs_acc_redirect", "rules": body.get("rules", [])}})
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

            # Confirm Pages compatibility_date updated while env_vars preserved
            prod_cfg = state.pages["example-site"]["deployment_configs"]["production"]
            self.assertEqual(prod_cfg["compatibility_date"], "2026-11-22")
            self.assertEqual(prod_cfg["env_vars"], {"KEEP_ME": {"value": "yes"}})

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
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
