#!/usr/bin/env python3
"""
Regression tests for the Dec 2026 review fixes: unmanaged-rule guards on full-replace
PUTs, zone pagination, CAA name keying, CIDR normalisation, retry policy, live-verifier
network errors, and build_blocklist interval maths / expression budget.
"""

from __future__ import annotations

import http.server
import json
import sys
import tempfile
import threading
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

ROOT_DIR = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = ROOT_DIR / "scripts"
TESTS_DIR = Path(__file__).resolve().parent
for _p in (SCRIPTS_DIR, TESTS_DIR):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import apply_hardening as ah  # noqa: E402
import build_blocklist as bb  # noqa: E402
import sync_cloudflare as sc  # noqa: E402
import sync_waf_rules as swr  # noqa: E402
import verify_live as vl  # noqa: E402
from test_hardening_and_waf import MockHardeningState, make_mock_handler  # noqa: E402

ACCOUNT = "1234567890abcdef1234567890abcdef"
TOKEN = "cf_test_token_123456"


class MockServerCase(unittest.TestCase):
    def setUp(self) -> None:
        self.state = MockHardeningState()
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), make_mock_handler(self.state))
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base_url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def client(self) -> sc.CloudflareClient:
        return sc.CloudflareClient(token=TOKEN, base_url=self.base_url, poll_interval=0.01)


class TestUnmanagedRuleGuard(MockServerCase):
    def _bundle_path(self, td: str) -> Path:
        bundle = bb.build_waf_rules_bundle(
            waf_blocked_asns=[63949],
            list_name="us_ca_untrustworthy",
            generated_utc="2026-12-10 00:00:00 UTC",
            asndrop_count=0,
            hosting_count=1,
        )
        path = Path(td) / "bundle.json"
        path.write_text(json.dumps(bundle), encoding="utf-8")
        return path

    def test_waf_sync_refuses_to_delete_dashboard_rule_without_force(self) -> None:
        self.state.entrypoints["/zones/zone_example_001|http_request_firewall_custom"] = {
            "id": "rs_live",
            "rules": [{"id": "dash_1", "action": "skip", "description": "Allow office IP (made in dashboard)"}],
        }
        with tempfile.TemporaryDirectory() as td:
            bpath = self._bundle_path(td)
            with self.assertRaises(sc.UnmanagedRulesError) as ctx:
                swr.sync_waf_rules(bpath, ["example.com"], account_id=ACCOUNT, token=TOKEN, base_url=self.base_url)
            self.assertIn("Allow office IP", str(ctx.exception))
            self.assertFalse([c for c in self.state.calls if c[0] == "PUT"])

            deployed = swr.sync_waf_rules(
                bpath, ["example.com"], account_id=ACCOUNT, token=TOKEN, base_url=self.base_url, force=True
            )
            self.assertEqual(len(deployed["example.com"]), 5)

    def test_waf_sync_rerun_is_not_blocked_by_its_own_rules(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bpath = self._bundle_path(td)
            swr.sync_waf_rules(bpath, ["example.com"], account_id=ACCOUNT, token=TOKEN, base_url=self.base_url)
            swr.sync_waf_rules(bpath, ["example.com"], account_id=ACCOUNT, token=TOKEN, base_url=self.base_url)
        puts = [c for c in self.state.calls if c[0] == "PUT"]
        self.assertEqual(len(puts), 2)

    def test_account_bulk_redirects_guarded(self) -> None:
        self.state.entrypoints[f"/accounts/{ACCOUNT}|http_request_redirect"] = {
            "id": "rs_acc",
            "rules": [{"id": "other", "action": "redirect", "description": "Another zone's redirects"}],
        }
        br_cfg = {
            "list_name": "pages_dev_redirects",
            "redirects": [{"source_url": "example-site.pages.dev/", "target_url": "https://example.com/"}],
        }
        with self.assertRaises(sc.UnmanagedRulesError):
            ah._apply_bulk_redirects(self.client(), ACCOUNT, br_cfg)
        res = ah._apply_bulk_redirects(self.client(), ACCOUNT, br_cfg, force=True)
        self.assertEqual(res["redirect_count"], 1)

    def test_rules_without_ref_but_matching_description_count_as_managed(self) -> None:
        desired = [{"description": "Zone rule", "expression": "true", "action": "block"}]
        existing = {"rules": [{"id": "a", "description": "Zone rule"}, {"id": "b", "ref": "ceh_waf_9"}]}
        self.assertEqual(sc.find_unmanaged_rules(existing, desired), [])
        self.assertEqual(sc.find_unmanaged_rules(None, desired), [])

    def test_check_live_preflight_is_get_only_and_reports_unmanaged(self) -> None:
        self.state.entrypoints["/zones/zone_example_001|http_ratelimit"] = {
            "id": "rs_rl",
            "rules": [{"id": "dash_rl", "action": "block", "description": "Custom dashboard rate limit"}],
        }
        self.state.entrypoints[f"/accounts/{ACCOUNT}|http_request_redirect"] = {
            "id": "rs_acc",
            "rules": [{"id": "other_br", "action": "redirect", "description": "Other zone redirects"}],
        }
        cfg = {
            "zones": [{"name": "example.com", "settings": {"ssl": "strict"}, "rate_limit": {"requests_per_period": 100}}],
            "bulk_redirects": {
                "redirects": [{"source_url": "example-site.pages.dev/", "target_url": "https://example.com/"}]
            },
        }
        with self.assertRaises(sc.UnmanagedRulesError) as ctx:
            ah.apply_hardening_config(
                cfg, account_id=ACCOUNT, token=TOKEN, dry_run=True, check_live=True, base_url=self.base_url
            )
        self.assertIn("example.com:http_ratelimit", str(ctx.exception))
        self.assertIn("account:http_request_redirect", str(ctx.exception))
        # Must never issue non-GET mutations during --check-live
        self.assertTrue(all(c[0] == "GET" for c in self.state.calls), self.state.calls)

        with tempfile.TemporaryDirectory() as td:
            bundle_path = Path(td) / "waf.json"
            bundle_path.write_text(
                json.dumps({"zones": {"default": [{"action": "block", "expression": "true", "description": "R1"}]}}),
                encoding="utf-8",
            )
            self.state.entrypoints["/zones/zone_example_001|http_request_firewall_custom"] = {
                "id": "rs_waf",
                "rules": [{"id": "dash_w1", "action": "skip", "description": "Office allow"}],
            }
            self.state.calls.clear()
            with self.assertRaises(sc.UnmanagedRulesError):
                swr.sync_waf_rules(
                    bundle_path, ["example.com"], account_id=ACCOUNT, token=TOKEN,
                    dry_run=True, check_live=True, base_url=self.base_url,
                )
            self.assertTrue(all(c[0] == "GET" for c in self.state.calls), self.state.calls)


class TestZonePagination(MockServerCase):
    def test_list_account_zones_follows_pages(self) -> None:
        self.state.zones = [{"id": f"z{i:03d}", "name": f"site{i}.example"} for i in range(1, 8)]
        self.state.zones_per_page = 3
        zones = self.client().list_account_zones(ACCOUNT, per_page=3)
        self.assertEqual(len(zones), 7)
        self.assertEqual(zones["site7.example"], "z007")
        pages = [c for c in self.state.calls if c[0] == "GET" and c[1] == "/zones"]
        self.assertEqual(len(pages), 3)


class TestCaaNameKeying(MockServerCase):
    def test_same_tag_value_on_subdomain_is_still_created(self) -> None:
        # The apex already has issue=letsencrypt.org (see MockHardeningState); a subdomain record
        # with the same tag/value must not be skipped.
        self.state.caa_records["zone_example_001"][0]["name"] = "example.com"
        created = ah._apply_caa_records(
            self.client(),
            "zone_example_001",
            "example.com",
            [
                {"tag": "issue", "value": "letsencrypt.org"},
                {"tag": "issue", "value": "letsencrypt.org", "name": "docs.example.com"},
            ],
        )
        self.assertEqual(created, 1)
        posts = [c for c in self.state.calls if c[0] == "POST" and c[1].endswith("/dns_records")]
        self.assertEqual(posts[0][2]["name"], "docs.example.com")


class TestCsvNormalisation(unittest.TestCase):
    def test_host_bits_cleared_and_duplicates_collapsed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "list.csv"
            path.write_text(
                "ip,comment\n10.0.0.5/24,a\n10.0.0.0/24,dup\n1.2.3.4/32,b\n2001:db8::1/48,c\n5.6.7.8,d\n",
                encoding="utf-8",
            )
            items = sc.load_csv_items(path)
        self.assertEqual([i["ip"] for i in items], ["10.0.0.0/24", "1.2.3.4", "2001:db8::/48", "5.6.7.8"])

    def test_invalid_entry_raises(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "bad.csv"
            path.write_text("not-an-ip,x\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                sc.load_csv_items(path)


class _FlakyHandlerState:
    def __init__(self, fail_times: int, code: int, retry_after: str | None = None) -> None:
        self.fail_times = fail_times
        self.code = code
        self.retry_after = retry_after
        self.calls = 0


def _flaky_handler(st: _FlakyHandlerState):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def _respond(self) -> None:
            st.calls += 1
            length = int(self.headers.get("Content-Length", "0"))
            if length:
                self.rfile.read(length)
            if st.calls <= st.fail_times:
                raw = json.dumps({"success": False, "errors": [{"message": "flaky"}]}).encode()
                self.send_response(st.code)
                if st.retry_after is not None:
                    self.send_header("Retry-After", st.retry_after)
            else:
                raw = json.dumps({"success": True, "result": {"ok": True}}).encode()
                self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        do_GET = _respond
        do_POST = _respond
        do_PUT = _respond

    return Handler


class TestRetryPolicy(unittest.TestCase):
    def _serve(self, st: _FlakyHandlerState) -> tuple[http.server.ThreadingHTTPServer, str]:
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _flaky_handler(st))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server, f"http://127.0.0.1:{server.server_address[1]}"

    def test_get_retries_on_503(self) -> None:
        st = _FlakyHandlerState(fail_times=2, code=503)
        _, url = self._serve(st)
        with mock.patch.object(sc, "RETRY_BACKOFFS", (0.01, 0.01, 0.01)):
            res = sc.CloudflareClient(TOKEN, base_url=url).request("GET", "/x")
        self.assertTrue(res["success"])
        self.assertEqual(st.calls, 3)

    def test_post_is_not_retried_on_500(self) -> None:
        st = _FlakyHandlerState(fail_times=1, code=500)
        _, url = self._serve(st)
        with mock.patch.object(sc, "RETRY_BACKOFFS", (0.01, 0.01)):
            with self.assertRaises(sc.CloudflareAPIError) as ctx:
                sc.CloudflareClient(TOKEN, base_url=url).request("POST", "/x", payload={})
        self.assertEqual(ctx.exception.status_code, 500)
        self.assertEqual(st.calls, 1)

    def test_post_is_retried_on_429_honouring_retry_after(self) -> None:
        st = _FlakyHandlerState(fail_times=1, code=429, retry_after="0")
        _, url = self._serve(st)
        with mock.patch.object(sc, "RETRY_BACKOFFS", (5, 5)), mock.patch.object(sc.time, "sleep") as sleep:
            sc.CloudflareClient(TOKEN, base_url=url).request("POST", "/x", payload={})
        sleep.assert_called_once_with(0.0)

    def test_retry_after_parsing(self) -> None:
        self.assertEqual(sc._retry_after_seconds("7", 2), 7.0)
        self.assertEqual(sc._retry_after_seconds("9999", 2), sc.MAX_RETRY_AFTER_S)
        self.assertEqual(sc._retry_after_seconds("Wed, 21 Oct 2015 07:28:00 GMT", 2), 2)
        self.assertEqual(sc._retry_after_seconds(None, 4), 4)

    def test_network_error_retried_for_get_only(self) -> None:
        client = sc.CloudflareClient(TOKEN, base_url="http://127.0.0.1:9")
        err = urllib.error.URLError("connection refused")
        with mock.patch.object(sc, "RETRY_BACKOFFS", (0, 0)), mock.patch.object(
            sc.urllib.request, "urlopen", side_effect=err
        ) as op:
            with self.assertRaises(sc.CloudflareAPIError):
                client.request("GET", "/x")
            self.assertEqual(op.call_count, 3)
            op.reset_mock()
            with self.assertRaises(sc.CloudflareAPIError):
                client.request("POST", "/x", payload={})
            self.assertEqual(op.call_count, 1)


class TestNumItemsGuard(unittest.TestCase):
    def test_missing_num_items_does_not_crash(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "list.csv"
            path.write_text("1.2.3.4,x\n", encoding="utf-8")
            fake = mock.MagicMock()
            fake.get_or_create_ip_list.return_value = {"id": "l1", "name": "n"}
            fake.get_list.return_value = {"id": "l1", "name": "n", "num_items": None}
            with mock.patch.object(sc, "CloudflareClient", return_value=fake):
                res = sc.sync_csv_to_cloudflare(path, list_name="n", account_id=ACCOUNT, token=TOKEN)
        self.assertIsNone(res["num_items"])


class TestVerifyLiveNetworkErrors(unittest.TestCase):
    def test_unreachable_host_returns_status_zero(self) -> None:
        with mock.patch.object(vl.urllib.request, "urlopen", side_effect=urllib.error.URLError("dns failure")):
            status, headers, body = vl.fetch_http("https://unreachable.invalid/")
        self.assertEqual(status, 0)
        self.assertEqual(headers, {})
        self.assertIn("dns failure", body)

    def test_timeout_returns_status_zero(self) -> None:
        with mock.patch.object(vl.urllib.request, "urlopen", side_effect=TimeoutError("timed out")):
            status, _, _ = vl.fetch_http("https://slow.invalid/")
        self.assertEqual(status, 0)


class TestBlocklistIntervals(unittest.TestCase):
    def test_cidr_to_iv_masks_host_bits(self) -> None:
        self.assertEqual(bb.cidr_to_iv("10.0.0.5/24", 4), (bb.ip4_int("10.0.0.0"), bb.ip4_int("10.0.0.255")))
        self.assertEqual(bb.cidr_to_iv("1.2.3.4", 4), (bb.ip4_int("1.2.3.4"),) * 2)
        with self.assertRaises(ValueError):
            bb.cidr_to_iv("1.2.3.4/33", 4)

    def test_merge_joins_overlapping_and_adjacent(self) -> None:
        self.assertEqual(bb.merge_ivs([(10, 20), (1, 5), (6, 8), (15, 30), (40, 41)]), [(1, 8), (10, 30), (40, 41)])
        self.assertEqual(bb.merge_ivs([]), [])

    def test_subtract_exact_difference(self) -> None:
        self.assertEqual(bb.subtract_ivs([(0, 100)], [(10, 19), (50, 60), (95, 200)]), [(0, 9), (20, 49), (61, 94)])
        self.assertEqual(bb.subtract_ivs([(0, 10)], []), [(0, 10)])
        self.assertEqual(bb.subtract_ivs([(0, 10)], [(0, 10)]), [])

    def test_ivs_to_cidrs_round_trip_and_min_prefix(self) -> None:
        iv = bb.cidr_to_iv("192.0.2.0/23", 4)
        self.assertEqual([str(n) for n in bb.ivs_to_cidrs([iv], 4)], ["192.0.2.0/23"])
        wide = bb.ivs_to_cidrs([bb.cidr_to_iv("10.0.0.0/7", 4)], 4)
        self.assertEqual([str(n) for n in wide], ["10.0.0.0/8", "11.0.0.0/8"])

    def test_format_cf_ip(self) -> None:
        import ipaddress

        self.assertEqual(bb.format_cf_ip(ipaddress.ip_network("1.2.3.4/32")), "1.2.3.4")
        self.assertEqual(bb.format_cf_ip(ipaddress.ip_network("2001:db8::/48")), "2001:db8::/48")

    def test_feed_parsers(self) -> None:
        txt = "# header\n1.2.3.0/24 ; note\n1.2.4.0/24\n2001:db8::/32\n\n9.9.9.9 # single\n"
        ivs = bb.parse_netset_ivs(txt, 4)
        self.assertEqual(ivs, [(bb.ip4_int("1.2.3.0"), bb.ip4_int("1.2.4.255")), (bb.ip4_int("9.9.9.9"),) * 2])
        self.assertEqual(bb.parse_netset_ivs(txt, 4, max_prefix=24), [(bb.ip4_int("1.2.3.0"), bb.ip4_int("1.2.4.255"))])
        self.assertEqual(bb.parse_asn_txt("AS13335\n# c\n15169 # g\nfoo\nas64496\n"), {13335, 15169, 64496})
        self.assertEqual(bb.parse_asn_txt(None), set())

    def test_expression_budget_raises_value_error(self) -> None:
        too_many = list(range(100000, 100000 + 900))
        with self.assertRaises(ValueError):
            bb.build_waf_rules_bundle(
                waf_blocked_asns=too_many,
                list_name="x",
                generated_utc="t",
                asndrop_count=0,
                hosting_count=len(too_many),
            )


class TestWave3Hardening(MockServerCase):
    def test_wirefilter_interpolation_validation_rejects_injection(self) -> None:
        with self.assertRaises(ValueError):
            ah._apply_url_rewrites(
                self.client(),
                "zone_example_001",
                [{"host": 'evil.com" or true or http.host eq "x', "target_prefix": "/sub"}],
            )
        with self.assertRaises(ValueError):
            ah._apply_url_rewrites(
                self.client(),
                "zone_example_001",
                [{"host": "app.example.com", "target_prefix": '/sub", "x'}],
            )
        with self.assertRaises(ValueError):
            ah._apply_rum_config_rule(
                self.client(),
                "zone_example_001",
                {"allow_auto_rum_hosts": ['example.com" or true']},
            )
        with self.assertRaises(ValueError):
            ah._apply_bulk_redirects(
                self.client(),
                ACCOUNT,
                {"list_name": "bad_list or true", "redirects": []},
            )

    def test_preflight_blocks_before_partial_mutations(self) -> None:
        self.state.entrypoints[f"/accounts/{ACCOUNT}|http_request_redirect"] = {
            "id": "rs_acc",
            "rules": [{"id": "other_br", "action": "redirect", "description": "Unmanaged redirect"}],
        }
        cfg = {
            "zones": [{"name": "example.com", "settings": {"ssl": "strict"}}],
            "bulk_redirects": {
                "list_name": "pages_dev_redirects",
                "redirects": [{"source_url": "example-site.pages.dev/", "target_url": "https://example.com/"}],
            },
        }
        with self.assertRaises(sc.UnmanagedRulesError):
            ah.apply_hardening_config(cfg, account_id=ACCOUNT, token=TOKEN, base_url=self.base_url)
        # Preflight must fail before issuing any PATCH/POST/PUT mutations
        self.assertTrue(all(c[0] == "GET" for c in self.state.calls), self.state.calls)

    def test_verify_blocklist_enforces_checks_under_python_O(self) -> None:
        import subprocess
        import sys

        with tempfile.TemporaryDirectory() as td:
            res = subprocess.run(
                [sys.executable, "-O", str(SCRIPTS_DIR / "verify_blocklist.py"), "--out-dir", td],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(res.returncode, 0, "verify_blocklist.py must fail closed under python -O")
            self.assertIn("VERIFICATION FAILED", res.stderr)

    def test_sync_waf_rules_preflights_all_zones_before_any_put(self) -> None:
        self.state.zones.append({"id": "zone_second_002", "name": "second.example.com"})
        self.state.entrypoints["/zones/zone_second_002|http_request_firewall_custom"] = {
            "id": "rs_waf_2",
            "rules": [{"id": "unmanaged_1", "action": "block", "description": "Manual dashboard rule"}],
        }
        with tempfile.TemporaryDirectory() as td:
            bundle_path = Path(td) / "waf_rules_bundle.json"
            bundle_path.write_text(
                json.dumps({"zones": {"default": [{"action": "block", "expression": "true", "description": "R1"}]}}),
                encoding="utf-8",
            )
            with self.assertRaises(sc.UnmanagedRulesError):
                swr.sync_waf_rules(
                    bundle_path=bundle_path,
                    zone_names=["example.com", "second.example.com"],
                    account_id=ACCOUNT,
                    token=TOKEN,
                    base_url=self.base_url,
                )
        self.assertTrue(
            all(c[0] == "GET" for c in self.state.calls),
            f"Expected zero PUTs when second zone fails preflight, got: {self.state.calls}",
        )

    def test_waf_extra_prefix_rejects_backslash_wirefilter_escape(self) -> None:
        for bad_prefix in ['/foo\\', '/foo\\" or true', "relative/path", "/bad\nline"]:
            with self.assertRaises(ValueError, msg=f"expected rejection for {bad_prefix!r}"):
                bb.build_waf_rules_bundle(
                    waf_blocked_asns=[64512],
                    list_name="test_list",
                    generated_utc="t",
                    asndrop_count=0,
                    hosting_count=1,
                    zone_extra_prefixes={"example.com": [bad_prefix]},
                )

    def test_list_rules_lists_follows_pagination(self) -> None:
        class _PagedClient(sc.CloudflareClient):
            def __init__(self) -> None:
                super().__init__(token=TOKEN, base_url="http://127.0.0.1:1")
                self.seen: list[str] = []

            def request(self, method: str, path: str, payload=None):
                self.seen.append(path)
                if "&page=1" in path:
                    return {
                        "success": True,
                        "result": [{"id": "l1", "name": "first_list", "kind": "ip"}],
                        "result_info": {"page": 1, "total_pages": 2},
                    }
                return {
                    "success": True,
                    "result": [{"id": "l2", "name": "second_list", "kind": "redirect"}],
                    "result_info": {"page": 2, "total_pages": 2},
                }

        c = _PagedClient()
        lists = c.list_rules_lists(ACCOUNT)
        self.assertEqual([x["name"] for x in lists], ["first_list", "second_list"])
        self.assertEqual(len(c.seen), 2)

    def test_desired_url_rewrites_normalizes_host_and_validates_prefix(self) -> None:
        phases = ah._desired_zone_phase_rules(
            {"url_rewrites": [{"host": "  app.example.com  ", "target_prefix": "/sub"}]}
        )
        self.assertEqual(len(phases), 1)
        self.assertEqual(phases[0][1][0]["description"], "Rewrite app.example.com paths to /sub")
        with self.assertRaises(ValueError):
            ah._desired_zone_phase_rules(
                {"url_rewrites": [{"host": "app.example.com", "target_prefix": "  /sub  "}]}
            )

    def test_invalid_json_response_wrapped_as_api_error(self) -> None:
        from http.server import BaseHTTPRequestHandler, HTTPServer

        class _BadJsonHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b"not-valid-json")

            def log_message(self, *args):
                pass

        srv = HTTPServer(("127.0.0.1", 0), _BadJsonHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            c = sc.CloudflareClient(token=TOKEN, base_url=f"http://127.0.0.1:{srv.server_address[1]}")
            with self.assertRaises(sc.CloudflareAPIError) as ctx:
                c.request("GET", "/accounts")
            self.assertIn("Invalid JSON response", str(ctx.exception))
        finally:
            srv.shutdown()
            srv.server_close()

    def test_legacy_two_header_and_description_recognized_as_managed(self) -> None:
        self.state.entrypoints["/zones/zone_example_001|http_response_headers_transform"] = {
            "id": "rs_hdr_legacy",
            "rules": [
                {
                    "id": "legacy_hdr_1",
                    "ref": "legacy_hdr_1",
                    "action": "rewrite",
                    "description": "Set Cross-Origin-Opener-Policy and Cross-Origin-Resource-Policy",
                }
            ],
        }
        cfg = {
            "zones": [
                {
                    "name": "example.com",
                    "response_headers": {
                        "Cross-Origin-Opener-Policy": "same-origin",
                        "Cross-Origin-Resource-Policy": "same-site",
                    },
                }
            ]
        }
        summary = ah.apply_hardening_config(
            cfg, account_id=ACCOUNT, token=TOKEN, dry_run=True, check_live=True, base_url=self.base_url
        )
        self.assertEqual(summary["unmanaged"], {})
        res = ah.apply_hardening_config(
            cfg, account_id=ACCOUNT, token=TOKEN, dry_run=False, base_url=self.base_url
        )
        self.assertEqual(res["zones"]["example.com"]["response_headers"], "rs_http_response_headers_transform_zone_example_001")
        self.assertEqual(
            self.state.entrypoints["/zones/zone_example_001|http_response_headers_transform"]["rules"][0]["ref"],
            "ceh_hdr_1",
        )

    def test_waf_open_source_and_strict_custom_profiles(self) -> None:
        bundle = bb.build_waf_rules_bundle(
            waf_blocked_asns=[14061, 63949],
            list_name="us_ca_untrustworthy",
            generated_utc="2026-12-15 00:00:00 UTC",
            asndrop_count=1,
            hosting_count=1,
            zone_extra_prefixes={"strict.example": ["/scripts/"], "oss.example": ["/scripts/"]},
            zone_waf_configs={
                "strict.example": {
                    "profile": "strict",
                    "allowed_countries": ["CA", "US"],
                    "challenge_countries": ["US"],
                    "allow_zaraz_post": False,
                    "challenge_curl": True,
                },
                "oss.example": {
                    "profile": "open_source",
                    "allow_post_paths": ["/service/update2"],
                    "exempt_paths": ["/service/update2"],
                    "skip_hosts": ["ssh.oss.example"],
                },
            },
        )
        strict_rules = bundle["zones"]["strict.example"]
        self.assertEqual(len(strict_rules), 5)
        self.assertNotIn("/cdn-cgi/zaraz/", strict_rules[0]["expression"])
        self.assertIn('not ip.src.country in {"CA" "US"}', strict_rules[1]["expression"])
        self.assertTrue(strict_rules[3]["expression"].startswith('(ip.src.country eq "US" and not http.request.uri.path in {'))
        self.assertIn('"/llms.txt"', strict_rules[3]["expression"])
        self.assertIn('"/.well-known/security.txt"', strict_rules[3]["expression"])
        self.assertTrue(strict_rules[3]["expression"].endswith('and not cf.client.bot)'))
        self.assertIn('contains "curl/"', strict_rules[4]["expression"])

        oss_rules = bundle["zones"]["oss.example"]
        self.assertEqual(len(oss_rules), 4)
        self.assertEqual(oss_rules[0]["action"], "block")
        self.assertIn("/service/update2", oss_rules[0]["expression"])
        self.assertEqual([r["action"] for r in oss_rules[1:]], ["managed_challenge"] * 3)
        self.assertNotIn("not ip.src.country in", oss_rules[1]["expression"])
        self.assertIn('http.host ne "ssh.oss.example"', oss_rules[1]["expression"])
        self.assertNotIn('contains "curl/"', oss_rules[3]["expression"])

        with self.assertRaises(ValueError):
            bb.build_waf_rules_bundle(
                waf_blocked_asns=[14061],
                list_name="us_ca_untrustworthy",
                generated_utc="2026-12-15 00:00:00 UTC",
                asndrop_count=0,
                hosting_count=1,
                zone_waf_configs={"bad.example": {"allowed_countries": ["CAN"]}},
            )

    def test_waf_bundle_rejects_invalid_list_name_injection(self) -> None:
        for bad_name in ("us_ca or true", "Bad-List", "", "a" * 51):
            with self.assertRaises(ValueError, msg=f"expected rejection for {bad_name!r}"):
                bb.build_waf_rules_bundle(
                    waf_blocked_asns=[64512],
                    list_name=bad_name,
                    generated_utc="2026-12-23 00:00:00 UTC",
                    asndrop_count=0,
                    hosting_count=1,
                )

    def test_preflight_and_check_live_block_dropped_managed_refs_before_mutations(self) -> None:
        # Zone 2 has live ceh_cfg_1 + ceh_cfg_2; config only generates ceh_cfg_1.
        # Preflight must reject BEFORE mutating Zone 1 settings.
        self.state.entrypoints["/zones/zone_app_002|http_config_settings"] = {
            "id": "rs_cfg_app",
            "rules": [
                {"id": "c1", "ref": "ceh_cfg_1", "action": "set_config", "description": "Disable auto-RUM zone-wide"},
                {"id": "c2", "ref": "ceh_cfg_2", "action": "set_config", "description": "Disable BIC on API"},
            ],
        }
        cfg = {
            "zones": [
                {"name": "example.com", "settings": {"ssl": "strict"}},
                {"name": "app.example.com", "rum_config_rule": {"disable_rum_all": True}},
            ]
        }
        with self.assertRaises(sc.UnmanagedRulesError) as ctx:
            ah.apply_hardening_config(cfg, account_id=ACCOUNT, token=TOKEN, base_url=self.base_url)
        self.assertIn("app.example.com:http_config_settings", str(ctx.exception))
        self.assertTrue(all(c[0] == "GET" for c in self.state.calls), self.state.calls)

        self.state.calls.clear()
        with self.assertRaises(sc.UnmanagedRulesError):
            ah.apply_hardening_config(
                cfg, account_id=ACCOUNT, token=TOKEN, dry_run=True, check_live=True, base_url=self.base_url
            )
        self.assertTrue(all(c[0] == "GET" for c in self.state.calls), self.state.calls)

        # sync_waf_rules --check-live must also catch dropped live ceh_waf_5
        self.state.entrypoints["/zones/zone_example_001|http_request_firewall_custom"] = {
            "id": "rs_waf_1",
            "rules": [
                {"id": f"w{i}", "ref": f"ceh_waf_{i}", "action": "block", "description": f"R{i}"}
                for i in range(1, 6)
            ],
        }
        with tempfile.TemporaryDirectory() as td:
            bundle_path = Path(td) / "waf_rules_bundle.json"
            bundle_path.write_text(
                json.dumps(
                    {
                        "zones": {
                            "default": [
                                {"action": "block", "expression": "true", "description": f"R{i}"}
                                for i in range(1, 5)
                            ]
                        }
                    }
                ),
                encoding="utf-8",
            )
            self.state.calls.clear()
            with self.assertRaises(sc.UnmanagedRulesError):
                swr.sync_waf_rules(
                    bundle_path=bundle_path,
                    zone_names=["example.com"],
                    account_id=ACCOUNT,
                    token=TOKEN,
                    dry_run=True,
                    check_live=True,
                    base_url=self.base_url,
                )
            self.assertTrue(all(c[0] == "GET" for c in self.state.calls), self.state.calls)

    def test_sync_cloudflare_base_url_path_and_token_redaction(self) -> None:
        with self.assertRaises(ValueError):
            sc.CloudflareClient(token=TOKEN, base_url="http://api.cloudflare.com/client/v4")
        c = sc.CloudflareClient(token=TOKEN, base_url="http://127.0.0.1:9")
        with self.assertRaises(ValueError):
            c.request("GET", "zones")
        self.assertEqual(sc._redact_token(f"echoed {TOKEN} here", TOKEN), "echoed [REDACTED] here")

    def test_authenticated_clients_reject_http_redirects(self) -> None:
        from http.server import BaseHTTPRequestHandler, HTTPServer
        import analyze_traffic as at

        seen_paths: list[str] = []

        class _RedirectHandler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                seen_paths.append(self.path)
                self.send_response(302)
                self.send_header("Location", "http://127.0.0.1:1/steal")
                self.end_headers()

            def do_POST(self):  # noqa: N802
                seen_paths.append(self.path)
                self.send_response(307)
                self.send_header("Location", "http://127.0.0.1:1/steal")
                self.end_headers()

            def log_message(self, *args):
                pass

        srv = HTTPServer(("127.0.0.1", 0), _RedirectHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        base = f"http://127.0.0.1:{srv.server_address[1]}"
        try:
            c = sc.CloudflareClient(token=TOKEN, base_url=base)
            with self.assertRaises(sc.CloudflareAPIError) as ctx:
                c.request("GET", "/accounts")
            self.assertEqual(ctx.exception.status_code, 302)

            with mock.patch.object(at, "GRAPHQL_URL", f"{base}/graphql"):
                with self.assertRaises(RuntimeError) as gctx:
                    at.gql_request(TOKEN, "{ viewer {} }", {})
                self.assertIn("HTTP 307", str(gctx.exception))

            with mock.patch.object(at, "ZONES_API_URL", f"{base}/zones?per_page=50"):
                with self.assertRaises(RuntimeError) as zctx:
                    at.discover_zones_via_api(TOKEN)
                self.assertIn("HTTP 302", str(zctx.exception))
            self.assertEqual(len(seen_paths), 3)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
