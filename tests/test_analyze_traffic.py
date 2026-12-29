"""Unit tests for scripts/analyze_traffic.py (PII-free WAF & slip-through pattern analyzer)."""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import analyze_traffic as at  # noqa: E402


class TestAnalyzeTraffic(unittest.TestCase):
    def test_graphql_queries_never_select_client_ip(self) -> None:
        for name, query in [
            ("FW_PAGE_QUERY", at.FW_PAGE_QUERY),
            ("HTTP_1H_QUERY", at.HTTP_1H_QUERY),
            ("RUM_QUERY", at.RUM_QUERY),
            ("ACCESS_FAIL_QUERY", at.ACCESS_FAIL_QUERY),
        ]:
            self.assertNotIn("clientip", query.lower(), f"{name} must stay strictly PII-free")

    def test_classify_exploit_paths_and_suspicious_uas(self) -> None:
        self.assertEqual(at.classify_exploit_path("/wordpress/wp-json/batch/v1"), "wp-json")
        self.assertEqual(at.classify_exploit_path("/wp-admin/install.php"), "wp-admin/content/includes")
        self.assertEqual(at.classify_exploit_path("/.env"), "dotenv/secret")
        self.assertEqual(at.classify_exploit_path("/index.php"), "php-probe")
        self.assertIsNone(at.classify_exploit_path("/posts/hello-world/"))

        self.assertEqual(at.classify_suspicious_ua(""), "empty-ua")
        self.assertEqual(at.classify_suspicious_ua("http://example.org/wp-admin/install.php"), "url-in-ua")
        self.assertEqual(at.classify_suspicious_ua("Mozilla/5.0 (l9scan/2.0)"), "l9scan")
        self.assertEqual(at.classify_suspicious_ua("python-requests/2.34.2"), "script-client")
        self.assertIsNone(at.classify_suspicious_ua("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0"))

    def test_utility_host_misuse_detection(self) -> None:
        self.assertFalse(at.is_utility_host_misuse("mta-sts.titanhold.ca", "/.well-known/mta-sts.txt"))
        self.assertTrue(at.is_utility_host_misuse("mta-sts.titanhold.ca", "/"))
        self.assertTrue(at.is_utility_host_misuse("mta-sts.example.com", "/app.js"))
        self.assertFalse(at.is_utility_host_misuse("titanhold.ca", "/"))

    def test_analyze_zone_firewall_detects_gaps_bypasses_bursts_and_unlisted_asns(self) -> None:
        events = []
        # 30 managed_challenge events hitting /wp-json/batch/v1 from an unlisted ASN
        for i in range(30):
            events.append(
                {
                    "datetime": f"2026-12-17T10:{i:02d}:00Z",
                    "action": "managed_challenge",
                    "source": "firewallCustom",
                    "ruleId": "r3",
                    "clientAsn": 218785,
                    "clientASNDescription": "TC DATACENTER LIMITED",
                    "clientCountryName": "PL",
                    "clientRequestHTTPHost": "titaniumos.org",
                    "clientRequestHTTPMethodName": "GET",
                    "clientRequestPath": "/wp-json/batch/v1",
                    "userAgent": "Mozilla/5.0 (l9scan/2.0)",
                }
            )
        # 25 challenge solves/bypasses on mta-sts.example.com
        for i in range(25):
            events.append(
                {
                    "datetime": f"2026-12-17T11:{i:02d}:00Z",
                    "action": "managed_challenge_interactive_solved" if i < 5 else "managed_challenge_bypassed",
                    "source": "firewallCustom",
                    "ruleId": "r4",
                    "clientAsn": 14618,
                    "clientASNDescription": "Amazon.com, Inc.",
                    "clientCountryName": "US",
                    "clientRequestHTTPHost": "mta-sts.example.com",
                    "clientRequestHTTPMethodName": "GET",
                    "clientRequestPath": "/",
                    "userAgent": "",
                }
            )
        # Low-baseline hours so hour 10 triggers burst detector (>3x median & >=20)
        for hr in (12, 13, 14, 15):
            events.append(
                {
                    "datetime": f"2026-12-17T{hr:02d}:00:00Z",
                    "action": "block",
                    "source": "firewallCustom",
                    "ruleId": "r1",
                    "clientAsn": 14618,
                    "clientASNDescription": "Amazon.com, Inc.",
                    "clientCountryName": "US",
                    "clientRequestHTTPHost": "titaniumos.org",
                    "clientRequestHTTPMethodName": "GET",
                    "clientRequestPath": "/robots.txt",
                    "userAgent": "sqlmap/1.8",
                }
            )

        res = at.analyze_zone_firewall("titaniumos.org", events, known_asns={14618}, truncated=False)
        self.assertEqual(res["total_events"], 59)
        self.assertEqual(res["rule1_escalation_gaps"][0]["signature"], "wp-json")
        self.assertEqual(res["rule1_escalation_gaps"][0]["events"], 30)
        self.assertEqual(res["unlisted_offender_asns"][0]["asn"], 218785)
        self.assertEqual(res["unlisted_offender_asns"][0]["events"], 30)
        self.assertTrue(len(res["challenge_bypasses_and_solves"]) >= 2)
        self.assertEqual(res["discovery_false_positives"][0]["path"], "/robots.txt")
        self.assertEqual(res["utility_host_misuse"][0]["host"], "mta-sts.example.com")
        self.assertTrue(any(b["hour"] == "2026-12-17T10Z" for b in res["hourly_bursts"]))

    def test_analyze_zone_firewall_skips_blocked_utility_and_internal_discovery(self) -> None:
        events = [
            {
                "datetime": "2026-12-19T01:00:00Z",
                "action": "block",
                "source": "firewallCustom",
                "ruleId": "r1",
                "clientAsn": 14618,
                "clientASNDescription": "Amazon.com, Inc.",
                "clientCountryName": "US",
                "clientRequestHTTPHost": "mta-sts.example.com",
                "clientRequestHTTPMethodName": "GET",
                "clientRequestPath": "/",
                "userAgent": "",
            },
            {
                "datetime": "2026-12-19T01:01:00Z",
                "action": "block",
                "source": "firewallCustom",
                "ruleId": "r1",
                "clientAsn": 14618,
                "clientASNDescription": "Amazon.com, Inc.",
                "clientCountryName": "US",
                "clientRequestHTTPHost": "mta-sts.titanhold.ca",
                "clientRequestHTTPMethodName": "GET",
                "clientRequestPath": "/robots.txt",
                "userAgent": "",
            },
            {
                "datetime": "2026-12-19T01:02:00Z",
                "action": "block",
                "source": "firewallCustom",
                "ruleId": "r5",
                "clientAsn": 14061,
                "clientASNDescription": "DigitalOcean",
                "clientCountryName": "US",
                "clientRequestHTTPHost": "mcp-internal.example.com",
                "clientRequestHTTPMethodName": "GET",
                "clientRequestPath": "/robots.txt",
                "userAgent": "",
            },
            {
                "datetime": "2026-12-19T01:03:00Z",
                "action": "block",
                "source": "firewallCustom",
                "ruleId": "r5",
                "clientAsn": 14061,
                "clientASNDescription": "DigitalOcean",
                "clientCountryName": "US",
                "clientRequestHTTPHost": "mcp-gateway.example.com",
                "clientRequestHTTPMethodName": "GET",
                "clientRequestPath": "/robots.txt",
                "userAgent": "",
            },
            {
                "datetime": "2026-12-19T01:04:00Z",
                "action": "block",
                "source": "firewallCustom",
                "ruleId": "r5",
                "clientAsn": 14061,
                "clientASNDescription": "DigitalOcean",
                "clientCountryName": "US",
                "clientRequestHTTPHost": "ssh.example.com",
                "clientRequestHTTPMethodName": "GET",
                "clientRequestPath": "/robots.txt",
                "userAgent": "",
            },
            {
                "datetime": "2026-12-19T01:05:00Z",
                "action": "managed_challenge",
                "source": "firewallCustom",
                "ruleId": "r3",
                "clientAsn": 14618,
                "clientASNDescription": "Amazon.com, Inc.",
                "clientCountryName": "US",
                "clientRequestHTTPHost": "mta-sts.guap.ca",
                "clientRequestHTTPMethodName": "GET",
                "clientRequestPath": "/favicon.ico",
                "userAgent": "",
            },
            {
                "datetime": "2026-12-19T01:06:00Z",
                "action": "block",
                "source": "firewallCustom",
                "ruleId": "r2",
                "clientAsn": 14061,
                "clientASNDescription": "DigitalOcean",
                "clientCountryName": "DE",
                "clientRequestHTTPHost": "example.com",
                "clientRequestHTTPMethodName": "GET",
                "clientRequestPath": "/robots.txt",
                "userAgent": "",
            },
        ]
        res = at.analyze_zone_firewall("titanhold.ca", events, known_asns={14618}, truncated=False)
        self.assertEqual(res["utility_host_misuse"], [
            {"action": "managed_challenge", "host": "mta-sts.guap.ca", "path": "/favicon.ico", "events": 1}
        ])
        self.assertEqual(res["discovery_false_positives"], [
            {"action": "block", "host": "example.com", "path": "/robots.txt", "events": 1}
        ])

    def test_analyze_zone_firewall_ignores_botfight_in_rule1_and_discovery_gaps(self) -> None:
        events = [
            {
                "datetime": "2026-12-20T07:00:00Z",
                "action": "managed_challenge",
                "source": "botFight",
                "ruleId": "bf1",
                "clientAsn": 45102,
                "clientASNDescription": "Alibaba",
                "clientCountryName": "SG",
                "clientRequestHTTPHost": "example.com",
                "clientRequestHTTPMethodName": "GET",
                "clientRequestPath": "/fling.php",
                "userAgent": "python-requests/2.34",
            },
            {
                "datetime": "2026-12-20T07:01:00Z",
                "action": "managed_challenge",
                "source": "botFight",
                "ruleId": "bf1",
                "clientAsn": 45102,
                "clientASNDescription": "Alibaba",
                "clientCountryName": "SG",
                "clientRequestHTTPHost": "titanhold.ca",
                "clientRequestHTTPMethodName": "GET",
                "clientRequestPath": "/sitemap.xml",
                "userAgent": "python-requests/2.34",
            },
            {
                "datetime": "2026-12-20T07:02:00Z",
                "action": "managed_challenge",
                "source": "firewallCustom",
                "ruleId": "r3",
                "clientAsn": 9009,
                "clientASNDescription": "M247",
                "clientCountryName": "CH",
                "clientRequestHTTPHost": "guap.ca",
                "clientRequestHTTPMethodName": "GET",
                "clientRequestPath": "/fs2rust/.git/config",
                "userAgent": "Mozilla/5.0",
            },
        ]
        res = at.analyze_zone_firewall("guap.ca", events, known_asns=set(), truncated=False)
        self.assertEqual(res["rule1_escalation_gaps"], [
            {"signature": "dotenv/secret", "action": "managed_challenge", "path": "/fs2rust/.git/config", "events": 1}
        ])
        self.assertEqual(res["discovery_false_positives"], [])

    def test_analyze_zone_http_slipthrough_and_recommendations(self) -> None:
        http_groups = [
            {
                "dimensions": {"datetime": "2026-12-17T10:00:00Z"},
                "sum": {
                    "requests": 1500,
                    "cachedRequests": 120,
                    "threats": 5,
                    "responseStatusMap": [
                        {"edgeResponseStatus": 200, "requests": 600},
                        {"edgeResponseStatus": 404, "requests": 240},
                        {"edgeResponseStatus": 429, "requests": 180},
                        {"edgeResponseStatus": 522, "requests": 4},
                        {"edgeResponseStatus": 403, "requests": 476},
                    ],
                    "countryMap": [
                        {"clientCountryName": "CA", "requests": 200, "threats": 0},
                        {"clientCountryName": "BE", "requests": 900, "threats": 2},
                        {"clientCountryName": "CN", "requests": 150, "threats": 0},
                    ],
                    "threatPathingMap": [],
                },
            }
        ]
        fw_summary = {
            "total_events": 100,
            "truncated": False,
            "actions": {"block": 80, "managed_challenge": 20},
            "sources": {"firewallCustom": 100},
            "by_country": {"BE": 40, "CN": 0},
            "top_asns": [],
            "unlisted_offender_asns": [{"asn": 218785, "org": "TC DATACENTER", "country": "PL", "events": 80}],
            "top_action_paths": [],
            "suspicious_uas": [],
            "challenge_bypasses_and_solves": [],
            "rule1_escalation_gaps": [{"signature": "wp-json", "action": "managed_challenge", "path": "/wp-json/batch/v1", "events": 20}],
            "discovery_false_positives": [],
            "utility_host_misuse": [],
            "hourly_bursts": [],
        }

        http_res = at.analyze_zone_http_slipthrough("guap.ca", http_groups, fw_summary, profile="open_source")
        self.assertEqual(http_res["cache_hit_pct"], 8.0)
        self.assertEqual(http_res["status_summary"]["429"], 180)
        self.assertEqual(http_res["status_summary"]["522"], 4)
        countries = {c["country"] for c in http_res["country_slip_candidates"]}
        self.assertIn("BE", countries)
        self.assertIn("CN", countries)

        rum_res = at.analyze_rum_slipthrough(
            [
                {"sum": {"visits": 50}, "count": 50, "dimensions": {"requestHost": "mta-sts.guap.ca", "requestPath": "/", "countryName": "US", "userAgentBrowser": "Chrome", "bot": 0}},
                {"sum": {"visits": 4}, "count": 4, "dimensions": {"requestHost": "guap.ca", "requestPath": "/", "countryName": "US", "userAgentBrowser": "ChromeHeadless", "bot": 1}},
                {"sum": {"visits": 2}, "count": 2, "dimensions": {"requestHost": "example.com", "requestPath": "/", "countryName": "DE", "userAgentBrowser": "Chrome", "bot": 0}},
            ],
            strict_hosts={"example.com"},
        )
        self.assertEqual(rum_res["utility_host_pollution_visits"], 50)
        self.assertEqual(len(rum_res["headless_or_bot_rows"]), 1)
        self.assertEqual(len(rum_res["strict_geo_slip_rows"]), 1)

        recs = at.build_recommendations(
            {"guap.ca": {"firewall": fw_summary, "http": http_res}},
            rum_report=rum_res,
            access_report=at.analyze_access_failures(
                [{"count": 30, "dimensions": {"appId": "app-1", "country": "US", "hasWarpEnabled": 1}}]
            ),
        )
        codes = {r["code"] for r in recs}
        self.assertIn("RATE_LIMIT_FLOOD_SLIPTHROUGH", codes)
        self.assertIn("RULE1_EXPLOIT_PATH_GAP", codes)
        self.assertIn("MTA_STS_HOST_EXPOSURE", codes)
        self.assertIn("UNLISTED_OFFENDER_ASNS", codes)
        self.assertIn("ORIGIN_HTTP_522_TIMEOUTS", codes)
        self.assertIn("ACCESS_WARP_GEO_FAILURES", codes)

        md = at.render_markdown_report(
            {
                "meta": {"generated_utc": "2026-12-18T01:00:00Z", "since_iso": "2026-12-15T01:00:00Z", "until_iso": "2026-12-18T01:00:00Z", "hours": 72},
                "recommendations": recs,
                "zones": {"guap.ca": {"firewall": fw_summary, "http": http_res}},
                "rum": rum_res,
                "access_failures": {"total_failed": 30, "non_expected_country_failed": 30, "warp_enabled_failed": 30, "breakdown": []},
            }
        )
        self.assertIn("RATE_LIMIT_FLOOD_SLIPTHROUGH", md)
        self.assertIn("mta-sts.*", md)
        self.assertIn("Strict-Host Non-CA/US RUM Loads", md)
        self.assertIn("example.com/", md)

    def test_extract_asns_from_waf_bundle_and_pagination(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bundle = Path(td) / "waf_rules.json"
            bundle.write_text(
                json.dumps({"zones": {"z": [{"expression": "(ip.src.asnum in {14061 16509 396982})"}]}}),
                encoding="utf-8",
            )
            self.assertEqual(at.extract_asns_from_waf_bundle(bundle), {14061, 16509, 396982})

        pages = [
            {"viewer": {"zones": [{"firewallEventsAdaptive": [{"datetime": "2026-12-17T12:00:00Z"}, {"datetime": "2026-12-17T11:00:00Z"}]}]}},
            {"viewer": {"zones": [{"firewallEventsAdaptive": [{"datetime": "2026-12-17T10:00:00Z"}]}]}},
        ]
        with patch.object(at, "gql_request", side_effect=pages) as mock_gql:
            evs, trunc = at.fetch_paginated_firewall_events("tok", "zid", "2026-12-17T00:00:00Z", "2026-12-17T13:00:00Z", max_events=10, page_size=2)
            self.assertEqual(len(evs), 3)
            self.assertFalse(trunc)
            self.assertEqual(mock_gql.call_count, 2)
            self.assertEqual(mock_gql.call_args_list[1][0][2]["until"], "2026-12-17T11:00:00Z")

        # Inclusive datetime_leq boundary retains all same-second events and deduplicates rayName overlap
        self.assertIn("datetime_leq", at.FW_PAGE_QUERY)
        self.assertNotIn("datetime_lt", at.FW_PAGE_QUERY)
        overlap_pages = [
            {
                "viewer": {
                    "zones": [
                        {
                            "firewallEventsAdaptive": [
                                {"datetime": "2026-12-17T12:00:00Z", "rayName": "ray1", "action": "block"},
                                {"datetime": "2026-12-17T11:00:00Z", "rayName": "ray2", "action": "block"},
                            ]
                        }
                    ]
                }
            },
            {
                "viewer": {
                    "zones": [
                        {
                            "firewallEventsAdaptive": [
                                {"datetime": "2026-12-17T11:00:00Z", "rayName": "ray2", "action": "block"},
                                {"datetime": "2026-12-17T11:00:00Z", "rayName": "ray3", "action": "block"},
                            ]
                        }
                    ]
                }
            },
            {"viewer": {"zones": [{"firewallEventsAdaptive": []}]}},
        ]
        with patch.object(at, "gql_request", side_effect=overlap_pages):
            evs2, trunc2 = at.fetch_paginated_firewall_events(
                "tok", "zid", "2026-12-17T00:00:00Z", "2026-12-17T13:00:00Z", max_events=10, page_size=2
            )
            self.assertFalse(trunc2)
            self.assertEqual([e["rayName"] for e in evs2], ["ray1", "ray2", "ray3"])

    def test_rule1_includes_mta_sts_lock_wp_json_ds_store_l9scan_and_url_ua(self) -> None:
        import build_blocklist as bb

        bundle = bb.build_waf_rules_bundle(
            waf_blocked_asns=[14061],
            list_name="us_ca_untrustworthy",
            generated_utc="2026-12-18 01:00:00 UTC",
            asndrop_count=1,
            hosting_count=0,
            zone_waf_configs={"example.org": {"profile": "open_source", "allow_zaraz_post": False}},
        )
        r1 = bundle["zones"]["example.org"][0]["expression"]
        self.assertLess(len(r1), 4096)
        self.assertIn('starts_with(http.host, "mta-sts.") and http.request.uri.path ne "/.well-known/mta-sts.txt"', r1)
        self.assertIn('lower(http.request.uri.path) contains "/wp-json"', r1)
        self.assertIn('lower(http.request.uri.path) contains "/wp-admin"', r1)
        self.assertIn('lower(http.request.uri.path) contains "/.ds_store"', r1)
        self.assertIn('lower(http.request.uri.path) contains "/.env."', r1)
        self.assertIn('lower(http.request.uri.path) contains "wlwmanifest.xml"', r1)
        self.assertIn('lower(http.user_agent) contains "l9scan"', r1)
        self.assertIn('starts_with(lower(http.user_agent), "http://")', r1)
        self.assertIn('starts_with(lower(http.user_agent), "https://")', r1)

    def test_load_zones_and_cli_strict_hosts_default_empty(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "config.json"
            cfg_path.write_text(
                json.dumps(
                    {
                        "account_id": "acc_123",
                        "api_token": "tok_123",
                        "zones": [
                            {"name": "strict.example.com", "zone_id": "z1", "waf": {"profile": "strict", "strict_hosts": ["app.strict.example.com"]}},
                            {"name": "oss.example.com", "zone_id": "z2", "waf": {}},
                        ],
                    }
                ),
                encoding="utf-8",
            )
            zones, acct, tok, strict_hosts = at.load_zones_from_config(cfg_path)
            self.assertEqual(acct, "acc_123")
            self.assertEqual(tok, "tok_123")
            self.assertEqual(zones[0]["profile"], "strict")
            self.assertEqual(zones[1]["profile"], "open_source")
            self.assertEqual(strict_hosts, {"strict.example.com", "app.strict.example.com"})

        seen_strict_hosts: list[set[str]] = []

        def fake_rum(rows, strict_hosts=None):
            seen_strict_hosts.append(set(strict_hosts or set()))
            return {
                "total_rum_visits": 0,
                "utility_host_pollution_visits": 0,
                "utility_host_pollution_pct": 0.0,
                "utility_host_rows": [],
                "headless_or_bot_rows": [],
                "suspicious_path_rows": [],
                "strict_geo_slip_rows": [],
            }

        with (
            patch.dict("os.environ", {"CLOUDFLARE_API_TOKEN": "tok", "CLOUDFLARE_ACCOUNT_ID": "acc"}, clear=True),
            patch.object(at, "fetch_paginated_firewall_events", return_value=([], False)),
            patch.object(at, "fetch_http_1h_groups", return_value=[]),
            patch.object(at, "gql_request", return_value={"viewer": {"accounts": [{"rumPageloadEventsAdaptiveGroups": []}]}}),
            patch.object(at, "analyze_rum_slipthrough", side_effect=fake_rum),
        ):
            rc1 = at.main(["--zone", "oss.example.com:z1", "--no-access", "--json"])
            rc2 = at.main([
                "--zone", "oss.example.com:z1",
                "--strict-host", "App.Example.com",
                "--strict-host", "portal.example.com",
                "--no-access",
                "--json",
            ])
        self.assertEqual(rc1, 0)
        self.assertEqual(rc2, 0)
        self.assertEqual(seen_strict_hosts[0], set())
        self.assertEqual(seen_strict_hosts[1], {"app.example.com", "portal.example.com"})

    def test_missing_config_file_returns_error_and_default_waf_bundle_name(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            missing_cfg = Path(td) / "does-not-exist.json"
            with patch.dict("os.environ", {"CLOUDFLARE_API_TOKEN": "tok"}, clear=True):
                rc = at.main(["--config", str(missing_cfg), "--no-rum", "--no-access"])
            self.assertEqual(rc, 1)

        seen_bundle_paths: list[Path] = []

        def fake_extract(path: Path) -> set[int]:
            seen_bundle_paths.append(path)
            return set()

        with (
            patch.dict("os.environ", {"CLOUDFLARE_API_TOKEN": "tok"}, clear=True),
            patch.object(at, "fetch_paginated_firewall_events", return_value=([], False)),
            patch.object(at, "fetch_http_1h_groups", return_value=[]),
            patch.object(at, "extract_asns_from_waf_bundle", side_effect=fake_extract),
        ):
            rc = at.main(["--zone", "oss.example.com:z1", "--no-rum", "--no-access", "--json"])
        self.assertEqual(rc, 0)
        self.assertEqual(seen_bundle_paths[0].name, "waf_rules_bundle.json")

    def test_pagination_same_timestamp_boundary_does_not_double_count(self) -> None:
        ev = {
            "datetime": "2026-12-20T00:00:00Z",
            "action": "block",
            "source": "firewallCustom",
            "ruleId": "r1",
            "clientRequestPath": "/p",
        }
        ev1 = dict(ev, clientRequestPath="/1")
        ev2 = dict(ev, clientRequestPath="/2")
        responses = [
            # Page 1 (limit=3): ev1 + 2*ev at T0 (boundary count for ev = 2)
            {"viewer": {"zones": [{"firewallEventsAdaptive": [dict(ev1), dict(ev), dict(ev)]}]}},
            # Page 2: 2 skipped + 1 new ev at T0 (true boundary count = 3, NOT 2+3=5)
            {"viewer": {"zones": [{"firewallEventsAdaptive": [dict(ev), dict(ev), dict(ev)]}]}},
            # Page 3: 3 skipped + 1 new ev at T0
            {"viewer": {"zones": [{"firewallEventsAdaptive": [dict(ev), dict(ev), dict(ev), dict(ev)]}]}},
            # Page 4: older/distinct event terminates pagination
            {"viewer": {"zones": [{"firewallEventsAdaptive": [dict(ev2)]}]}},
        ]
        with patch.object(at, "gql_request", side_effect=responses):
            events, truncated = at.fetch_paginated_firewall_events(
                "tok", "zid", "2026-12-19T00:00:00Z", "2026-12-21T00:00:00Z", max_events=20, page_size=3
            )
        self.assertFalse(truncated)
        # ev1 + 2*ev (p1) + 1*ev (p2) + 1*ev (p3) + ev2 (p4) = 6 events
        self.assertEqual(len(events), 6)

    def test_discover_zones_via_api_paginates_and_redacts_token(self) -> None:
        import io
        from urllib.error import HTTPError

        class _FakeResp:
            def __init__(self, body: dict) -> None:
                self._raw = json.dumps(body).encode("utf-8")

            def read(self) -> bytes:
                return self._raw

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        p1 = _FakeResp({
            "success": True,
            "result": [{"name": "a.example", "id": "z1"}],
            "result_info": {"page": 1, "total_pages": 2},
        })
        p2 = _FakeResp({
            "success": True,
            "result": [{"name": "b.example", "id": "z2"}],
            "result_info": {"page": 2, "total_pages": 2},
        })
        with patch.object(at.urllib.request, "urlopen", side_effect=[p1, p2]) as op:
            zones = at.discover_zones_via_api("secret_tok_123")
        self.assertEqual([z["name"] for z in zones], ["a.example", "b.example"])
        self.assertEqual(op.call_count, 2)

        err = HTTPError(at.GRAPHQL_URL, 403, "Forbidden", {}, io.BytesIO(b"bad secret_tok_123"))
        with patch.object(at.urllib.request, "urlopen", side_effect=err):
            with self.assertRaises(RuntimeError) as ctx:
                at.gql_request("secret_tok_123", "{viewer{}}", {})
        self.assertNotIn("secret_tok_123", str(ctx.exception))
        self.assertIn("[REDACTED]", str(ctx.exception))

    def test_custom_utility_host_prefix_suppresses_discovery_false_positives(self) -> None:
        events = [
            {
                "datetime": "2026-12-20T08:00:00Z",
                "action": "block",
                "source": "firewallCustom",
                "ruleId": "r5",
                "clientAsn": 14061,
                "clientASNDescription": "DigitalOcean",
                "clientCountryName": "US",
                "clientRequestHTTPHost": "bastion-eu.example.com",
                "clientRequestHTTPMethodName": "GET",
                "clientRequestPath": "/robots.txt",
                "userAgent": "",
            }
        ]
        default_res = at.analyze_zone_firewall("example.com", events, known_asns=set(), truncated=False)
        self.assertEqual(len(default_res["discovery_false_positives"]), 1)

        custom_res = at.analyze_zone_firewall(
            "example.com",
            events,
            known_asns=set(),
            truncated=False,
            utility_host_prefixes=("mta-sts.", "mcp-", "ssh.", "bastion-"),
        )
        self.assertEqual(custom_res["discovery_false_positives"], [])


if __name__ == "__main__":
    unittest.main()
