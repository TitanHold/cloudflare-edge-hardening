#!/usr/bin/env python3
"""Tests for the read-only post-deploy probe mode in scripts/verify_live.py."""

from __future__ import annotations

import io
import json
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import verify_live as vl  # noqa: E402

GOOD_HEADERS = {
    "strict-transport-security": "max-age=31536000; includeSubDomains; preload",
    "x-content-type-options": "nosniff",
    "content-security-policy": "default-src 'self'",
}


class ClassifyProbeTests(unittest.TestCase):
    def test_pass_requires_200_and_security_headers(self) -> None:
        verdict, _ = vl.classify_probe(200, GOOD_HEADERS)
        self.assertEqual(verdict, vl.PROBE_PASS)

    def test_missing_csp_fails_unless_not_expected(self) -> None:
        hdrs = {k: v for k, v in GOOD_HEADERS.items() if k != "content-security-policy"}
        verdict, detail = vl.classify_probe(200, hdrs)
        self.assertEqual(verdict, vl.PROBE_FAIL)
        self.assertIn("csp", detail)
        self.assertEqual(vl.classify_probe(200, hdrs, expect_csp=False)[0], vl.PROBE_PASS)

    def test_waf_challenge_is_inconclusive_not_failure(self) -> None:
        for status in (403, 503):
            verdict, _ = vl.classify_probe(status, {"cf-mitigated": "challenge"})
            self.assertEqual(verdict, vl.PROBE_CHALLENGED)

    def test_plain_403_and_network_error_fail(self) -> None:
        self.assertEqual(vl.classify_probe(403, {})[0], vl.PROBE_FAIL)
        self.assertEqual(vl.classify_probe(500, GOOD_HEADERS)[0], vl.PROBE_FAIL)
        self.assertEqual(vl.classify_probe(0, {})[0], vl.PROBE_FAIL)

    def test_exit_codes(self) -> None:
        p = {"verdict": vl.PROBE_PASS}
        c = {"verdict": vl.PROBE_CHALLENGED}
        f = {"verdict": vl.PROBE_FAIL}
        self.assertEqual(vl.probe_exit_code([p, p]), 0)
        self.assertEqual(vl.probe_exit_code([p, c]), 2)
        self.assertEqual(vl.probe_exit_code([p, c, f]), 1)


class ProbeDomainsTests(unittest.TestCase):
    def test_normalize_url(self) -> None:
        self.assertEqual(vl.normalize_probe_url("farm.paolucci.ca"), "https://farm.paolucci.ca/")
        self.assertEqual(vl.normalize_probe_url("https://x.example/"), "https://x.example/")

    def test_probe_domains_is_read_only_get(self) -> None:
        calls: list[str] = []

        def fake_fetch(url: str, *a, **kw):  # type: ignore[no-untyped-def]
            calls.append(kw.get("method", "GET"))
            return 200, dict(GOOD_HEADERS), "<html></html>"

        with mock.patch.object(vl, "fetch_http", side_effect=fake_fetch):
            res = vl.probe_domains(["a.example", "b.example"])
        self.assertEqual([r["verdict"] for r in res], [vl.PROBE_PASS, vl.PROBE_PASS])
        self.assertEqual(set(calls), {"GET"})

    def test_cli_json_exit_code_for_challenge(self) -> None:
        with mock.patch.object(vl, "fetch_http", return_value=(403, {"cf-mitigated": "challenge"}, "")):
            buf = io.StringIO()
            with mock.patch.object(sys, "argv", ["verify_live.py", "--probe", "--json", "--url", "a.example"]):
                with redirect_stdout(buf):
                    code = vl.main()
        self.assertEqual(code, 2)
        payload = json.loads(buf.getvalue())
        self.assertEqual(payload["results"][0]["verdict"], vl.PROBE_CHALLENGED)


if __name__ == "__main__":
    unittest.main()
