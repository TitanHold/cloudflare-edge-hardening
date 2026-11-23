#!/usr/bin/env python3
"""
End-to-end test suite for scripts/sync_cloudflare.py using an ephemeral local mock
Cloudflare v4 Rules Lists API server. Uses generated output CSV if present or a
deterministic 2,050-entry synthetic fixture on a fresh checkout.
"""

from __future__ import annotations

import http.server
import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

ROOT_DIR = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = ROOT_DIR / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import sync_cloudflare as sc


class MockCloudflareState:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.lists: dict[str, dict] = {}
        self.items: dict[str, list[dict]] = {}
        self.bulk_ops: dict[str, dict] = {}
        self.active_op: str | None = None
        self.op_counter = 0
        self.put_413_once = False
        self.transient_429_once = False
        self.last_auth_header: str | None = None
        self.calls: list[tuple[str, str]] = []


def make_handler(state: MockCloudflareState):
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
            body = self.rfile.read(length) if length > 0 else b""
            return json.loads(body.decode("utf-8")) if body else None

        def _check_auth(self) -> bool:
            auth = self.headers.get("Authorization", "")
            state.last_auth_header = auth
            if not auth.startswith("Bearer ") or len(auth) < 10:
                self._send_json(401, {"success": False, "errors": [{"code": 10000, "message": "Unauthorized"}]})
                return False
            return True

        def do_GET(self) -> None:
            if not self._check_auth():
                return
            path = self.path.split("?", 1)[0]
            with state.lock:
                state.calls.append(("GET", path))
                if state.transient_429_once:
                    state.transient_429_once = False
                    self._send_json(429, {"success": False, "errors": [{"code": 10000, "message": "Rate limited"}]})
                    return

                if path == "/accounts":
                    self._send_json(
                        200,
                        {"success": True, "result": [{"id": "acc_1234567890abcdef1234567890abcd", "name": "Test Account"}]},
                    )
                    return

                parts = path.strip("/").split("/")
                if len(parts) == 4 and parts[0] == "accounts" and parts[2:] == ["rules", "lists"]:
                    res = []
                    for lid, lst in state.lists.items():
                        copy = dict(lst)
                        copy["num_items"] = len(state.items.get(lid, []))
                        res.append(copy)
                    self._send_json(200, {"success": True, "result": res})
                    return

                if len(parts) == 5 and parts[0] == "accounts" and parts[2:4] == ["rules", "lists"]:
                    lid = parts[4]
                    if lid not in state.lists:
                        self._send_json(404, {"success": False, "errors": [{"message": "Not found"}]})
                        return
                    copy = dict(state.lists[lid])
                    copy["num_items"] = len(state.items.get(lid, []))
                    self._send_json(200, {"success": True, "result": copy})
                    return

                if len(parts) == 6 and parts[2:5] == ["rules", "lists", "bulk_operations"]:
                    op_id = parts[5]
                    op = state.bulk_ops.get(op_id)
                    if not op:
                        self._send_json(404, {"success": False, "errors": [{"message": "Op not found"}]})
                        return
                    op["polls"] += 1
                    if op["polls"] == 1:
                        status = "pending"
                    elif op["polls"] == 2:
                        status = "running"
                    else:
                        status = "completed"
                        if state.active_op == op_id:
                            state.active_op = None
                    self._send_json(200, {"success": True, "result": {"id": op_id, "status": status}})
                    return

            self._send_json(404, {"success": False, "errors": [{"message": f"Unhandled GET {path}"}]})

        def do_POST(self) -> None:
            if not self._check_auth():
                return
            path = self.path.split("?", 1)[0]
            body = self._read_json()
            parts = path.strip("/").split("/")
            with state.lock:
                state.calls.append(("POST", path))
                if len(parts) == 4 and parts[2:] == ["rules", "lists"]:
                    lid = f"list_{len(state.lists) + 1:027d}"
                    lst = {
                        "id": lid,
                        "name": body["name"],
                        "description": body.get("description", ""),
                        "kind": body["kind"],
                        "num_items": 0,
                    }
                    state.lists[lid] = lst
                    state.items[lid] = []
                    self._send_json(200, {"success": True, "result": lst})
                    return

                if len(parts) == 6 and parts[2:4] == ["rules", "lists"] and parts[5] == "items":
                    lid = parts[4]
                    if state.active_op is not None:
                        self._send_json(429, {"success": False, "errors": [{"message": "Bulk operation in progress"}]})
                        return
                    for entry in body:
                        assert set(entry.keys()) <= {"ip", "comment"}, f"Bad schema keys: {entry}"
                        assert "ip" in entry
                    state.items[lid].extend(body)
                    state.op_counter += 1
                    op_id = f"op_{state.op_counter:029d}"
                    state.active_op = op_id
                    state.bulk_ops[op_id] = {"polls": 0}
                    self._send_json(200, {"success": True, "result": {"operation_id": op_id}})
                    return

            self._send_json(404, {"success": False, "errors": [{"message": f"Unhandled POST {path}"}]})

        def do_PUT(self) -> None:
            if not self._check_auth():
                return
            path = self.path.split("?", 1)[0]
            body = self._read_json()
            parts = path.strip("/").split("/")
            with state.lock:
                state.calls.append(("PUT", path))
                if state.put_413_once:
                    state.put_413_once = False
                    self._send_json(413, {"success": False, "errors": [{"message": "Payload too large"}]})
                    return
                if len(parts) == 6 and parts[2:4] == ["rules", "lists"] and parts[5] == "items":
                    lid = parts[4]
                    if state.active_op is not None:
                        self._send_json(429, {"success": False, "errors": [{"message": "Bulk operation in progress"}]})
                        return
                    for entry in body:
                        assert set(entry.keys()) <= {"ip", "comment"}, f"Bad schema keys: {entry}"
                        assert "ip" in entry
                    state.items[lid] = list(body)
                    state.op_counter += 1
                    op_id = f"op_{state.op_counter:029d}"
                    state.active_op = op_id
                    state.bulk_ops[op_id] = {"polls": 0}
                    self._send_json(200, {"success": True, "result": {"operation_id": op_id}})
                    return

            self._send_json(404, {"success": False, "errors": [{"message": f"Unhandled PUT {path}"}]})

    return Handler


class TestSyncCloudflare(unittest.TestCase):
    REAL_CSV_PATH = ROOT_DIR / "output" / "cloudflare_us_ca_blocklist.csv"
    _tmp_dir: tempfile.TemporaryDirectory[str] | None = None
    csv_path: Path

    @classmethod
    def setUpClass(cls) -> None:
        if cls.REAL_CSV_PATH.exists():
            cls.csv_path = cls.REAL_CSV_PATH
        else:
            cls._tmp_dir = tempfile.TemporaryDirectory()
            fixture = Path(cls._tmp_dir.name) / "fixture_blocklist.csv"
            lines = []
            for i in range(2050):
                b2 = (i // 256) % 256
                b3 = i % 256
                lines.append(f"198.51.{b2}.{b3},T1:Global-Malicious | GLOBAL | AS64496 Example")
            fixture.write_text("\n".join(lines) + "\n", encoding="utf-8")
            cls.csv_path = fixture

    @classmethod
    def tearDownClass(cls) -> None:
        if cls._tmp_dir is not None:
            cls._tmp_dir.cleanup()

    def _expected_count(self) -> int:
        return len([line for line in self.csv_path.read_text(encoding="utf-8").splitlines() if line.strip()])

    def setUp(self) -> None:
        self.expected_count = self._expected_count()
        self.state = MockCloudflareState()
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), make_handler(self.state))
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base_url = f"http://127.0.0.1:{self.port}"

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def test_1_new_list_atomic_put_full_csv(self) -> None:
        res = sc.sync_csv_to_cloudflare(
            csv_path=self.csv_path,
            list_name="us_ca_untrustworthy",
            token="cf_test_token_123456",
            base_url=self.base_url,
            poll_interval=0.01,
        )
        self.assertEqual(res["num_items"], self.expected_count)
        self.assertEqual(self.state.last_auth_header, "Bearer cf_test_token_123456")
        lid = res["id"]
        self.assertEqual(len(self.state.items[lid]), self.expected_count)
        self.assertIn("ip", self.state.items[lid][0])
        self.assertIn("comment", self.state.items[lid][0])
        self.assertNotIn("description", self.state.items[lid][0])

    def test_2_existing_list_chunked_batch_1000(self) -> None:
        lid = "existing_list_00000000000000000001"
        self.state.lists[lid] = {"id": lid, "name": "us_ca_untrustworthy", "kind": "ip", "num_items": 5}
        self.state.items[lid] = [{"ip": "1.2.3.4"}]

        res = sc.sync_csv_to_cloudflare(
            csv_path=self.csv_path,
            list_name="us_ca_untrustworthy",
            account_id="acc_1234567890abcdef1234567890abcd",
            token="cf_test_token_123456",
            batch_size=1000,
            base_url=self.base_url,
            poll_interval=0.01,
        )
        self.assertEqual(res["num_items"], self.expected_count)
        puts = [c for c in self.state.calls if c[0] == "PUT"]
        posts_items = [c for c in self.state.calls if c[0] == "POST" and c[1].endswith("/items")]
        self.assertEqual(len(puts), 1)
        self.assertEqual(len(posts_items), (self.expected_count - 1) // 1000)

    def test_3_atomic_413_auto_fallback_to_chunks(self) -> None:
        self.state.put_413_once = True
        res = sc.sync_csv_to_cloudflare(
            csv_path=self.csv_path,
            list_name="us_ca_untrustworthy",
            token="cf_test_token_123456",
            batch_size=0,
            base_url=self.base_url,
            poll_interval=0.01,
        )
        self.assertEqual(res["num_items"], self.expected_count)
        puts = [c for c in self.state.calls if c[0] == "PUT"]
        self.assertEqual(len(puts), 2)

    def test_4_transient_429_retry(self) -> None:
        self.state.transient_429_once = True
        with mock.patch.object(sc, "RETRY_BACKOFFS", (0.01, 0.01)):
            res = sc.sync_csv_to_cloudflare(
                csv_path=self.csv_path,
                list_name="us_ca_untrustworthy",
                token="cf_test_token_123456",
                base_url=self.base_url,
                poll_interval=0.01,
            )
        self.assertEqual(res["num_items"], self.expected_count)


if __name__ == "__main__":
    unittest.main()
