#!/usr/bin/env python3
"""
Sync a Cloudflare WAF Custom IP List CSV (<IP_OR_CIDR>,<DESCRIPTION>) directly
to Cloudflare via the Lists API, bypassing the Dashboard's 100-line CSV upload limit.
"""

from __future__ import annotations

import argparse
import http.client
import ipaddress
import json
import os
import re
import socket
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

LIST_NAME_RE = re.compile(r"^[a-z0-9_]{1,50}$")
DEFAULT_BASE_URL = "https://api.cloudflare.com/client/v4"
RETRY_BACKOFFS = (2, 4, 8, 16, 30)
RETRYABLE_STATUS = {429, 500, 502, 503, 504}
IDEMPOTENT_METHODS = {"GET", "HEAD", "PUT", "PATCH", "DELETE"}
MAX_RETRY_AFTER_S = 120.0
MAX_ERROR_BODY_CHARS = 500
_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}


def _redact_token(text: str, token: str) -> str:
    if token and token in text:
        return text.replace(token, "[REDACTED]")
    return text


def _validate_base_url(base_url: str) -> str:
    cleaned = base_url.strip().rstrip("/")
    parsed = urllib.parse.urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if scheme == "https" and host:
        return cleaned
    if scheme == "http" and host in _LOOPBACK_HOSTS:
        return cleaned
    raise ValueError(
        f"Refusing insecure or invalid Cloudflare base URL {base_url!r}; use https:// (or http:// loopback for tests)."
    )


def _retry_after_seconds(header_value: str | None, default: float) -> float:
    """Parse a numeric Retry-After header (seconds), capped; fall back to default."""
    if header_value:
        try:
            return min(max(float(header_value.strip()), 0.0), MAX_RETRY_AFTER_S)
        except ValueError:
            pass
    return default


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        return None


_NO_REDIRECT_OPENER = urllib.request.build_opener(_NoRedirectHandler())
_ORIG_URLOPEN = urllib.request.urlopen


def _open_no_redirect(req: urllib.request.Request, timeout: int):
    if urllib.request.urlopen is not _ORIG_URLOPEN:
        return urllib.request.urlopen(req, timeout=timeout)
    return _NO_REDIRECT_OPENER.open(req, timeout=timeout)


class CloudflareAPIError(RuntimeError):
    """Raised on Cloudflare API errors or failed bulk operations."""

    def __init__(self, message: str, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


def load_csv_items(csv_path: Path, include_comments: bool = True) -> list[dict[str, str]]:
    """Parse and validate <IP_OR_CIDR>,<DESCRIPTION> lines into Cloudflare API item dicts."""
    if not csv_path.exists():
        raise FileNotFoundError(f"CSV file not found: {csv_path}")

    items: list[dict[str, str]] = []
    seen: set[str] = set()
    lines = csv_path.read_text(encoding="utf-8").splitlines()

    for idx, raw_line in enumerate(lines, start=1):
        line = raw_line.strip()
        if not line:
            continue
        if "," in line:
            ip_part, comment_part = line.split(",", 1)
        else:
            ip_part, comment_part = line, ""

        ip_str = ip_part.strip()
        if idx == 1 and ip_str.lower() in ("ip", "value", "cidr"):
            continue

        # Validate IP/CIDR syntax and normalise host bits (e.g. 10.0.0.5/24 -> 10.0.0.0/24),
        # because the Lists API rejects CIDRs with host bits set.
        net = ipaddress.ip_network(ip_str, strict=False)
        max_prefix = 32 if net.version == 4 else 128
        ip_str = str(net.network_address) if net.prefixlen == max_prefix else str(net)
        if ip_str in seen:
            continue
        seen.add(ip_str)

        entry: dict[str, str] = {"ip": ip_str}
        if include_comments:
            comment = comment_part.strip()[:500]
            if comment:
                entry["comment"] = comment
        items.append(entry)

    if not items:
        raise ValueError(f"No valid IP/CIDR entries found in {csv_path}")
    return items


class CloudflareClient:
    """Zero-dependency Cloudflare v4 API client for Rules Lists."""

    def __init__(
        self,
        token: str,
        base_url: str = DEFAULT_BASE_URL,
        timeout: int = 60,
        poll_interval: float = 1.5,
        poll_timeout: float = 300.0,
    ) -> None:
        self.token = token
        self.base_url = _validate_base_url(base_url)
        self.timeout = timeout
        self.poll_interval = poll_interval
        self.poll_timeout = poll_timeout

    def request(
        self,
        method: str,
        path: str,
        payload: object | None = None,
    ) -> dict:
        if not path.startswith("/"):
            raise ValueError(f"Cloudflare API path must start with '/': {path!r}")
        url = f"{self.base_url}{path}"
        body = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {
            "Authorization": f"Bearer {self.token}",
            "Content-Type": "application/json",
            "User-Agent": "Cloudflare-US-CA-Blocklist-Sync/1.0",
        }

        # 429 is always safe to retry (the request was not processed). 5xx responses and
        # network errors/timeouts are retried only for idempotent methods, so a POST that
        # may have succeeded server-side is never sent twice.
        idempotent = method.upper() in IDEMPOTENT_METHODS
        for attempt in range(len(RETRY_BACKOFFS) + 1):
            can_retry = attempt < len(RETRY_BACKOFFS)
            req = urllib.request.Request(url, data=body, headers=headers, method=method)
            try:
                with _open_no_redirect(req, timeout=self.timeout) as resp:
                    raw_body = resp.read().decode("utf-8", "replace")
                    try:
                        data = json.loads(raw_body)
                    except json.JSONDecodeError as exc:
                        raise CloudflareAPIError(
                            f"Invalid JSON response on {method} {path}: {exc}",
                            status_code=resp.status,
                        ) from exc
                    if not isinstance(data, dict) or not data.get("success", False):
                        raise CloudflareAPIError(
                            f"Cloudflare API {method} {path} returned success=false: {data.get('errors') if isinstance(data, dict) else data!r}",
                            status_code=resp.status,
                        )
                    return data
            except urllib.error.HTTPError as exc:
                try:
                    err_body = _redact_token(
                        exc.read().decode("utf-8", "ignore")[:MAX_ERROR_BODY_CHARS],
                        self.token,
                    )
                    retry_hdr = exc.headers.get("Retry-After") if exc.headers else None
                finally:
                    exc.close()
                retryable = exc.code == 429 or (idempotent and exc.code in RETRYABLE_STATUS)
                if retryable and can_retry:
                    wait_s = _retry_after_seconds(retry_hdr, RETRY_BACKOFFS[attempt])
                    print(f"  [HTTP {exc.code}] Waiting {wait_s:g}s before retry ({attempt + 1}/{len(RETRY_BACKOFFS)})...")
                    time.sleep(wait_s)
                    continue
                raise CloudflareAPIError(
                    f"HTTP {exc.code} on {method} {path}: {err_body}",
                    status_code=exc.code,
                ) from exc
            except (urllib.error.URLError, socket.timeout, TimeoutError, ConnectionError, http.client.HTTPException) as exc:
                msg = _redact_token(str(exc), self.token)
                if idempotent and can_retry:
                    wait_s = RETRY_BACKOFFS[attempt]
                    print(f"  [network error: {msg}] Waiting {wait_s:g}s before retry ({attempt + 1}/{len(RETRY_BACKOFFS)})...")
                    time.sleep(wait_s)
                    continue
                raise CloudflareAPIError(f"Network error on {method} {path}: {msg}") from exc

        raise CloudflareAPIError(f"Exhausted retries on {method} {path}")

    def list_account_zones(self, account_id: str, per_page: int = 50) -> dict[str, str]:
        """Return {zone_name: zone_id} for every zone in the account, following pagination."""
        found: dict[str, str] = {}
        page = 1
        while True:
            resp = self.request("GET", f"/zones?account.id={account_id}&per_page={per_page}&page={page}")
            for z in resp.get("result") or []:
                found[z["name"]] = z["id"]
            info = resp.get("result_info") or {}
            total_pages = int(info.get("total_pages") or 1)
            if page >= total_pages or not resp.get("result"):
                return found
            page += 1

    def get_phase_entrypoint(self, scope_path: str, phase: str) -> dict | None:
        """GET a phase entrypoint ruleset, or None if it does not exist yet (404)."""
        try:
            return self.request("GET", f"{scope_path}/rulesets/phases/{phase}/entrypoint")["result"]
        except CloudflareAPIError as exc:
            if exc.status_code == 404:
                return None
            raise

    def discover_account_id(self) -> str:
        accounts: list[dict] = []
        page = 1
        while True:
            resp = self.request("GET", f"/accounts?per_page=50&page={page}")
            batch = resp.get("result") or []
            accounts.extend(batch)
            info = resp.get("result_info") or {}
            total_pages = int(info.get("total_pages") or 1)
            if page >= total_pages or not batch:
                break
            page += 1
        if len(accounts) == 1:
            return accounts[0]["id"]
        if not accounts:
            raise CloudflareAPIError(
                "No accounts returned by GET /accounts. Pass --account-id or set CLOUDFLARE_ACCOUNT_ID "
                "(find Account ID in Cloudflare Dashboard -> Account Home -> right sidebar)."
            )
        summary = ", ".join(f"{a.get('name')} ({a.get('id')})" for a in accounts)
        raise CloudflareAPIError(
            f"Multiple Cloudflare accounts accessible ({summary}). "
            "Pass --account-id or set CLOUDFLARE_ACCOUNT_ID to select one."
        )

    def list_rules_lists(self, account_id: str, per_page: int = 100) -> list[dict]:
        """Return every rules list in the account, following result_info.total_pages."""
        found: list[dict] = []
        page = 1
        while True:
            resp = self.request("GET", f"/accounts/{account_id}/rules/lists?per_page={per_page}&page={page}")
            batch = resp.get("result") or []
            found.extend(batch)
            info = resp.get("result_info") or {}
            total_pages = int(info.get("total_pages") or 1)
            if page >= total_pages or not batch:
                return found
            page += 1

    def get_or_create_ip_list(
        self,
        account_id: str,
        list_name: str,
        description: str,
        list_id: str | None = None,
    ) -> dict:
        if list_id:
            resp = self.request("GET", f"/accounts/{account_id}/rules/lists/{list_id}")
            lst = resp["result"]
            if lst.get("kind") != "ip":
                raise CloudflareAPIError(f"List {list_id} has kind={lst.get('kind')!r}, expected 'ip'")
            return lst

        for lst in self.list_rules_lists(account_id):
            if lst.get("name") == list_name:
                if lst.get("kind") != "ip":
                    raise CloudflareAPIError(
                        f"Existing list '{list_name}' ({lst.get('id')}) has kind={lst.get('kind')!r}, expected 'ip'"
                    )
                return lst

        created = self.request(
            "POST",
            f"/accounts/{account_id}/rules/lists",
            payload={
                "name": list_name,
                "description": description[:500],
                "kind": "ip",
            },
        )
        return created["result"]

    def wait_bulk_operation(self, account_id: str, operation_id: str) -> None:
        deadline = time.monotonic() + self.poll_timeout
        while True:
            resp = self.request("GET", f"/accounts/{account_id}/rules/lists/bulk_operations/{operation_id}")
            res = resp.get("result") or {}
            status = res.get("status")
            if status == "completed":
                return
            if status == "failed":
                raise CloudflareAPIError(f"Bulk operation {operation_id} failed: {res.get('error') or res}")
            if time.monotonic() >= deadline:
                raise CloudflareAPIError(
                    f"Timed out after {self.poll_timeout}s waiting for bulk operation {operation_id} (last status={status})"
                )
            time.sleep(self.poll_interval)

    def sync_items(
        self,
        account_id: str,
        list_id: str,
        items: list[dict[str, str]],
        batch_size: int = 0,
    ) -> None:
        if batch_size <= 0:
            try:
                resp = self.request("PUT", f"/accounts/{account_id}/rules/lists/{list_id}/items", payload=items)
                op_id = resp["result"]["operation_id"]
                print(f"  Atomic PUT submitted ({len(items):,} items, operation_id={op_id}); waiting for completion...")
                self.wait_bulk_operation(account_id, op_id)
                return
            except CloudflareAPIError as exc:
                if exc.status_code == 413:
                    print("  [413 Payload Too Large] Falling back automatically to 1,000-item chunked upload...")
                    batch_size = 1000
                else:
                    raise

        total_batches = (len(items) + batch_size - 1) // batch_size
        uploaded = 0
        for i in range(0, len(items), batch_size):
            chunk = items[i : i + batch_size]
            batch_num = i // batch_size + 1
            # Batch 1 replaces the list (PUT); later batches append (POST). If a later batch
            # fails, the live list only holds what was uploaded so far, so say so loudly.
            method = "PUT" if i == 0 else "POST"
            try:
                resp = self.request(method, f"/accounts/{account_id}/rules/lists/{list_id}/items", payload=chunk)
                op_id = resp["result"]["operation_id"]
                print(
                    f"  Batch {batch_num}/{total_batches} ({method}, {len(chunk):,} items, op={op_id})..."
                )
                self.wait_bulk_operation(account_id, op_id)
            except CloudflareAPIError as exc:
                if uploaded:
                    raise CloudflareAPIError(
                        f"Chunked upload failed at batch {batch_num}/{total_batches}: the live list now holds only "
                        f"{uploaded:,} of {len(items):,} items. Re-run the sync to restore the full list. Cause: {exc}",
                        status_code=exc.status_code,
                    ) from exc
                raise
            uploaded += len(chunk)

    def get_list(self, account_id: str, list_id: str) -> dict:
        return self.request("GET", f"/accounts/{account_id}/rules/lists/{list_id}")["result"]


MANAGED_REF_PREFIX = "ceh_"


class UnmanagedRulesError(CloudflareAPIError):
    """Raised when a full-replace PUT would delete rules this toolkit does not manage."""


def tag_managed_rules(rules: list[dict], ref_prefix: str) -> list[dict]:
    """Give each rule a stable `ref` so later runs can tell toolkit rules from dashboard rules."""
    tagged = []
    for idx, rule in enumerate(rules, 1):
        r = dict(rule)
        r.setdefault("ref", f"{MANAGED_REF_PREFIX}{ref_prefix}_{idx}")
        tagged.append(r)
    return tagged


def find_unmanaged_rules(
    existing: dict | None,
    desired_rules: list[dict],
    legacy_descriptions: set[str] | None = None,
) -> list[dict]:
    """Rules in the live entrypoint that a full-replace PUT of desired_rules would delete
    and that were not created by this toolkit (no ceh_ ref and no matching description)."""
    if not existing:
        return []
    desired_desc = {r.get("description") for r in desired_rules if r.get("description")}
    if legacy_descriptions:
        desired_desc |= {d for d in legacy_descriptions if d}
    unmanaged = []
    for rule in existing.get("rules") or []:
        ref = rule.get("ref") or ""
        if ref.startswith(MANAGED_REF_PREFIX):
            continue
        if rule.get("description") in desired_desc:
            continue
        unmanaged.append(rule)
    return unmanaged


def find_dropped_managed_refs(existing: dict | None, desired_rules: list[dict]) -> list[str]:
    """Return sorted ceh_-prefixed refs present in live entrypoint that desired_rules would drop."""
    if not existing:
        return []
    live_refs = {
        str(rule.get("ref"))
        for rule in (existing.get("rules") or [])
        if str(rule.get("ref") or "").startswith(MANAGED_REF_PREFIX)
    }
    desired_refs = {
        str(rule.get("ref"))
        for rule in desired_rules
        if str(rule.get("ref") or "").startswith(MANAGED_REF_PREFIX)
    }
    return sorted(live_refs - desired_refs)


def guard_entrypoint_put(
    client: "CloudflareClient",
    scope_path: str,
    phase: str,
    desired_rules: list[dict],
    force: bool,
    label: str,
    legacy_descriptions: set[str] | None = None,
) -> None:
    """Refuse a full-replace entrypoint PUT that would silently delete unmanaged rules or drop live ceh_ refs,
    unless force=True. Prints what would be removed either way."""
    existing = client.get_phase_entrypoint(scope_path, phase)
    unmanaged = find_unmanaged_rules(existing, desired_rules, legacy_descriptions=legacy_descriptions)
    dropped_refs = find_dropped_managed_refs(existing, desired_rules)
    if not unmanaged and not dropped_refs:
        return
    parts: list[str] = []
    if unmanaged:
        lines = "\n".join(
            f"    - id={r.get('id')} action={r.get('action')} description={r.get('description')!r}" for r in unmanaged
        )
        parts.append(f"{len(unmanaged)} unmanaged rule(s):\n{lines}")
    if dropped_refs:
        parts.append(f"live managed ceh_ ref(s) missing from desired payload: {', '.join(dropped_refs)}")
    summary = "; ".join(parts)
    if force:
        print(f"  [--force] {label}: replacing {phase} will DELETE {summary}")
        return
    raise UnmanagedRulesError(
        f"{label}: {phase} full-replace PUT refused — would delete {summary}.\n"
        "Add them to your config, delete them in the dashboard, or re-run with --force."
    )


def sync_csv_to_cloudflare(
    csv_path: Path,
    list_name: str = "us_ca_untrustworthy",
    account_id: str | None = None,
    token: str | None = None,
    list_id: str | None = None,
    description: str = "US & Canada untrustworthy/non-residential WAF blocklist",
    batch_size: int = 0,
    include_comments: bool = True,
    dry_run: bool = False,
    base_url: str = DEFAULT_BASE_URL,
    poll_interval: float = 1.5,
) -> dict:
    if not LIST_NAME_RE.match(list_name):
        raise ValueError(
            f"Invalid --list-name {list_name!r}: must match ^[a-z0-9_]{{1,50}}$ (lowercase letters, digits, underscores)"
        )

    items = load_csv_items(csv_path, include_comments=include_comments)
    payload_bytes = len(json.dumps(items).encode("utf-8"))

    if dry_run:
        print(f"DRY RUN: {csv_path}")
        print(f"  List name:    {list_name}")
        print(f"  Total items:  {len(items):,}")
        print(f"  JSON payload: {payload_bytes / 1024:,.1f} KB ({payload_bytes:,} bytes)")
        print("  Sample items:")
        for sample in items[:3]:
            print(f"    {json.dumps(sample)}")
        return {"dry_run": True, "count": len(items), "payload_bytes": payload_bytes}

    resolved_token = token or os.environ.get("CLOUDFLARE_API_TOKEN", "").strip()
    if not resolved_token:
        raise ValueError(
            "Missing Cloudflare API token. Set CLOUDFLARE_API_TOKEN or pass --token "
            "(required permission: Account -> Account Filter Lists -> Edit)."
        )

    client = CloudflareClient(
        token=resolved_token,
        base_url=base_url,
        poll_interval=poll_interval,
    )

    resolved_account = account_id or os.environ.get("CLOUDFLARE_ACCOUNT_ID", "").strip()
    if not resolved_account:
        try:
            resolved_account = client.discover_account_id()
        except CloudflareAPIError as exc:
            raise CloudflareAPIError(
                f"Could not auto-discover Account ID ({exc}). "
                "Set CLOUDFLARE_ACCOUNT_ID or pass --account-id."
            ) from exc

    lst = client.get_or_create_ip_list(
        account_id=resolved_account,
        list_name=list_name,
        description=description,
        list_id=list_id,
    )
    target_id = lst["id"]
    print(f"Syncing {len(items):,} items ({payload_bytes / 1024:,.1f} KB) to list '{lst['name']}' (id={target_id})...")
    client.sync_items(resolved_account, target_id, items, batch_size=batch_size)

    confirmed = client.get_list(resolved_account, target_id)
    num_items = confirmed.get("num_items")
    num_items_str = f"{num_items:,}" if isinstance(num_items, int) else "unknown"
    print(
        f"SYNC COMPLETE: list='{confirmed['name']}' (id={confirmed['id']}), "
        f"num_items={num_items_str}"
    )
    print(f"WAF rule expression: (ip.src in ${confirmed['name']} and not cf.client.bot)")
    return confirmed


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Sync Cloudflare WAF Custom IP List CSV directly via the Cloudflare Lists API."
    )
    parser.add_argument(
        "--csv",
        type=Path,
        default=Path(__file__).resolve().parent.parent / "output" / "cloudflare_us_ca_blocklist.csv",
        help="Path to Cloudflare IP list CSV (default: ./output/cloudflare_us_ca_blocklist.csv)",
    )
    parser.add_argument(
        "--account-id",
        default=None,
        help="Cloudflare Account ID (defaults to CLOUDFLARE_ACCOUNT_ID env var, or auto-discovered if token has read access)",
    )
    parser.add_argument(
        "--token",
        default=None,
        help="Cloudflare API Token with Account Filter Lists Edit permission (defaults to CLOUDFLARE_API_TOKEN env var)",
    )
    parser.add_argument(
        "--list-name",
        default="us_ca_untrustworthy",
        help="Target custom IP list name, ^[a-z0-9_]{1,50}$ (default: us_ca_untrustworthy)",
    )
    parser.add_argument(
        "--list-id",
        default=None,
        help="Optional existing Cloudflare List UUID (if omitted, looks up or creates by --list-name)",
    )
    parser.add_argument(
        "--description",
        default="US & Canada untrustworthy/non-residential WAF blocklist",
        help="List description when creating a new list (max 500 chars)",
    )
    parser.add_argument(
        "--batch-size",
        type=int,
        default=0,
        help="Items per request; 0 = single atomic PUT with automatic 413 fallback to 1,000-item chunks (default: 0)",
    )
    parser.add_argument(
        "--no-comments",
        action="store_true",
        help="Omit comment strings to reduce JSON payload size",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate CSV and inspect payload metrics without calling the Cloudflare API",
    )
    parser.add_argument(
        "--base-url",
        default=DEFAULT_BASE_URL,
        help=argparse.SUPPRESS,
    )
    parser.add_argument(
        "--poll-interval",
        type=float,
        default=1.5,
        help=argparse.SUPPRESS,
    )

    args = parser.parse_args()
    try:
        sync_csv_to_cloudflare(
            csv_path=args.csv,
            list_name=args.list_name,
            account_id=args.account_id,
            token=args.token,
            list_id=args.list_id,
            description=args.description,
            batch_size=args.batch_size,
            include_comments=not args.no_comments,
            dry_run=args.dry_run,
            base_url=args.base_url,
            poll_interval=args.poll_interval,
        )
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
