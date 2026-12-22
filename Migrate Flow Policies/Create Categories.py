#!/usr/bin/env python3
"""Create Nutanix Prism Central categories and values from an Excel spreadsheet.

Reads category keys from Column C and values (IPs, CIDRs, or VM names) from
Column H. Empty Column C rows are skipped, and all values sharing the
same Column C key are grouped and added as values under that category key.
"""

from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass
import getpass
import ipaddress
import json
import os
import re
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Iterable

import openpyxl

DEFAULT_EXCEL_FILE = Path(__file__).resolve().parent / "Sample Data New.xlsx"
DEFAULT_CREATED_FILE = Path(__file__).resolve().parent / "created_categories.json"
FLOW_POLICY_SCRIPT = Path(__file__).resolve().parent / "Create Flow Policies.py"
DEFAULT_PC_PORT = 9440
DEFAULT_PRISM_API_VERSION = "v4.2"
PRISM_CATEGORY_API_CANDIDATES = ("v4.2", "v4.1", "v4.0", "v4.0.b1", "v4.0.a2")
DEFAULT_CARDINALITY = 64
MAX_NUTANIX_CATEGORY_LEN = 64
MAX_EXPANDED_IP_RANGE = 1024

# Characters disallowed by Nutanix Prism Central in category keys and values.
INVALID_CHARS_PATTERN = re.compile(r'[/,!"#%\'()*+:;=?`|\[\]^&]')
INVALID_FIRST_CHAR_PATTERN = re.compile(r'^[$]')
UUID_PATTERN = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
IP_RANGE_PATTERN = re.compile(
    r"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s*-\s*(\d{1,3}(?:\.\d{1,3}){3})\s*$"
)


@dataclass(frozen=True)
class FailedCategory:
    """Represents a category key or key-value pair that failed or was skipped."""

    key: str
    value: str | None
    reason: str
    ref: str = ""

    def format_label(self) -> str:
        if self.value is None:
            return f"Key '{self.key}'"
        return f"{self.key} = {self.value}"


def split_cell_values(raw_value: object) -> list[str]:
    """Split a cell value on commas/semicolons/newlines and clear surrounding spaces."""
    if raw_value is None:
        return []
    text = str(raw_value).strip()
    if not text:
        return []
    parts = re.split(r"\s*[,;\n\r]+\s*", text)
    cleaned: list[str] = []
    for part in parts:
        item = part.strip()
        if not item:
            continue
        # Remove accidental internal whitespace inside IPs/CIDRs/ranges; collapse spaces otherwise.
        if re.fullmatch(r"[0-9./\-\s]+", item):
            item = re.sub(r"\s+", "", item)
        else:
            item = re.sub(r"\s+", " ", item)
        if item:
            cleaned.append(item)
    return cleaned


def normalize_key(text: str) -> str:
    """Normalize a category key by converting '&' to 'and' and collapsing spaces."""
    cleaned = text.strip().replace("&", " and ")
    return re.sub(r"\s+", " ", cleaned).strip()


def sanitize_category_text(text: str) -> str:
    """Replace characters disallowed by Nutanix categories and enforce length."""
    cleaned = normalize_key(text).replace("/", "_")
    cleaned = INVALID_CHARS_PATTERN.sub("_", cleaned)
    cleaned = INVALID_FIRST_CHAR_PATTERN.sub("_", cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    if len(cleaned) > MAX_NUTANIX_CATEGORY_LEN:
        cleaned = cleaned[:MAX_NUTANIX_CATEGORY_LEN].rstrip()
    return cleaned


def find_nutanix_compatibility_issues(text: str) -> list[str]:
    """Return human-readable warnings if a key or value violates Nutanix rules."""
    issues: list[str] = []
    if len(text) > MAX_NUTANIX_CATEGORY_LEN:
        issues.append(f"exceeds {MAX_NUTANIX_CATEGORY_LEN} chars ({len(text)})")
    bad_chars = sorted(set(INVALID_CHARS_PATTERN.findall(text)))
    if INVALID_FIRST_CHAR_PATTERN.match(text):
        bad_chars.append("$ (leading)")
    if bad_chars:
        issues.append(f"contains restricted characters: {' '.join(bad_chars)}")
    return issues


def read_categories_from_excel(
    excel_path: Path,
    sheet_name: str | None = None,
    start_row: int = 2,
    key_col: int = 3,
    value_cols: Iterable[int] = (8,),
    sanitize: bool = False,
    skipped_out: list[FailedCategory] | None = None,
) -> dict[str, list[str]]:
    """Load category key -> unique ordered values mapping from an Excel file.

    Args:
        excel_path: Path to the `.xlsx` workbook.
        sheet_name: Optional worksheet name (defaults to the active sheet).
        start_row: 1-based row index to begin reading (2 skips header row 1).
        key_col: 1-based column index for category key (3 = Column C).
        value_cols: 1-based column indices for values (8 = Column H).
        sanitize: If True, sanitize keys/values to match Nutanix character rules.
        skipped_out: Optional list populated with skipped targets (`ANY`, subnets,
            unresolved NSX UUIDs, oversized IP ranges).
    """
    if not excel_path.exists():
        raise FileNotFoundError(f"Excel file not found: {excel_path}")

    target_value_cols = tuple(value_cols)
    workbook = openpyxl.load_workbook(excel_path, data_only=True, read_only=True)
    try:
        if sheet_name:
            if sheet_name not in workbook.sheetnames:
                raise ValueError(
                    f"Sheet '{sheet_name}' not found. Available: {workbook.sheetnames}"
                )
            sheet = workbook[sheet_name]
        else:
            sheet = workbook.active

        grouped: dict[str, list[str]] = {}
        seen_per_key: dict[str, set[str]] = {}
        seen_skipped: set[tuple[str, str, int]] = set()

        def _record_skip(
            cat_key: str, raw_val: str, reason: str, excel_row: int, ref: str = ""
        ) -> None:
            if skipped_out is not None and (cat_key, raw_val, excel_row) not in seen_skipped:
                seen_skipped.add((cat_key, raw_val, excel_row))
                skipped_out.append(
                    FailedCategory(key=cat_key, value=raw_val, reason=reason, ref=ref)
                )

        # Always ignore row 1 (header row) even if a smaller start_row is passed.
        effective_start_row = max(2, start_row)
        for row_idx, row in enumerate(
            sheet.iter_rows(min_row=effective_start_row, values_only=True),
            start=effective_start_row,
        ):
            raw_key = row[key_col - 1] if len(row) >= key_col else None
            if raw_key is None or not str(raw_key).strip():
                # Column C is empty: skip to the next row.
                continue

            key = normalize_key(str(raw_key))
            if sanitize:
                key = sanitize_category_text(key)
            if not key:
                continue

            order_val = str(row[0]).strip() if len(row) >= 1 and row[0] is not None else ""
            rule_name = str(row[3]).strip() if len(row) >= 4 and row[3] is not None else ""
            rule_id = str(row[4]).strip() if len(row) >= 5 and row[4] is not None else ""
            head = f"Row {row_idx}"
            if rule_id:
                head += f"/ID {rule_id}"
            elif order_val:
                head += f"/Ord {order_val}"
            row_ref = f"{head} '{rule_name}'" if rule_name else head

            values: list[str] = []
            for col_idx in target_value_cols:
                raw_values = row[col_idx - 1] if len(row) >= col_idx else None
                values.extend(split_cell_values(raw_values))
            if not values:
                continue

            expanded_values: list[str] = []
            for val in values:
                val_clean = val.strip()
                if not val_clean:
                    continue
                if val_clean.upper() == "ANY":
                    _record_skip(
                        key, val_clean, "Ignored destination 'ANY'", row_idx, row_ref
                    )
                    continue
                if is_uuid_string(val_clean):
                    _record_skip(
                        key,
                        val_clean,
                        "Skipped unresolved NSX UUID destination",
                        row_idx,
                        row_ref,
                    )
                    continue
                if is_subnet_target(val_clean):
                    _record_skip(
                        key,
                        val_clean,
                        "Ignored subnet secured entity",
                        row_idx,
                        row_ref,
                    )
                    continue
                expanded_ips, range_err = expand_ipv4_range(val_clean)
                if range_err:
                    _record_skip(key, val_clean, range_err, row_idx, row_ref)
                    continue
                if expanded_ips is not None:
                    expanded_values.extend(expanded_ips)
                else:
                    expanded_values.append(val_clean)

            if not expanded_values:
                continue

            if key not in grouped:
                grouped[key] = []
                seen_per_key[key] = set()

            for val in expanded_values:
                normalized = sanitize_category_text(val) if sanitize else val
                if normalized and normalized not in seen_per_key[key]:
                    seen_per_key[key].add(normalized)
                    grouped[key].append(normalized)

        return grouped
    finally:
        workbook.close()


def read_inbound_rules_from_excel(
    excel_path: Path,
    sheet_name: str | None = None,
    start_row: int = 2,
    sanitize: bool = False,
) -> list[dict]:
    """Read enabled ALLOW firewall rows from Excel for self-contained policy handoff."""
    if not excel_path.exists():
        raise FileNotFoundError(f"Excel file not found: {excel_path}")

    workbook = openpyxl.load_workbook(excel_path, data_only=True, read_only=True)
    try:
        if sheet_name:
            if sheet_name not in workbook.sheetnames:
                raise ValueError(
                    f"Sheet '{sheet_name}' not found. Available: {workbook.sheetnames}"
                )
            sheet = workbook[sheet_name]
        else:
            sheet = workbook.active

        rules: list[dict] = []
        effective_start_row = max(2, start_row)
        for row_idx, row in enumerate(
            sheet.iter_rows(min_row=effective_start_row, values_only=True),
            start=effective_start_row,
        ):
            raw_key = row[2] if len(row) >= 3 else None
            if raw_key is None or not str(raw_key).strip():
                continue

            policy_key = normalize_key(str(raw_key))
            if sanitize:
                policy_key = sanitize_category_text(policy_key)
            if not policy_key:
                continue

            order_val = str(row[0]).strip() if len(row) >= 1 and row[0] is not None else ""
            rule_name = str(row[3]).strip() if len(row) >= 4 and row[3] else ""
            rule_id = str(row[4]).strip() if len(row) >= 5 and row[4] is not None else ""
            sources = split_cell_values(row[5] if len(row) >= 6 else None)
            raw_destinations = split_cell_values(row[7] if len(row) >= 8 else None)
            destinations: list[str] = []
            for dest in raw_destinations:
                expanded_ips, _ = expand_ipv4_range(dest)
                if expanded_ips is not None:
                    destinations.extend(expanded_ips)
                else:
                    destinations.append(dest)
            if sanitize:
                sources = [sanitize_category_text(s) for s in sources if s]
                destinations = [sanitize_category_text(d) for d in destinations if d]
            services_raw = str(row[9]).strip() if len(row) >= 10 and row[9] else "ANY"
            action = str(row[12]).strip().upper() if len(row) >= 13 and row[12] else "ALLOW"
            disabled = bool(row[14]) if len(row) >= 15 and row[14] is not None else False

            if disabled or action != "ALLOW":
                continue

            rules.append(
                {
                    "policy_key": policy_key,
                    "rule_name": rule_name,
                    "excel_row": row_idx,
                    "order": order_val,
                    "rule_id": rule_id,
                    "sources": sources,
                    "destinations": destinations,
                    "services_raw": services_raw,
                    "action": action,
                    "disabled": disabled,
                }
            )
        return rules
    finally:
        workbook.close()


def is_uuid_string(text: str) -> bool:
    """Return True if `text` matches a standard UUID string (e.g. an NSX group ID)."""
    return bool(UUID_PATTERN.fullmatch(text.strip()))


def parse_hyphenated_ipv4_range(
    text: str,
) -> tuple[ipaddress.IPv4Address, ipaddress.IPv4Address] | None:
    """Parse `start_ip-end_ip` into ordered `IPv4Address` objects, or return None."""
    match = IP_RANGE_PATTERN.fullmatch(text.strip())
    if not match:
        return None
    try:
        start_ip = ipaddress.IPv4Address(match.group(1))
        end_ip = ipaddress.IPv4Address(match.group(2))
    except ValueError:
        return None
    return (start_ip, end_ip) if start_ip <= end_ip else (end_ip, start_ip)


def expand_ipv4_range(
    text: str,
    max_hosts: int = MAX_EXPANDED_IP_RANGE,
) -> tuple[list[str] | None, str | None]:
    """Expand a hyphenated IPv4 range into individual IP strings.

    Returns `(ips, None)` when `text` is a valid range within `max_hosts`,
    `(None, reason)` if it exceeds `max_hosts`, or `(None, None)` if not a range.
    """
    parsed = parse_hyphenated_ipv4_range(text)
    if parsed is None:
        return None, None
    start_ip, end_ip = parsed
    count = int(end_ip) - int(start_ip) + 1
    if count > max_hosts:
        return None, f"IPv4 range '{text}' exceeds {max_hosts} hosts ({count})"
    return [str(ipaddress.IPv4Address(addr)) for addr in range(int(start_ip), int(end_ip) + 1)], None


def is_subnet_target(text: str) -> bool:
    """Return True if `text` is an IPv4 CIDR subnet (prefix < 32), not a single IP."""
    candidate = re.sub(r"_(\d{1,2})$", r"/\1", text.strip())
    try:
        network = ipaddress.ip_network(candidate, strict=False)
        return network.version == 4 and network.prefixlen < network.max_prefixlen
    except ValueError:
        return False


def is_ipv4_or_cidr(text: str) -> bool:
    """Return True if `text` is an IPv4 address, CIDR, or hyphenated IPv4 range."""
    if parse_hyphenated_ipv4_range(text) is not None:
        return True
    candidate = re.sub(r"_(\d{1,2})$", r"/\1", text.strip())
    try:
        return ipaddress.ip_network(candidate, strict=False).version == 4
    except ValueError:
        return False


class NutanixCategoryClient:
    """Minimal Nutanix Prism Central REST client using Python standard library."""

    def __init__(
        self,
        host: str,
        username: str,
        password: str,
        port: int = DEFAULT_PC_PORT,
        prism_api_version: str = DEFAULT_PRISM_API_VERSION,
        verify_ssl: bool = False,
        timeout: int = 60,
        max_retries: int = 3,
    ) -> None:
        self.base_url = f"https://{host}:{port}"
        self.prism_api_version = prism_api_version
        self.timeout = timeout
        self.max_retries = max_retries
        self._uuid_cache: dict[tuple[str, str], str] = {}
        self._detected_v4_version: str | None = None
        self._v4_probe_done = False
        token = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
        self.headers = {
            "Authorization": f"Basic {token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        if verify_ssl:
            self.ssl_context = ssl.create_default_context()
        else:
            self.ssl_context = ssl._create_unverified_context()

    def _request(
        self, method: str, path: str, payload: dict | None = None
    ) -> tuple[int, str]:
        url = f"{self.base_url}{path}"
        headers = dict(self.headers)
        if method == "POST":
            headers["NTNX-Request-Id"] = str(uuid.uuid4())
        data = json.dumps(payload).encode("utf-8") if payload is not None else None

        last_status = 0
        last_body = ""
        for attempt in range(1, max(1, self.max_retries) + 1):
            req = urllib.request.Request(url, data=data, headers=headers, method=method)
            try:
                with urllib.request.urlopen(
                    req, timeout=self.timeout, context=self.ssl_context
                ) as resp:
                    body = resp.read().decode("utf-8", errors="replace")
                    return resp.status, body
            except urllib.error.HTTPError as exc:
                last_status = exc.code
                last_body = exc.read().decode("utf-8", errors="replace")
                if exc.code not in (429, 502, 503, 504) or attempt >= self.max_retries:
                    return last_status, last_body
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                last_status = 0
                last_body = str(exc)
                if attempt >= self.max_retries:
                    return last_status, last_body

            time.sleep(1.5 * attempt)

        return last_status, last_body

    def create_or_update_key_v3(
        self, key: str, cardinality: int = DEFAULT_CARDINALITY, description: str = ""
    ) -> tuple[int, str]:
        encoded_key = urllib.parse.quote(key, safe="")
        payload = {
            "api_version": "3.1.0",
            "name": key,
            "description": description or f"Category created from Excel for {key}",
            "capabilities": {"cardinality": cardinality},
        }
        return self._request(
            "PUT", f"/api/nutanix/v3/categories/{encoded_key}", payload
        )

    def create_or_update_value_v3(
        self, key: str, value: str, description: str = ""
    ) -> tuple[int, str]:
        encoded_key = urllib.parse.quote(key, safe="")
        encoded_value = urllib.parse.quote(value, safe="")
        payload = {
            "api_version": "3.1.0",
            "value": value,
            "description": description or f"Value {value} under category {key}",
        }
        return self._request(
            "PUT",
            f"/api/nutanix/v3/categories/{encoded_key}/{encoded_value}",
            payload,
        )

    def create_key_value_v4(
        self, key: str, value: str, description: str = ""
    ) -> tuple[int, str]:
        payload = {
            "key": key,
            "value": value,
            "description": description or f"Created from Excel for {key}={value}",
        }
        return self._request(
            "POST", f"/api/prism/{self.prism_api_version}/config/categories", payload
        )

    def detect_prism_categories_version(self) -> str | None:
        """Probe Prism v4 Categories API versions and cache the working one."""
        if self._v4_probe_done:
            return self._detected_v4_version
        self._v4_probe_done = True

        candidates = list(
            dict.fromkeys([self.prism_api_version, *PRISM_CATEGORY_API_CANDIDATES])
        )
        for ver in candidates:
            status, _ = self._request(
                "GET", f"/api/prism/{ver}/config/categories?$limit=1"
            )
            if status == 200:
                self.prism_api_version = ver
                self._detected_v4_version = ver
                return ver
            if status in (401, 403):
                # Authentication failed; no need to probe further.
                self._detected_v4_version = ver
                return ver
        return None

    def refresh_uuid_cache_v4(self) -> None:
        """Populate `(key, value) -> extId` cache via paginated Prism v4 GET."""
        ver = self.detect_prism_categories_version()
        if not ver:
            return
        page = 0
        limit = 100
        while True:
            status, body = self._request(
                "GET",
                f"/api/prism/{ver}/config/categories?$page={page}&$limit={limit}",
            )
            if status != 200:
                break
            try:
                parsed = json.loads(body)
            except json.JSONDecodeError:
                break
            items = parsed.get("data")
            if not isinstance(items, list) or not items:
                break
            for item in items:
                k = item.get("key")
                v = item.get("value")
                ext_id = item.get("extId")
                if k and v and ext_id:
                    self._uuid_cache[(str(k), str(v))] = str(ext_id)
            if len(items) < limit:
                break
            page += 1

    def get_category_uuid_v4(self, key: str, value: str) -> str | None:
        """Look up an existing category extId UUID via cache or Prism v4 GET."""
        if (key, value) in self._uuid_cache:
            return self._uuid_cache[(key, value)]

        ver = self.detect_prism_categories_version()
        if not ver:
            return None

        if not self._uuid_cache:
            self.refresh_uuid_cache_v4()
            if (key, value) in self._uuid_cache:
                return self._uuid_cache[(key, value)]

        escaped_key = key.replace("'", "\\'")
        escaped_val = value.replace("'", "\\'")
        query = urllib.parse.urlencode(
            {"$filter": f"key eq '{escaped_key}' and value eq '{escaped_val}'"},
            quote_via=urllib.parse.quote,
        )
        status, body = self._request(
            "GET",
            f"/api/prism/{ver}/config/categories?{query}",
        )
        if status != 200:
            return None
        try:
            parsed = json.loads(body)
        except json.JSONDecodeError:
            return None
        items = parsed.get("data")
        if isinstance(items, list):
            for item in items:
                if item.get("key") == key and item.get("value") == value:
                    ext_id = item.get("extId")
                    if ext_id:
                        self._uuid_cache[(key, value)] = str(ext_id)
                        return str(ext_id)
        elif isinstance(items, dict):
            ext_id = items.get("extId")
            if ext_id:
                self._uuid_cache[(key, value)] = str(ext_id)
                return str(ext_id)
        return None


def warn_on_compatibility(categories: dict[str, list[str]]) -> None:
    """Print warnings if any keys or values contain Nutanix-restricted characters."""
    warnings: list[str] = []
    for key, values in categories.items():
        for issue in find_nutanix_compatibility_issues(key):
            warnings.append(f"  Key '{key}': {issue}")
        for val in values:
            for issue in find_nutanix_compatibility_issues(val):
                warnings.append(f"  Value '{val}' (under '{key}'): {issue}")

    if warnings:
        print(
            "WARNING: Some keys/values may be rejected by Nutanix Prism Central "
            "(re-run with --sanitize to auto-replace restricted characters):",
            file=sys.stderr,
        )
        for line in warnings:
            print(line, file=sys.stderr)


def format_error_reason(status: int, body: str) -> str:
    """Format an HTTP status or transport error into a concise reason string."""
    detail = body.strip() or "No response details"
    if status == 0:
        return f"Request error: {detail}"
    return f"HTTP {status}: {detail}"


def extract_ext_id(body: str) -> str | None:
    """Extract `data.extId` from a Prism v4 category creation JSON response."""
    try:
        parsed = json.loads(body)
    except json.JSONDecodeError:
        return None
    data = parsed.get("data")
    if isinstance(data, dict):
        ext_id = data.get("extId")
        return str(ext_id) if ext_id else None
    return None


def push_categories_v3(
    client: NutanixCategoryClient,
    categories: dict[str, list[str]],
    cardinality: int,
) -> tuple[dict[str, list[dict[str, str | None]]], list[FailedCategory]]:
    """Create category keys and values via Prism Central v3 API and resolve UUIDs."""
    created: dict[str, list[dict[str, str | None]]] = {}
    failed: list[FailedCategory] = []
    for key, values in categories.items():
        status, body = client.create_or_update_key_v3(key, cardinality=cardinality)
        if status not in (200, 201, 202):
            reason = format_error_reason(status, body)
            failed.append(FailedCategory(key=key, value=None, reason=reason))
            print(f"[ERROR] Key '{key}' failed ({reason})", file=sys.stderr)
            for val in values:
                failed.append(
                    FailedCategory(
                        key=key,
                        value=val,
                        reason=f"Skipped because key '{key}' failed",
                    )
                )
            continue

        print(f"[OK] Category key '{key}' ready (HTTP {status}).")
        for val in values:
            v_status, v_body = client.create_or_update_value_v3(key, val)
            if v_status in (200, 201, 202):
                ext_id = client.get_category_uuid_v4(key, val)
                created.setdefault(key, []).append({"value": val, "uuid": ext_id})
                print(f"  [OK] {key} = {val} (HTTP {v_status}, uuid={ext_id})")
            else:
                reason = format_error_reason(v_status, v_body)
                failed.append(FailedCategory(key=key, value=val, reason=reason))
                print(
                    f"  [ERROR] {key} = {val} failed ({reason})",
                    file=sys.stderr,
                )
    return created, failed


def push_categories_v4(
    client: NutanixCategoryClient,
    categories: dict[str, list[str]],
    cardinality: int = DEFAULT_CARDINALITY,
) -> tuple[dict[str, list[dict[str, str | None]]], list[FailedCategory]]:
    """Create category key-value pairs via Prism Central v4 API and capture extId UUIDs."""
    created: dict[str, list[dict[str, str | None]]] = {}
    failed: list[FailedCategory] = []
    for key, values in categories.items():
        for val in values:
            status, body = client.create_key_value_v4(key, val)
            if status in (404, 405, 501) and not created and not failed:
                print(
                    f"[INFO] Prism v4 POST returned HTTP {status}; falling back to v3 Categories API."
                )
                return push_categories_v3(client, categories, cardinality=cardinality)
            if status in (200, 201, 202):
                ext_id = extract_ext_id(body) or client.get_category_uuid_v4(key, val)
                created.setdefault(key, []).append({"value": val, "uuid": ext_id})
                print(f"[OK] {key} = {val} (HTTP {status}, uuid={ext_id})")
            elif status == 409:
                ext_id = client.get_category_uuid_v4(key, val)
                created.setdefault(key, []).append({"value": val, "uuid": ext_id})
                print(f"[EXISTS] {key} = {val} already exists (HTTP 409, uuid={ext_id})")
            else:
                reason = format_error_reason(status, body)
                failed.append(FailedCategory(key=key, value=val, reason=reason))
                print(
                    f"[ERROR] {key} = {val} failed ({reason})",
                    file=sys.stderr,
                )
    return created, failed


def _format_rule_ref(rule: dict) -> str:
    head = ""
    if rule.get("excel_row"):
        head = f"Row {rule['excel_row']}"
    if rule.get("rule_id"):
        head = f"{head}/ID {rule['rule_id']}" if head else f"ID {rule['rule_id']}"
    elif rule.get("order"):
        head = f"{head}/Ord {rule['order']}" if head else f"Ord {rule['order']}"
    rule_name = str(rule.get("rule_name") or "").strip()
    if head and rule_name:
        return f"{head} '{rule_name}'"
    return head or rule_name


def resolve_source_category_uuids(
    client: NutanixCategoryClient,
    created_categories: dict[str, list[dict[str, str | None]]],
    inbound_rules: list[dict],
    use_v4: bool,
    cardinality: int = DEFAULT_CARDINALITY,
    skipped_out: list[FailedCategory] | None = None,
) -> dict[str, dict[str, str]]:
    """Resolve or create category UUIDs for non-IP Sources referenced in rules."""
    existing_uuids: dict[tuple[str, str], str] = {}
    for key, items in created_categories.items():
        for item in items:
            if item.get("value") and item.get("uuid"):
                existing_uuids[(key, str(item["value"]))] = str(item["uuid"])

    source_uuids: dict[str, dict[str, str]] = {}
    seen_skipped_sources: set[tuple[str, str]] = set()
    for rule in inbound_rules:
        key = rule.get("policy_key", "")
        if key not in created_categories:
            continue
        for src in rule.get("sources") or []:
            if not src or src.upper() == "ANY" or is_ipv4_or_cidr(src):
                continue
            if is_uuid_string(src):
                if (key, src) not in seen_skipped_sources:
                    seen_skipped_sources.add((key, src))
                    ref = _format_rule_ref(rule)
                    if skipped_out is not None:
                        skipped_out.append(
                            FailedCategory(
                                key=key,
                                value=src,
                                reason="Skipped unresolved NSX UUID source",
                                ref=ref,
                            )
                        )
                    print(
                        f"[SKIP] Source NSX UUID '{src}' in {ref or rule.get('rule_name', '')} "
                        "skipped (unresolved NSX UUID).",
                        file=sys.stderr,
                    )
                continue
            if src in source_uuids.get(key, {}):
                continue
            if (key, src) in existing_uuids:
                source_uuids.setdefault(key, {})[src] = existing_uuids[(key, src)]
                continue

            ext_id = client.get_category_uuid_v4(key, src)
            if not ext_id:
                if use_v4:
                    single_created, _ = push_categories_v4(
                        client, {key: [src]}, cardinality=cardinality
                    )
                else:
                    single_created, _ = push_categories_v3(
                        client, {key: [src]}, cardinality=cardinality
                    )
                items = single_created.get(key) or []
                if items and items[0].get("uuid"):
                    ext_id = str(items[0]["uuid"])
            if ext_id:
                source_uuids.setdefault(key, {})[src] = ext_id
                existing_uuids[(key, src)] = ext_id

    return source_uuids


def save_created_categories(
    output_path: Path,
    created_categories: dict[str, list[dict[str, str | None]]],
    source_category_uuids: dict[str, dict[str, str]] | None = None,
    inbound_rules: list[dict] | None = None,
    prism_api_version: str = DEFAULT_PRISM_API_VERSION,
) -> Path:
    """Persist created categories, source category UUIDs, and rules to a JSON file."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    payload: dict[str, object] = {
        "prism_api_version": prism_api_version,
        "created_categories": created_categories,
        "source_category_uuids": source_category_uuids or {},
        "inbound_rules": inbound_rules or [],
    }
    output_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return output_path


def run_flow_policy_script(
    categories_file: Path,
    excel_path: Path,
    sheet_name: str | None,
    group_by: str,
    policy_state: str,
    prism_api_version: str = DEFAULT_PRISM_API_VERSION,
    pc_host: str = "",
    pc_port: int = DEFAULT_PC_PORT,
    username: str = "",
    password: str = "",
    verify_ssl: bool = False,
    dry_run: bool = False,
) -> int:
    """Invoke `Create Flow Policies.py` with the stored created categories file."""
    if not FLOW_POLICY_SCRIPT.exists():
        print(
            f"[ERROR] Flow policy script not found: {FLOW_POLICY_SCRIPT}",
            file=sys.stderr,
        )
        return 1

    cmd = [
        sys.executable,
        str(FLOW_POLICY_SCRIPT),
        "--categories-file",
        str(categories_file),
        "--excel",
        str(excel_path),
        "--group-by",
        group_by,
        "--policy-state",
        policy_state,
        "--prism-api-version",
        prism_api_version,
    ]
    if sheet_name:
        cmd.extend(["--sheet", sheet_name])
    if dry_run:
        cmd.append("--dry-run")
    else:
        cmd.extend(["--pc-host", pc_host, "--pc-port", str(pc_port), "--username", username])
        if verify_ssl:
            cmd.append("--verify-ssl")

    env = os.environ.copy()
    if password:
        env["NUTANIX_PASSWORD"] = password

    print(f"\nPassing created categories to '{FLOW_POLICY_SCRIPT.name}'...")
    result = subprocess.run(cmd, env=env, check=False)
    return result.returncode


def _print_grouped_items(
    items: list[FailedCategory],
    action_label: str,
    stream=sys.stdout,
) -> None:
    grouped: dict[tuple[str, str], list[str]] = {}
    for item in items:
        group_key = (item.format_label(), item.reason)
        refs = grouped.setdefault(group_key, [])
        if item.ref and item.ref not in refs:
            refs.append(item.ref)

    unique_targets = len({k[0] for k in grouped})
    print(
        f"\n{action_label} {len(items)} occurrence(s) across {unique_targets} target(s):",
        file=stream,
    )
    for (label, reason), refs in grouped.items():
        count_tag = f" ({len(refs)}x)" if len(refs) > 1 else ""
        ref_tag = f" [{'; '.join(refs)}]" if refs else ""
        print(f"  - {label}{count_tag}: {reason}{ref_tag}", file=stream)


def print_skipped_summary(skipped: list[FailedCategory]) -> None:
    """Print grouped destination/source items intentionally skipped."""
    _print_grouped_items(skipped, "Skipped", stream=sys.stdout)


def print_failed_summary(failed: list[FailedCategory]) -> None:
    """Print grouped categories/values that failed to be created."""
    _print_grouped_items(failed, "Failed", stream=sys.stderr)


def parse_args(argv: Iterable[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Create Nutanix Prism Central categories from Excel "
            "(Column C = key, Column H = values)."
        )
    )
    parser.add_argument(
        "--excel",
        type=Path,
        default=DEFAULT_EXCEL_FILE,
        help=f"Path to Excel workbook (default: {DEFAULT_EXCEL_FILE.name})",
    )
    parser.add_argument(
        "--sheet",
        default=None,
        help="Worksheet name (default: active worksheet)",
    )
    parser.add_argument(
        "--start-row",
        type=int,
        default=2,
        help="1-based row number to start reading (default: 2)",
    )
    parser.add_argument(
        "--pc-host",
        default=os.environ.get("NUTANIX_PC_HOST", ""),
        help="Prism Central IP or FQDN (or set NUTANIX_PC_HOST)",
    )
    parser.add_argument(
        "--pc-port",
        type=int,
        default=int(os.environ.get("NUTANIX_PC_PORT", DEFAULT_PC_PORT)),
        help=f"Prism Central port (default: {DEFAULT_PC_PORT})",
    )
    parser.add_argument(
        "--username",
        default=os.environ.get("NUTANIX_USERNAME", ""),
        help="Prism Central username (or set NUTANIX_USERNAME)",
    )
    parser.add_argument(
        "--password",
        default=os.environ.get("NUTANIX_PASSWORD", ""),
        help="Prism Central password (or set NUTANIX_PASSWORD)",
    )
    parser.add_argument(
        "--api-version",
        choices=("v4", "v3"),
        default="v4",
        help="Nutanix Prism Central Categories API family to use (default: v4)",
    )
    parser.add_argument(
        "--prism-api-version",
        default=DEFAULT_PRISM_API_VERSION,
        help=f"Prism v4 Categories API version path (default: {DEFAULT_PRISM_API_VERSION})",
    )
    parser.add_argument(
        "--cardinality",
        type=int,
        default=DEFAULT_CARDINALITY,
        help=f"Category cardinality for v3 API (default: {DEFAULT_CARDINALITY})",
    )
    parser.add_argument(
        "--sanitize",
        action="store_true",
        help="Replace Nutanix-disallowed characters (e.g. '&', '/') and cap length at 64",
    )
    parser.add_argument(
        "--verify-ssl",
        action="store_true",
        help="Verify TLS certificates (disabled by default for self-signed PC certs)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_CREATED_FILE,
        help=f"JSON file to store created categories (default: {DEFAULT_CREATED_FILE.name})",
    )
    parser.add_argument(
        "--run-flow-policies",
        action="store_true",
        help="Also invoke Create Flow Policies.py immediately after storing the JSON",
    )
    parser.add_argument(
        "--save-dry-run",
        action="store_true",
        help="When combined with --dry-run, write preview data to --output JSON",
    )
    parser.add_argument(
        "--group-by",
        choices=("value", "key"),
        default="value",
        help="Flow policy grouping passed to Create Flow Policies.py (default: value)",
    )
    parser.add_argument(
        "--policy-state",
        choices=("MONITOR", "ENFORCE", "SAVE"),
        default="MONITOR",
        help="Flow v4.2 policy state passed to Create Flow Policies.py (default: MONITOR)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Parse the Excel file and print categories/values without calling Nutanix",
    )
    return parser.parse_args(list(argv) if argv is not None else None)


def main(argv: Iterable[str] | None = None) -> int:
    args = parse_args(argv)

    skipped_items: list[FailedCategory] = []
    categories = read_categories_from_excel(
        excel_path=args.excel,
        sheet_name=args.sheet,
        start_row=args.start_row,
        key_col=3,
        value_cols=(8,),
        sanitize=args.sanitize,
        skipped_out=skipped_items,
    )

    if not categories:
        if skipped_items:
            print_skipped_summary(skipped_items)
        print("No valid category keys/values found in the spreadsheet.")
        return 0

    if not args.sanitize:
        warn_on_compatibility(categories)

    print(f"Loaded {len(categories)} category key(s) from '{args.excel}':")
    for key, values in categories.items():
        print(f"  - {key} ({len(values)} value(s)): {values}")

    inbound_rules = read_inbound_rules_from_excel(
        excel_path=args.excel,
        sheet_name=args.sheet,
        start_row=args.start_row,
        sanitize=args.sanitize,
    )

    if args.dry_run:
        preview_categories = {
            key: [
                {
                    "value": val,
                    "uuid": str(uuid.uuid5(uuid.NAMESPACE_DNS, f"{key}={val}")),
                }
                for val in values
            ]
            for key, values in categories.items()
        }
        preview_source_uuids: dict[str, dict[str, str]] = {}
        seen_skipped_preview_srcs: set[tuple[str, str]] = set()
        for rule in inbound_rules:
            key = rule["policy_key"]
            if key not in preview_categories:
                continue
            for src in rule["sources"]:
                if not src or src.upper() == "ANY" or is_ipv4_or_cidr(src):
                    continue
                if is_uuid_string(src):
                    if (key, src) not in seen_skipped_preview_srcs:
                        seen_skipped_preview_srcs.add((key, src))
                        ref = _format_rule_ref(rule)
                        skipped_items.append(
                            FailedCategory(
                                key=key,
                                value=src,
                                reason="Skipped unresolved NSX UUID source",
                                ref=ref,
                            )
                        )
                        print(
                            f"[SKIP] Source NSX UUID '{src}' in {ref or rule['rule_name']} "
                            "skipped (unresolved NSX UUID).",
                            file=sys.stderr,
                        )
                    continue
                preview_source_uuids.setdefault(key, {})[src] = str(
                    uuid.uuid5(uuid.NAMESPACE_DNS, f"{key}={src}")
                )

        if skipped_items:
            print_skipped_summary(skipped_items)

        if args.save_dry_run:
            saved_path = save_created_categories(
                args.output,
                preview_categories,
                source_category_uuids=preview_source_uuids,
                inbound_rules=inbound_rules,
                prism_api_version=args.prism_api_version,
            )
            print(f"\nSaved dry-run policy bundle to '{saved_path}'.")

        if args.run_flow_policies:
            with tempfile.NamedTemporaryFile(
                mode="w", suffix=".json", delete=False, encoding="utf-8"
            ) as tmp_file:
                tmp_path = Path(tmp_file.name)
            try:
                save_created_categories(
                    tmp_path,
                    preview_categories,
                    source_category_uuids=preview_source_uuids,
                    inbound_rules=inbound_rules,
                    prism_api_version=args.prism_api_version,
                )
                flow_rc = run_flow_policy_script(
                    categories_file=tmp_path,
                    excel_path=args.excel,
                    sheet_name=args.sheet,
                    group_by=args.group_by,
                    policy_state=args.policy_state,
                    prism_api_version=args.prism_api_version,
                    dry_run=True,
                )
                if flow_rc != 0:
                    return flow_rc
            finally:
                tmp_path.unlink(missing_ok=True)
        else:
            print(
                f"\nDry run enabled; no API requests sent. "
                f"(Use --save-dry-run to write preview JSON for '{FLOW_POLICY_SCRIPT.name}'.)"
            )
        return 0

    pc_host = args.pc_host.strip() or input("Prism Central IP/FQDN: ").strip()
    username = args.username.strip() or input("Prism Central Username: ").strip()
    password = args.password or getpass.getpass("Prism Central Password: ")

    if not pc_host or not username or not password:
        print("Prism Central host, username, and password are required.", file=sys.stderr)
        return 1

    client = NutanixCategoryClient(
        host=pc_host,
        username=username,
        password=password,
        port=args.pc_port,
        prism_api_version=args.prism_api_version,
        verify_ssl=args.verify_ssl,
    )

    used_v4 = False
    if args.api_version == "v4":
        detected_ver = client.detect_prism_categories_version()
        if detected_ver:
            used_v4 = True
            print(f"Using Prism Categories v4 endpoint: /api/prism/{detected_ver}/config/categories")
            created_categories, failed_items = push_categories_v4(
                client, categories, cardinality=args.cardinality
            )
        else:
            print(
                "[INFO] Prism v4 Categories endpoint not available; falling back to v3 Categories API."
            )
            created_categories, failed_items = push_categories_v3(
                client, categories, cardinality=args.cardinality
            )
    else:
        created_categories, failed_items = push_categories_v3(
            client, categories, cardinality=args.cardinality
        )

    flow_rc = 0
    if created_categories:
        source_uuids = resolve_source_category_uuids(
            client=client,
            created_categories=created_categories,
            inbound_rules=inbound_rules,
            use_v4=used_v4,
            cardinality=args.cardinality,
            skipped_out=skipped_items,
        )
        saved_path = save_created_categories(
            args.output,
            created_categories,
            source_category_uuids=source_uuids,
            inbound_rules=inbound_rules,
            prism_api_version=client.prism_api_version,
        )
        total_created = sum(len(vals) for vals in created_categories.values())
        print(
            f"\nStored {total_created} created category value(s) across "
            f"{len(created_categories)} key(s) and {len(inbound_rules)} rule(s) in '{saved_path}'."
        )
        if skipped_items:
            print_skipped_summary(skipped_items)
        if failed_items:
            print_failed_summary(failed_items)
        if args.run_flow_policies:
            flow_rc = run_flow_policy_script(
                categories_file=saved_path,
                excel_path=args.excel,
                sheet_name=args.sheet,
                group_by=args.group_by,
                policy_state=args.policy_state,
                prism_api_version=client.prism_api_version,
                pc_host=pc_host,
                pc_port=args.pc_port,
                username=username,
                password=password,
                verify_ssl=args.verify_ssl,
                dry_run=False,
            )
        else:
            print(
                f"To create Flow policies independently from this file, run:\n"
                f"  python3 \"{FLOW_POLICY_SCRIPT.name}\" --categories-file \"{saved_path}\""
            )
    else:
        if skipped_items:
            print_skipped_summary(skipped_items)
        if failed_items:
            print_failed_summary(failed_items)
        print("\nNo categories were created; nothing stored.")

    if failed_items or flow_rc != 0:
        return 1

    print("\nCategory creation completed successfully.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
