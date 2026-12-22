#!/usr/bin/env python3
"""Create inbound-focused Nutanix Flow v4.2 Network Security policies from created categories.

Reads the JSON file produced by `Create Categories.py` (containing category
keys, values, and their `extId` UUIDs) and pairs each category with matching
inbound rules (Sources in Column F and Services in Column J) from the Excel
workbook. Creates one inbound-focused `microseg.v4.config.NetworkSecurityPolicy`
per created category via `POST /api/microseg/v4.2/config/policies`.
"""

from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass
import getpass
import importlib.util
import ipaddress
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Iterable

import openpyxl

DEFAULT_CATEGORIES_FILE = Path(__file__).resolve().parent / "created_categories.json"
DEFAULT_EXCEL_FILE = Path(__file__).resolve().parent / "Sample Data New.xlsx"
DEFAULT_SERVICE_GROUPS_FILE = Path(__file__).resolve().parent / "service_groups.json"
SERVICE_GROUPS_SCRIPT = Path(__file__).resolve().parent / "Get Service Groups.py"
DEFAULT_ADDRESS_GROUPS_FILE = Path(__file__).resolve().parent / "address_groups.json"
ADDRESS_GROUPS_SCRIPT = Path(__file__).resolve().parent / "Get Address Groups.py"
DEFAULT_PC_PORT = 9440
DEFAULT_PRISM_API_VERSION = "v4.2"
PRISM_CATEGORY_API_CANDIDATES = ("v4.2", "v4.1", "v4.0", "v4.0.b1", "v4.0.a2")
DEFAULT_MICROSEG_API_VERSION = "v4.2"
MAX_POLICY_NAME_LEN = 63
MAX_RULE_DESCRIPTION_LEN = 64

V4_R2_RESERVED = {"$fv": "v4.r2"}
V1_R0_RESERVED = {"$fv": "v1.r0"}

NAMED_SERVICE_PORTS: dict[str, tuple[str, list[tuple[int, int]]]] = {
    "HTTP": ("TCP", [(80, 80)]),
    "HTTPS": ("TCP", [(443, 443)]),
    "SMB": ("TCP", [(445, 445)]),
    "SSH": ("TCP", [(22, 22)]),
    "RDP": ("TCP", [(3389, 3389)]),
    "DNS": ("UDP", [(53, 53)]),
    "SQL": ("TCP", [(1433, 1433)]),
    "MSSQL": ("TCP", [(1433, 1433)]),
}


@dataclass(frozen=True)
class CategoryItem:
    """Represents a Nutanix category value and its extId UUID."""

    key: str
    value: str
    uuid: str | None


@dataclass(frozen=True)
class ExcelInboundRule:
    """Represents one firewall row from the spreadsheet for inbound matching."""

    policy_key: str
    rule_name: str
    sources: list[str]
    destinations: list[str]
    services_raw: str
    action: str
    disabled: bool
    excel_row: int | None = None
    order: str = ""
    rule_id: str = ""


@dataclass(frozen=True)
class FailedPolicy:
    """Represents a Flow policy that failed to be created."""

    name: str
    reason: str
    group_key: str = ""
    ref: str = ""


def normalize_key(text: str) -> str:
    """Match key normalization from Create Categories.py ('&' -> 'and')."""
    cleaned = text.strip().replace("&", " and ")
    return re.sub(r"\s+", " ", cleaned).strip()


def sanitize_policy_name(name: str) -> str:
    """Produce a valid Nutanix Flow policy name (<= 63 chars)."""
    cleaned = normalize_key(name).replace("/", "_")
    cleaned = re.sub(r"[^A-Za-z0-9_.\- ]+", "_", cleaned)
    cleaned = re.sub(r"\s+", "_", cleaned).strip("_")
    if len(cleaned) > MAX_POLICY_NAME_LEN:
        cleaned = cleaned[:MAX_POLICY_NAME_LEN].rstrip("_")
    return cleaned or "inbound_flow_policy"


def sanitize_description(text: str, max_length: int | None = None) -> str:
    """Enforce Nutanix microseg.v4 description regex `^\\s*([a-zA-Z0-9 _:.()-]*)\\s*$`."""
    cleaned = text.replace("&", " and ").replace("/", "_")
    cleaned = re.sub(r"[^a-zA-Z0-9 _:.()-]", " ", cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    if max_length is not None and len(cleaned) > max_length:
        cleaned = cleaned[:max_length].rstrip()
    return cleaned


def split_cell_values(raw_value: object) -> list[str]:
    """Split a cell value on commas/semicolons/newlines and clear spaces."""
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
        if re.fullmatch(r"[0-9./\-\s]+", item):
            item = re.sub(r"\s+", "", item)
        else:
            item = re.sub(r"\s+", " ", item)
        if item:
            cleaned.append(item)
    return cleaned


MAX_EXPANDED_IP_RANGE = 1024
UUID_PATTERN = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
IP_RANGE_PATTERN = re.compile(
    r"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s*-\s*(\d{1,3}(?:\.\d{1,3}){3})\s*$"
)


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
) -> list[str] | None:
    """Expand a hyphenated IPv4 range into individual IPs when within `max_hosts`."""
    parsed = parse_hyphenated_ipv4_range(text)
    if parsed is None:
        return None
    start_ip, end_ip = parsed
    count = int(end_ip) - int(start_ip) + 1
    if count > max_hosts:
        return None
    return [str(ipaddress.IPv4Address(addr)) for addr in range(int(start_ip), int(end_ip) + 1)]


def expand_destination_targets(destinations: Iterable[str]) -> list[str]:
    """Expand any hyphenated IPv4 ranges in destination values to individual IPs."""
    expanded: list[str] = []
    for dest in destinations:
        item = str(dest).strip()
        if not item:
            continue
        ips = expand_ipv4_range(item)
        if ips is not None:
            expanded.extend(ips)
        else:
            expanded.append(item)
    return expanded


def load_policy_bundle(
    categories_file: Path,
) -> tuple[
    dict[str, list[CategoryItem]],
    dict[tuple[str, str], str],
    list[ExcelInboundRule] | None,
    str | None,
]:
    """Load categories, source category UUIDs, inbound rules, and Prism version from JSON."""
    if not categories_file.exists():
        raise FileNotFoundError(f"Created categories file not found: {categories_file}")

    raw_data = json.loads(categories_file.read_text(encoding="utf-8"))
    if isinstance(raw_data, dict) and "created_categories" in raw_data:
        mapping = raw_data["created_categories"]
    elif isinstance(raw_data, dict):
        mapping = raw_data
    else:
        raise ValueError(
            f"Invalid categories JSON format in {categories_file}; expected object."
        )

    categories: dict[str, list[CategoryItem]] = {}
    for key, values in mapping.items():
        if not isinstance(key, str) or not isinstance(values, list):
            continue
        items: list[CategoryItem] = []
        for entry in values:
            if isinstance(entry, dict):
                val = str(entry.get("value", "")).strip()
                cat_uuid = entry.get("uuid")
                cat_uuid_str = str(cat_uuid).strip() if cat_uuid else None
                if val:
                    items.append(CategoryItem(key=key, value=val, uuid=cat_uuid_str))
            else:
                val = str(entry).strip()
                if val:
                    items.append(CategoryItem(key=key, value=val, uuid=None))
        if items:
            categories[key] = items

    source_uuids: dict[tuple[str, str], str] = {}
    raw_sources = raw_data.get("source_category_uuids") if isinstance(raw_data, dict) else None
    if isinstance(raw_sources, dict):
        for key, val_map in raw_sources.items():
            if not isinstance(key, str) or not isinstance(val_map, dict):
                continue
            for val, cat_uuid in val_map.items():
                if val and cat_uuid:
                    source_uuids[(key, str(val))] = str(cat_uuid)

    rules: list[ExcelInboundRule] | None = None
    raw_rules = raw_data.get("inbound_rules") if isinstance(raw_data, dict) else None
    if isinstance(raw_rules, list):
        rules = []
        for entry in raw_rules:
            if not isinstance(entry, dict):
                continue
            disabled = bool(entry.get("disabled", False))
            action = str(entry.get("action", "ALLOW")).strip().upper()
            if disabled or action != "ALLOW":
                continue
            rules.append(
                ExcelInboundRule(
                    policy_key=str(entry.get("policy_key", "")).strip(),
                    rule_name=str(entry.get("rule_name", "")).strip(),
                    sources=[str(s).strip() for s in entry.get("sources") or [] if str(s).strip()],
                    destinations=expand_destination_targets(
                        str(d).strip() for d in entry.get("destinations") or [] if str(d).strip()
                    ),
                    services_raw=str(entry.get("services_raw", "ANY") or "ANY").strip(),
                    action=action,
                    disabled=disabled,
                    excel_row=(
                        int(entry["excel_row"])
                        if entry.get("excel_row") is not None
                        else None
                    ),
                    order=str(entry.get("order") or "").strip(),
                    rule_id=str(entry.get("rule_id") or "").strip(),
                )
            )

    prism_ver = (
        str(raw_data.get("prism_api_version")).strip()
        if isinstance(raw_data, dict) and raw_data.get("prism_api_version")
        else None
    )
    return categories, source_uuids, rules, prism_ver


def load_created_categories(categories_file: Path) -> dict[str, list[CategoryItem]]:
    """Load created categories mapping `{key: [CategoryItem...]}` from JSON."""
    categories, _, _, _ = load_policy_bundle(categories_file)
    return categories


def load_excel_inbound_rules(
    excel_path: Path,
    sheet_name: str | None = None,
) -> list[ExcelInboundRule]:
    """Load firewall rows from Excel for enriching inbound allow rules."""
    if not excel_path.exists():
        return []

    workbook = openpyxl.load_workbook(excel_path, data_only=True, read_only=True)
    try:
        if sheet_name and sheet_name in workbook.sheetnames:
            sheet = workbook[sheet_name]
        else:
            sheet = workbook.active

        rules: list[ExcelInboundRule] = []
        # Always skip header row 1.
        for row_idx, row in enumerate(
            sheet.iter_rows(min_row=2, values_only=True), start=2
        ):
            raw_key = row[2] if len(row) >= 3 else None
            if raw_key is None or not str(raw_key).strip():
                continue

            policy_key = normalize_key(str(raw_key))
            order_val = str(row[0]).strip() if len(row) >= 1 and row[0] is not None else ""
            rule_name = str(row[3]).strip() if len(row) >= 4 and row[3] else ""
            rule_id = str(row[4]).strip() if len(row) >= 5 and row[4] is not None else ""
            sources = split_cell_values(row[5] if len(row) >= 6 else None)
            destinations = expand_destination_targets(
                split_cell_values(row[7] if len(row) >= 8 else None)
            )
            services_raw = str(row[9]).strip() if len(row) >= 10 and row[9] else "ANY"
            action = str(row[12]).strip().upper() if len(row) >= 13 and row[12] else "ALLOW"
            disabled = bool(row[14]) if len(row) >= 15 and row[14] is not None else False

            if disabled or action != "ALLOW":
                continue

            rules.append(
                ExcelInboundRule(
                    policy_key=policy_key,
                    rule_name=rule_name,
                    sources=sources,
                    destinations=destinations,
                    services_raw=services_raw,
                    action=action,
                    disabled=disabled,
                    excel_row=row_idx,
                    order=order_val,
                    rule_id=rule_id,
                )
            )
        return rules
    finally:
        workbook.close()


def _load_script_module(script_path: Path, module_name: str):
    """Dynamically load a sibling helper script (filenames may contain spaces)."""
    if not script_path.exists():
        raise FileNotFoundError(f"Helper script not found: {script_path}")
    spec = importlib.util.spec_from_file_location(module_name, script_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Could not load module from {script_path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _load_service_groups_module():
    """Dynamically load `Get Service Groups.py` to reuse its fetch/normalize helpers."""
    return _load_script_module(SERVICE_GROUPS_SCRIPT, "get_service_groups")


def _load_address_groups_module():
    """Dynamically load `Get Address Groups.py` to reuse its fetch/normalize helpers."""
    return _load_script_module(ADDRESS_GROUPS_SCRIPT, "get_address_groups")


def save_address_groups_file(
    output_path: Path,
    groups: list[dict],
    api_version: str,
) -> None:
    """Persist fetched Address Groups to JSON."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {"api_version": api_version, "count": len(groups), "address_groups": groups}
    output_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def save_service_groups_file(
    output_path: Path,
    groups: list[dict],
    api_version: str,
) -> None:
    """Persist fetched Service Groups to JSON."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {"api_version": api_version, "count": len(groups), "service_groups": groups}
    output_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def load_address_groups_from_file(address_groups_file: Path) -> list[dict]:
    """Load address groups from a JSON file (from Get Address Groups.py)."""
    if not address_groups_file.exists():
        return []
    raw_data = json.loads(address_groups_file.read_text(encoding="utf-8"))
    if isinstance(raw_data, dict) and isinstance(raw_data.get("address_groups"), list):
        raw_groups = raw_data["address_groups"]
    elif isinstance(raw_data, list):
        raw_groups = raw_data
    else:
        return []
    return [g for g in raw_groups if isinstance(g, dict)]


def load_service_groups_from_file(service_groups_file: Path) -> list[dict]:
    """Load and normalize service groups from a JSON file (from Get Service Groups.py)."""
    if not service_groups_file.exists():
        return []
    raw_data = json.loads(service_groups_file.read_text(encoding="utf-8"))
    if isinstance(raw_data, dict) and isinstance(raw_data.get("service_groups"), list):
        raw_groups = raw_data["service_groups"]
    elif isinstance(raw_data, list):
        raw_groups = raw_data
    else:
        return []

    sg_mod = _load_service_groups_module()
    return [
        g if "tcp_ranges" in g and "udp_ranges" in g else sg_mod.normalize_service_group(g)
        for g in raw_groups
        if isinstance(g, dict)
    ]


def extract_service_ports(
    services_raw: str,
) -> tuple[list[tuple[int, int]], list[tuple[int, int]], bool]:
    """Parse spreadsheet service strings into `(tcp_ranges, udp_ranges, is_any)`.

    Tracks the active protocol (`TCP` or `UDP`) across comma-separated tokens so
    expressions like `'UDP/137,389, TCP/135,137,139,389,636,3268,3269,88'` assign
    `137, 389` to `udp_ranges` and `88, 135, 137, 139, 389, 636, 3268, 3269`
    to `tcp_ranges`.
    """
    text = (services_raw or "ANY").strip().upper()
    if not text or text == "ANY":
        return [], [], True

    tcp_ranges: list[tuple[int, int]] = []
    udp_ranges: list[tuple[int, int]] = []
    current_proto = "TCP"

    def _add_range(proto: str, start_p: int, end_p: int) -> None:
        pair = (min(start_p, end_p), max(start_p, end_p))
        if proto == "UDP":
            udp_ranges.append(pair)
        else:
            tcp_ranges.append(pair)

    for raw_token in re.split(r"\s*[,;]+\s*", text):
        token = raw_token.strip()
        if not token:
            continue
        if token == "ANY":
            return [], [], True
        if token in NAMED_SERVICE_PORTS:
            proto, ranges = NAMED_SERVICE_PORTS[token]
            current_proto = proto
            for start_p, end_p in ranges:
                _add_range(proto, start_p, end_p)
            continue

        dash_proto = re.fullmatch(r"(TCP|UDP)\s*-\s*(\d+)\s*-\s*(\d+)", token)
        if dash_proto:
            current_proto = dash_proto.group(1)
            _add_range(current_proto, int(dash_proto.group(2)), int(dash_proto.group(3)))
            continue

        dash_single = re.fullmatch(r"(TCP|UDP)\s*-\s*(\d+)", token)
        if dash_single:
            current_proto = dash_single.group(1)
            port = int(dash_single.group(2))
            _add_range(current_proto, port, port)
            continue

        slash_proto = re.fullmatch(r"(TCP|UDP)\s*/\s*(.+)", token)
        if slash_proto:
            current_proto = slash_proto.group(1)
            token = slash_proto.group(2).strip()

        range_match = re.fullmatch(r"(\d+)\s*-\s*(\d+)", token)
        if range_match:
            _add_range(current_proto, int(range_match.group(1)), int(range_match.group(2)))
        elif token.isdigit():
            port = int(token)
            _add_range(current_proto, port, port)

    sorted_tcp = sorted(set(tcp_ranges))
    sorted_udp = sorted(set(udp_ranges))
    if not sorted_tcp and not sorted_udp:
        return [], [], True
    return sorted_tcp, sorted_udp, False


def _build_tcp_service_fragment(tcp_ranges: list[tuple[int, int]]) -> dict:
    return {
        "tcpServices": [
            {
                "startPort": start,
                "endPort": end,
                "$reserved": dict(V4_R2_RESERVED),
                "$objectType": "microseg.v4.config.TcpPortRangeSpec",
                "$unknownFields": {},
            }
            for start, end in tcp_ranges
        ]
    }


def _build_udp_service_fragment(udp_ranges: list[tuple[int, int]]) -> dict:
    return {
        "udpServices": [
            {
                "startPort": start,
                "endPort": end,
                "$reserved": dict(V4_R2_RESERVED),
                "$objectType": "microseg.v4.config.UdpPortRangeSpec",
                "$unknownFields": {},
            }
            for start, end in udp_ranges
        ]
    }


def parse_services_v4(services_raw: str) -> list[dict]:
    """Convert spreadsheet service strings into Flow v4.2 service spec fragments."""
    tcp_ranges, udp_ranges, is_any = extract_service_ports(services_raw)
    if is_any:
        return [{"isAllProtocolAllowed": True}]

    fragments: list[dict] = []
    if tcp_ranges:
        fragments.append(_build_tcp_service_fragment(tcp_ranges))
    if udp_ranges:
        fragments.append(_build_udp_service_fragment(udp_ranges))
    return fragments or [{"isAllProtocolAllowed": True}]


def find_exact_service_group(
    tcp_ranges: list[tuple[int, int]],
    udp_ranges: list[tuple[int, int]],
    normalized_service_groups: list[dict],
    allow_dual_proto: bool = False,
) -> dict | None:
    """Return an existing Service Group whose ports match exactly.

    When `allow_dual_proto=True` and only one protocol is requested (e.g. TCP 443),
    also matches a Service Group whose TCP and UDP ports are both equal to that
    exact port set (such as Nutanix built-in `http`, `https`, `microsoft-ds`, `ms-sql-s`).
    """
    req_tcp = tuple(sorted(set(tcp_ranges)))
    req_udp = tuple(sorted(set(udp_ranges)))

    exact_matches: list[dict] = []
    dual_matches: list[dict] = []

    for ng in normalized_service_groups:
        if not ng.get("uuid") or ng.get("icmp_services"):
            continue
        ng_tcp = tuple(sorted(set(ng.get("tcp_ranges") or [])))
        ng_udp = tuple(sorted(set(ng.get("udp_ranges") or [])))
        if ng_tcp == req_tcp and ng_udp == req_udp:
            exact_matches.append(ng)
        elif allow_dual_proto:
            if req_tcp and not req_udp and ng_tcp == req_tcp and ng_udp == req_tcp:
                dual_matches.append(ng)
            elif req_udp and not req_tcp and ng_udp == req_udp and ng_tcp == req_udp:
                dual_matches.append(ng)

    pool = exact_matches or dual_matches
    if not pool:
        return None
    pool.sort(key=lambda g: (not bool(g.get("system")), str(g.get("name", ""))))
    return pool[0]


def _find_service_group_refs_for_protocol(
    ranges: list[tuple[int, int]],
    protocol: str,
    groups: list[dict],
) -> list[str] | None:
    """Resolve `ranges` for a single protocol into exact-match Service Group UUIDs."""
    if not groups or not ranges:
        return None

    # 1. Exact single-SG match (strict single-protocol first, then dual TCP+UDP exact port set).
    if protocol == "TCP":
        sg = find_exact_service_group(ranges, [], groups, allow_dual_proto=True)
    else:
        sg = find_exact_service_group([], ranges, groups, allow_dual_proto=True)
    if sg:
        return [sg["uuid"]]

    # 2. Multi-port exact cover: every individual range has an exact single-range SG.
    if len(ranges) > 1:
        uuids: list[str] = []
        for rng in ranges:
            if protocol == "TCP":
                part = find_exact_service_group([rng], [], groups, allow_dual_proto=True)
            else:
                part = find_exact_service_group([], [rng], groups, allow_dual_proto=True)
            if not part:
                return None
            if part["uuid"] not in uuids:
                uuids.append(part["uuid"])
        return uuids

    return None


def resolve_service_specs_v4(
    services_raw: str,
    normalized_service_groups: list[dict] | None = None,
) -> list[dict]:
    """Resolve `services_raw` to `serviceGroupReferences` on exact match, else custom ports."""
    tcp_ranges, udp_ranges, is_any = extract_service_ports(services_raw)
    if is_any:
        return [{"isAllProtocolAllowed": True}]

    groups = normalized_service_groups or []
    if groups:
        combined_match = find_exact_service_group(
            tcp_ranges, udp_ranges, groups, allow_dual_proto=False
        )
        if combined_match:
            return [{"serviceGroupReferences": [combined_match["uuid"]]}]

    fragments: list[dict] = []
    if tcp_ranges:
        tcp_uuids = _find_service_group_refs_for_protocol(tcp_ranges, "TCP", groups)
        if tcp_uuids:
            fragments.append({"serviceGroupReferences": tcp_uuids})
        else:
            fragments.append(_build_tcp_service_fragment(tcp_ranges))
    if udp_ranges:
        udp_uuids = _find_service_group_refs_for_protocol(udp_ranges, "UDP", groups)
        if udp_uuids:
            fragments.append({"serviceGroupReferences": udp_uuids})
        else:
            fragments.append(_build_udp_service_fragment(udp_ranges))

    return fragments or [{"isAllProtocolAllowed": True}]


def try_parse_ipv4_subnet(source: str) -> tuple[str, int] | None:
    """Return `(network_ip, prefix_length)` if `source` is an IPv4 address or CIDR."""
    candidate = source.strip()
    unsanitized_cidr = re.sub(r"_(\d{1,2})$", r"/\1", candidate)
    try:
        network = ipaddress.ip_network(unsanitized_cidr, strict=False)
        if network.version == 4:
            return str(network.network_address), network.prefixlen
    except ValueError:
        return None
    return None


def try_parse_ipv4_range(source: str) -> tuple[str, str] | None:
    """Return `(start_ip, end_ip)` if `source` is an IPv4 address, CIDR, or range."""
    candidate = source.strip()
    parsed_range = parse_hyphenated_ipv4_range(candidate)
    if parsed_range is not None:
        return str(parsed_range[0]), str(parsed_range[1])
    unsanitized_cidr = re.sub(r"_(\d{1,2})$", r"/\1", candidate)
    try:
        network = ipaddress.ip_network(unsanitized_cidr, strict=False)
        if network.version == 4:
            return str(network.network_address), str(network.broadcast_address)
    except ValueError:
        return None
    return None


def is_subnet_target(value: str) -> bool:
    """Return True if `value` is a network subnet (prefix < max), not a single IP/tag/UUID."""
    candidate = re.sub(r"_(\d{1,2})$", r"/\1", value.strip())
    try:
        network = ipaddress.ip_network(candidate, strict=False)
        return network.prefixlen < network.max_prefixlen
    except ValueError:
        return False


def build_address_group_payload(
    name: str,
    ip_ranges: list[tuple[str, str]],
    description: str = "",
) -> dict:
    """Build a Nutanix Flow v4.2 `microseg.v4.config.AddressGroup` payload."""
    sorted_ranges = sorted(
        set(ip_ranges),
        key=lambda r: (ipaddress.IPv4Address(r[0]), ipaddress.IPv4Address(r[1])),
    )
    return {
        "name": sanitize_policy_name(name),
        "description": sanitize_description(description),
        "ipRanges": [
            {
                "startIp": start_ip,
                "endIp": end_ip,
                "$reserved": dict(V4_R2_RESERVED),
                "$objectType": "microseg.v4.config.IPv4Range",
                "$unknownFields": {},
            }
            for start_ip, end_ip in sorted_ranges
        ],
        "$reserved": dict(V4_R2_RESERVED),
        "$objectType": "microseg.v4.config.AddressGroup",
        "$unknownFields": {},
    }


def destination_matches_value(dest: str, category_value: str) -> bool:
    """Match an Excel Destination value against a created (possibly sanitized) value."""
    if dest == category_value:
        return True
    return dest.replace("/", "_") == category_value


class NutanixFlowPolicyClient:
    """Minimal Nutanix Prism Central v4.2 client for Categories and Flow policies."""

    def __init__(
        self,
        host: str,
        username: str,
        password: str,
        port: int = DEFAULT_PC_PORT,
        prism_api_version: str = DEFAULT_PRISM_API_VERSION,
        microseg_api_version: str = DEFAULT_MICROSEG_API_VERSION,
        verify_ssl: bool = False,
        timeout: int = 60,
        max_retries: int = 3,
    ) -> None:
        self.base_url = f"https://{host}:{port}"
        self.prism_api_version = prism_api_version
        self.microseg_api_version = microseg_api_version
        self.timeout = timeout
        self.max_retries = max_retries
        self._uuid_cache: dict[tuple[str, str], str] = {}
        self._detected_v4_version: str | None = None
        self._v4_probe_done = False
        self._address_group_cache: dict[tuple[tuple[str, str], ...], str] = {}
        self._address_group_names: set[str] = set()
        self._address_groups_loaded = False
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
                self._detected_v4_version = ver
                return ver
        return None

    def refresh_uuid_cache(self) -> None:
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

    def get_category_uuid(self, key: str, value: str) -> str | None:
        """Look up an existing category extId UUID via cache or Prism v4 GET."""
        if (key, value) in self._uuid_cache:
            return self._uuid_cache[(key, value)]

        ver = self.detect_prism_categories_version()
        if not ver:
            return None

        if not self._uuid_cache:
            self.refresh_uuid_cache()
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

    def ensure_category_uuid(self, key: str, value: str) -> tuple[str | None, str | None]:
        """Return category extId UUID, creating the category value if it does not exist."""
        existing = self.get_category_uuid(key, value)
        if existing:
            return existing, None

        ver = self.detect_prism_categories_version()
        if ver:
            status, body = self._request(
                "POST",
                f"/api/prism/{ver}/config/categories",
                {
                    "key": key,
                    "value": value,
                    "description": f"Created for Flow policy source {key}={value}",
                },
            )
            if status in (200, 201, 202):
                try:
                    parsed = json.loads(body)
                    data = parsed.get("data")
                    if isinstance(data, dict) and data.get("extId"):
                        ext_id = str(data["extId"])
                        self._uuid_cache[(key, value)] = ext_id
                        return ext_id, None
                except json.JSONDecodeError:
                    pass
                self.refresh_uuid_cache()
                resolved = self.get_category_uuid(key, value)
                if resolved:
                    return resolved, None
                return None, f"Created category {key}={value} but could not read extId"
            if status == 409:
                self.refresh_uuid_cache()
                resolved = self.get_category_uuid(key, value)
                if resolved:
                    return resolved, None
            if status not in (404, 405, 501):
                detail = body.strip() or "No response details"
                reason = f"Request error: {detail}" if status == 0 else f"HTTP {status}: {detail}"
                return None, reason

        # Fallback: create via v3 PUT and look up extId via Prism v4 GET.
        enc_key = urllib.parse.quote(key, safe="")
        enc_val = urllib.parse.quote(value, safe="")
        k_status, k_body = self._request(
            "PUT",
            f"/api/nutanix/v3/categories/{enc_key}",
            {"api_version": "3.1.0", "name": key, "capabilities": {"cardinality": 64}},
        )
        if k_status not in (200, 201, 202):
            detail = k_body.strip() or "No response details"
            return None, f"HTTP {k_status}: {detail}"
        v_status, v_body = self._request(
            "PUT",
            f"/api/nutanix/v3/categories/{enc_key}/{enc_val}",
            {"api_version": "3.1.0", "value": value},
        )
        if v_status not in (200, 201, 202):
            detail = v_body.strip() or "No response details"
            return None, f"HTTP {v_status}: {detail}"
        self.refresh_uuid_cache()
        resolved = self.get_category_uuid(key, value)
        if resolved:
            return resolved, None
        return None, f"Created category {key}={value} via v3 but could not resolve v4 extId"

    def _extract_address_group_ranges(self, ag: dict) -> tuple[tuple[str, str], ...] | None:
        """Normalize an AddressGroup's IP ranges via `Get Address Groups.py`."""
        ag_mod = _load_address_groups_module()
        return ag_mod.extract_address_group_ranges(ag)

    def seed_address_groups(self, groups: list[dict]) -> None:
        """Populate internal Address Group caches from pre-fetched Address Group dicts."""
        ag_mod = _load_address_groups_module()
        self._address_group_cache.clear()
        self._address_group_names.clear()
        for item in groups:
            ng = ag_mod.normalize_address_group(item)
            if ng["name"]:
                self._address_group_names.add(ng["name"])
            if ng["uuid"] and ng["ip_ranges"]:
                self._address_group_cache[ng["ip_ranges"]] = ng["uuid"]
        self._address_groups_loaded = True

    def list_address_groups(self, force_refresh: bool = False) -> tuple[list[dict], str | None]:
        """Fetch all existing Address Groups upfront and cache by canonical IP range set."""
        if self._address_groups_loaded and not force_refresh:
            return [], None

        groups: list[dict] = []
        page = 0
        limit = 100
        self._address_group_cache.clear()
        self._address_group_names.clear()

        while True:
            query = urllib.parse.urlencode(
                {"$page": page, "$limit": limit},
                quote_via=urllib.parse.quote,
            )
            status, body = self._request(
                "GET",
                f"/api/microseg/{self.microseg_api_version}/config/address-groups?{query}",
            )
            if status != 200:
                detail = body.strip() or "No response details"
                err = f"Request error: {detail}" if status == 0 else f"HTTP {status}: {detail}"
                return groups, err
            try:
                parsed = json.loads(body)
            except json.JSONDecodeError as exc:
                return groups, f"Invalid JSON response: {exc}"

            items = parsed.get("data")
            if not isinstance(items, list) or not items:
                break
            groups.extend(items)
            for item in items:
                name = item.get("name")
                if name:
                    self._address_group_names.add(str(name))
                ext_id = item.get("extId")
                canonical = self._extract_address_group_ranges(item)
                if ext_id and canonical:
                    self._address_group_cache[canonical] = str(ext_id)
            if len(items) < limit:
                break
            page += 1

        self._address_groups_loaded = True
        return groups, None

    def wait_for_task(self, task_ext_id: str, timeout_seconds: int = 20) -> str | None:
        """Poll Prism v4 task endpoint until completion; return affected entity extId if any."""
        ver = self.detect_prism_categories_version() or self.prism_api_version
        encoded_task = urllib.parse.quote(task_ext_id, safe="")
        deadline = time.monotonic() + timeout_seconds
        while time.monotonic() < deadline:
            status, body = self._request(
                "GET", f"/api/prism/{ver}/config/tasks/{encoded_task}"
            )
            if status == 200:
                try:
                    data = json.loads(body).get("data") or {}
                    task_status = str(data.get("status", "")).upper()
                    if task_status == "SUCCEEDED":
                        for ent in data.get("entitiesAffected") or []:
                            if ent.get("extId"):
                                return str(ent["extId"])
                        return None
                    if task_status in ("FAILED", "CANCELED"):
                        return None
                except json.JSONDecodeError:
                    return None
            time.sleep(0.5)
        return None

    def ensure_address_group(
        self,
        ip_ranges: list[tuple[str, str]],
        suggested_name: str,
        description: str = "",
    ) -> tuple[str | None, str | None]:
        """Return existing Address Group extId for `ip_ranges`, or create a new one."""
        if not self._address_groups_loaded:
            _, list_err = self.list_address_groups()
            if list_err:
                return None, f"Failed to fetch address groups: {list_err}"

        canonical = tuple(
            sorted(
                set(ip_ranges),
                key=lambda r: (ipaddress.IPv4Address(r[0]), ipaddress.IPv4Address(r[1])),
            )
        )
        if canonical in self._address_group_cache:
            ag_uuid = self._address_group_cache[canonical]
            print(f"[EXISTS] Reusing Address Group uuid={ag_uuid} for {len(canonical)} range(s).")
            return ag_uuid, None

        base_name = sanitize_policy_name(suggested_name)
        ag_name = base_name
        suffix = 2
        while ag_name in self._address_group_names:
            tag = f"_{suffix}"
            ag_name = f"{base_name[: MAX_POLICY_NAME_LEN - len(tag)]}{tag}"
            suffix += 1

        payload = build_address_group_payload(
            name=ag_name,
            ip_ranges=list(canonical),
            description=description,
        )
        status, body = self._request(
            "POST",
            f"/api/microseg/{self.microseg_api_version}/config/address-groups",
            payload,
        )
        if status not in (200, 201, 202):
            detail = body.strip() or "No response details"
            reason = f"Request error: {detail}" if status == 0 else f"HTTP {status}: {detail}"
            return None, reason

        ag_uuid: str | None = None
        try:
            data = json.loads(body).get("data") or {}
            obj_type = str(data.get("$objectType", ""))
            ext_id = data.get("extId")
            if ext_id and "TaskReference" not in obj_type and not str(ext_id).startswith("ZXJnb24=:"):
                ag_uuid = str(ext_id)
            elif ext_id:
                ag_uuid = self.wait_for_task(str(ext_id))
        except json.JSONDecodeError:
            pass

        if not ag_uuid:
            self.list_address_groups(force_refresh=True)
            ag_uuid = self._address_group_cache.get(canonical)

        if ag_uuid:
            self._address_group_cache[canonical] = ag_uuid
            self._address_group_names.add(ag_name)
            print(
                f"[OK] Address Group '{ag_name}' ready (HTTP {status}, uuid={ag_uuid}, ranges={len(canonical)})."
            )
            return ag_uuid, None

        return None, f"Created Address Group '{ag_name}' but could not resolve extId"

    def create_policy(self, payload: dict) -> tuple[int, str]:
        return self._request(
            "POST",
            f"/api/microseg/{self.microseg_api_version}/config/policies",
            payload,
        )


def build_application_rule(
    description: str,
    secured_group_uuids: list[str],
    source_spec: dict,
    service_spec: dict,
) -> dict:
    """Build a `microseg.v4.config.NetworkSecurityPolicyRule` of type APPLICATION."""
    spec: dict = {
        "securedGroupCategoryAssociatedEntityType": "VM",
        "securedGroupCategoryReferences": secured_group_uuids,
        **source_spec,
        **service_spec,
        "$reserved": dict(V4_R2_RESERVED),
        "$objectType": "microseg.v4.config.ApplicationRuleSpec",
        "$unknownFields": {},
    }
    return {
        "description": sanitize_description(
            description, max_length=MAX_RULE_DESCRIPTION_LEN
        ),
        "type": "APPLICATION",
        "spec": spec,
        "$reserved": dict(V4_R2_RESERVED),
        "$objectType": "microseg.v4.config.NetworkSecurityPolicyRule",
        "$unknownFields": {},
    }


def build_intra_group_rule(
    secured_group_uuids: list[str],
    secured_group_action: str = "DENY",
) -> dict:
    """Build a `microseg.v4.config.NetworkSecurityPolicyRule` of type INTRA_GROUP."""
    return {
        "type": "INTRA_GROUP",
        "spec": {
            "securedGroupCategoryAssociatedEntityType": "VM",
            "securedGroupCategoryReferences": secured_group_uuids,
            "securedGroupAction": secured_group_action,
            "$reserved": dict(V4_R2_RESERVED),
            "$objectType": "microseg.v4.config.IntraEntityGroupRuleSpec",
            "$unknownFields": {},
        },
        "$reserved": dict(V4_R2_RESERVED),
        "$objectType": "microseg.v4.config.NetworkSecurityPolicyRule",
        "$unknownFields": {},
    }


def build_outbound_default_rule(secured_group_uuids: list[str]) -> dict:
    """Build the default outbound ALLOW-ALL rule for inbound-focused policies."""
    return build_application_rule(
        description="Outbound default rule",
        secured_group_uuids=secured_group_uuids,
        source_spec={"destAllowSpec": "ALL"},
        service_spec={"isAllProtocolAllowed": True},
    )


def resolve_source_spec(
    source: str,
    policy_key: str,
    category_uuid_lookup: dict[tuple[str, str], str],
    client: NutanixFlowPolicyClient | None,
    dry_run: bool,
) -> tuple[dict | None, str | None]:
    """Resolve an Excel `Sources` item into a v4.2 source spec fragment."""
    src_clean = source.strip()
    if src_clean.upper() == "ANY":
        return {"srcAllowSpec": "ALL"}, None

    ipv4 = try_parse_ipv4_subnet(src_clean)
    if ipv4 is not None:
        ip_str, prefix_len = ipv4
        return {
            "srcSubnet": {
                "value": ip_str,
                "prefixLength": prefix_len,
                "$reserved": dict(V1_R0_RESERVED),
                "$objectType": "common.v1.config.IPv4Address",
                "$unknownFields": {},
            }
        }, None

    # Non-IP source (e.g., VM/group name like 'mcsqlstg02'): resolve its category UUID.
    cached_uuid = category_uuid_lookup.get((policy_key, src_clean))
    if not cached_uuid:
        if dry_run or client is None:
            cached_uuid = str(uuid.uuid5(uuid.NAMESPACE_DNS, f"{policy_key}={src_clean}"))
        else:
            resolved, err = client.ensure_category_uuid(policy_key, src_clean)
            if not resolved:
                return None, f"Could not resolve category UUID for source '{src_clean}': {err}"
            cached_uuid = resolved
        category_uuid_lookup[(policy_key, src_clean)] = cached_uuid

    return {
        "srcCategoryAssociatedEntityType": "VM",
        "srcCategoryReferences": [cached_uuid],
    }, None


def _format_excel_rule_ref(rule: ExcelInboundRule) -> str:
    """Format compact Excel row, Rule ID/Order, and Rule name for skip reporting."""
    head = f"Row {rule.excel_row}" if rule.excel_row is not None else ""
    if rule.rule_id:
        head = f"{head}/ID {rule.rule_id}" if head else f"ID {rule.rule_id}"
    elif rule.order:
        head = f"{head}/Ord {rule.order}" if head else f"Ord {rule.order}"
    if head and rule.rule_name:
        return f"{head} '{rule.rule_name}'"
    return head or rule.rule_name


def build_inbound_rules_v4(
    category_key: str,
    target_values: list[str],
    secured_group_uuids: list[str],
    excel_rules: list[ExcelInboundRule],
    category_uuid_lookup: dict[tuple[str, str], str],
    client: NutanixFlowPolicyClient | None,
    dry_run: bool,
    dry_run_ag_cache: dict[tuple[tuple[str, str], ...], tuple[str, dict]] | None = None,
    service_groups: list[dict] | None = None,
) -> tuple[list[dict], str | None]:
    """Build deduplicated v4.2 inbound `APPLICATION` rules for a policy.

    When a rule has multiple IPv4/CIDR inbound sources, resolves or creates an
    Address Group for those IP ranges and references it via `srcAddressGroupReferences`.
    """
    matching_rules = [
        rule
        for rule in excel_rules
        if rule.policy_key == category_key
        and any(
            destination_matches_value(dest, val)
            for dest in rule.destinations
            for val in target_values
        )
    ]

    if not matching_rules:
        return [
            build_application_rule(
                description=f"Inbound allow for {category_key}",
                secured_group_uuids=secured_group_uuids,
                source_spec={"srcAllowSpec": "ALL"},
                service_spec={"isAllProtocolAllowed": True},
            )
        ], None

    rules: list[dict] = []
    seen_specs: set[str] = set()
    skipped_uuid_only_sources: list[str] = []

    for excel_rule in matching_rules:
        service_specs = resolve_service_specs_v4(
            excel_rule.services_raw,
            normalized_service_groups=service_groups,
        )
        raw_sources = excel_rule.sources or ["ANY"]
        filtered_sources: list[str] = []
        rule_skipped_uuids: list[str] = []
        for src in raw_sources:
            if is_uuid_string(src):
                rule_skipped_uuids.append(src)
                print(
                    f"[SKIP] Ignored unresolved NSX UUID source '{src}' in rule "
                    f"'{excel_rule.rule_name or category_key}'.",
                    file=sys.stderr,
                )
                continue
            filtered_sources.append(src)

        if not filtered_sources and rule_skipped_uuids:
            skipped_uuid_only_sources.extend(rule_skipped_uuids)
            continue

        ip_sources: list[str] = []
        other_sources: list[str] = []
        for src in filtered_sources:
            if src.strip().upper() != "ANY" and try_parse_ipv4_range(src) is not None:
                ip_sources.append(src)
            else:
                other_sources.append(src)

        source_specs: list[dict] = []
        if ip_sources:
            parsed_ranges = [
                r for r in (try_parse_ipv4_range(s) for s in ip_sources) if r is not None
            ]
            canonical = tuple(
                sorted(
                    set(parsed_ranges),
                    key=lambda r: (ipaddress.IPv4Address(r[0]), ipaddress.IPv4Address(r[1])),
                )
            )
            use_address_group = len(canonical) > 1 or (
                len(ip_sources) == 1 and try_parse_ipv4_subnet(ip_sources[0]) is None
            )
            if use_address_group:
                suggested_name = (
                    f"ag_{excel_rule.rule_name}"
                    if excel_rule.rule_name
                    else f"ag_{category_key}_{'_'.join(target_values)}"
                )
                ag_desc = f"Inbound sources for {excel_rule.rule_name or category_key}"
                if dry_run or client is None:
                    if dry_run_ag_cache is not None and canonical in dry_run_ag_cache:
                        ag_uuid = dry_run_ag_cache[canonical][0]
                    else:
                        ag_uuid = str(
                            uuid.uuid5(uuid.NAMESPACE_DNS, json.dumps(canonical))
                        )
                        if dry_run_ag_cache is not None:
                            dry_run_ag_cache[canonical] = (
                                ag_uuid,
                                build_address_group_payload(
                                    name=suggested_name,
                                    ip_ranges=list(canonical),
                                    description=ag_desc,
                                ),
                            )
                else:
                    ag_uuid, ag_err = client.ensure_address_group(
                        ip_ranges=list(canonical),
                        suggested_name=suggested_name,
                        description=ag_desc,
                    )
                    if not ag_uuid:
                        return [], f"Address Group error: {ag_err}"
                source_specs.append({"srcAddressGroupReferences": [ag_uuid]})
            else:
                source_spec, err = resolve_source_spec(
                    source=ip_sources[0],
                    policy_key=category_key,
                    category_uuid_lookup=category_uuid_lookup,
                    client=client,
                    dry_run=dry_run,
                )
                if source_spec is None:
                    return [], err
                source_specs.append(source_spec)

        for src in other_sources:
            source_spec, err = resolve_source_spec(
                source=src,
                policy_key=category_key,
                category_uuid_lookup=category_uuid_lookup,
                client=client,
                dry_run=dry_run,
            )
            if source_spec is None:
                return [], err
            source_specs.append(source_spec)

        for source_spec in source_specs:
            for svc_spec in service_specs:
                dedup_key = json.dumps(
                    {"src": source_spec, "svc": svc_spec}, sort_keys=True
                )
                if dedup_key in seen_specs:
                    continue
                seen_specs.add(dedup_key)
                rules.append(
                    build_application_rule(
                        description=excel_rule.rule_name,
                        secured_group_uuids=secured_group_uuids,
                        source_spec=source_spec,
                        service_spec=svc_spec,
                    )
                )

    if not rules and skipped_uuid_only_sources:
        uniq_uuids = ", ".join(dict.fromkeys(skipped_uuid_only_sources))
        refs = [
            r
            for r in (_format_excel_rule_ref(mr) for mr in matching_rules)
            if r
        ]
        ref_suffix = f" [{'; '.join(dict.fromkeys(refs))}]" if refs else ""
        return [], (
            f"Skipped rule(s) with unresolved NSX UUID source(s) only ({uniq_uuids}){ref_suffix}"
        )

    return rules, None


def build_policy_description(
    category_key: str,
    target_values: list[str],
    inbound_rules: list[dict],
) -> str:
    """Build a concise, maintainable policy description for future manual updates."""
    targets_str = " ".join(target_values)
    rule_names = list(
        dict.fromkeys(
            str(r.get("description") or "").strip()
            for r in inbound_rules
            if str(r.get("description") or "").strip()
        )
    )
    parts = [
        f"Policy: {category_key}",
        f"Targets: {targets_str}",
    ]
    if rule_names:
        parts.append(f"Rules: {' '.join(rule_names)}")
    parts.append("Inbound allow")

    cleaned = sanitize_description(" - ".join(parts))
    if len(cleaned) > 950:
        cleaned = cleaned[:947].rstrip() + "..."
    return cleaned


_SINGLE_TIER_DESCRIPTOR_TOKENS = frozenset({"database", "db", "tier", "app", "web"})
_PLURAL_GROUP_TOKENS = frozenset({"group", "cluster", "nodes"})


def is_multi_vm_category_value(value: str) -> bool:
    """Return True if a secured-entity category value refers to 2 or more VMs.

    Inspects the category name itself (since VMs may not be migrated yet):
    detects multi-VM tokens separated by `_` or `-`, numeric shorthand
    such as `mvsql8_808` / `mvad01_02`, and plural group names such as
    `*_servers`, while keeping single-VM prefixed categories (e.g.
    `avs_mvsql8`, `qatch_mcsqlrpt1`) as single-VM (`False`).
    """
    if try_parse_ipv4_range(value) is not None:
        return False

    value_lower = value.strip().lower()
    if not value_lower:
        return False

    stripped = re.sub(r"^avs_", "", value_lower).strip("_-")
    tokens = [t for t in re.split(r"[_-]+", stripped) if t]

    has_plural_keyword = any(
        tok in _PLURAL_GROUP_TOKENS or tok.endswith("servers")
        for tok in tokens
    )
    if has_plural_keyword:
        return True

    has_numeric_shorthand = any(
        i > 0 and tokens[i].isdigit() and any(ch.isdigit() for ch in tokens[i - 1])
        for i in range(1, len(tokens))
    )
    if has_numeric_shorthand:
        return True

    if len(tokens) <= 1:
        return False

    digit_tokens = [tok for tok in tokens if any(ch.isdigit() for ch in tok)]
    if len(digit_tokens) >= 2:
        return True

    if len(digit_tokens) == 1:
        # e.g. 'qatch_mcsqlrpt1' (1 env/app prefix + 1 numbered VM) -> single VM
        return False

    # 2+ non-digit tokens (e.g. 'mvcrmwf_mvibintpro'): treat as multi-VM unless
    # it ends with a single-tier descriptor word like 'avs_cts_database'.
    return tokens[-1] not in _SINGLE_TIER_DESCRIPTOR_TOKENS


def resolve_intra_group_action(
    target_values: list[str],
    default_action: str = "DENY",
) -> str:
    """Allow intra-tier traffic when any secured-entity category refers to 2+ VMs."""
    if default_action == "ALLOW":
        return "ALLOW"
    if any(is_multi_vm_category_value(val) for val in target_values):
        return "ALLOW"
    return default_action


def build_v4_policy_payload(
    policy_name: str,
    category_key: str,
    target_values: list[str],
    secured_group_uuids: list[str],
    inbound_rules: list[dict],
    policy_state: str = "MONITOR",
    intra_group_action: str = "DENY",
    strict_outbound: bool = False,
) -> dict:
    """Build a Nutanix Flow v4.2 `microseg.v4.config.NetworkSecurityPolicy` payload."""
    rules = list(inbound_rules)
    rules.append(
        build_intra_group_rule(
            secured_group_uuids=secured_group_uuids,
            secured_group_action=intra_group_action,
        )
    )
    if not strict_outbound:
        rules.append(build_outbound_default_rule(secured_group_uuids=secured_group_uuids))

    description = build_policy_description(
        category_key=category_key,
        target_values=target_values,
        inbound_rules=inbound_rules,
    )
    return {
        "name": policy_name,
        "type": "APPLICATION",
        "description": description,
        "state": policy_state,
        "rules": rules,
        "isIpv6TrafficAllowed": False,
        "isIpv4AddressScope": True,
        "isIpv6AddressScope": False,
        "isHitlogEnabled": True,
        "scope": "GLOBAL",
        "$reserved": dict(V4_R2_RESERVED),
        "$objectType": "microseg.v4.config.NetworkSecurityPolicy",
        "$unknownFields": {},
    }


def _make_unique_policy_name(
    raw_name: str,
    used_names: set[str],
) -> str:
    base_name = sanitize_policy_name(raw_name)
    policy_name = base_name
    suffix = 2
    while policy_name in used_names:
        tag = f"_{suffix}"
        policy_name = f"{base_name[: MAX_POLICY_NAME_LEN - len(tag)]}{tag}"
        suffix += 1
    used_names.add(policy_name)
    return policy_name


def _build_group_policy_name(
    category_key: str,
    target_values: list[str],
    inbound_rules: list[dict],
    used_names: set[str],
) -> str:
    """Build `<rule_name>_<policy_name>` capped at 63 chars while keeping policy name."""
    rule_names = list(
        dict.fromkeys(
            str(r.get("description", "")).strip()
            for r in inbound_rules
            if str(r.get("description", "")).strip()
        )
    )
    first_part = sanitize_policy_name(
        rule_names[0] if rule_names else f"inbound_{target_values[0]}"
    )
    second_part = sanitize_policy_name(category_key)
    combined = f"{first_part}_{second_part}"
    if len(combined) > MAX_POLICY_NAME_LEN:
        reserve = len(second_part) + 1
        if reserve < MAX_POLICY_NAME_LEN:
            first_part = first_part[: MAX_POLICY_NAME_LEN - reserve].rstrip("_")
            combined = f"{first_part}_{second_part}" if first_part else second_part
        else:
            combined = combined[:MAX_POLICY_NAME_LEN].rstrip("_")
    return _make_unique_policy_name(combined, used_names)


def _apply_secured_group_uuids(rules: list[dict], secured_uuids: list[str]) -> list[dict]:
    """Return deep-enough copies of rules with `securedGroupCategoryReferences` updated."""
    updated: list[dict] = []
    for rule in rules:
        spec = dict(rule["spec"])
        spec["securedGroupCategoryReferences"] = list(secured_uuids)
        updated.append({**rule, "spec": spec})
    return updated


def build_policies_from_categories(
    created_categories: dict[str, list[CategoryItem]],
    excel_rules: list[ExcelInboundRule],
    client: NutanixFlowPolicyClient | None = None,
    group_by: str = "value",
    policy_state: str = "MONITOR",
    intra_group_action: str = "DENY",
    strict_outbound: bool = False,
    dry_run: bool = False,
    initial_uuid_lookup: dict[tuple[str, str], str] | None = None,
    dry_run_ag_cache: dict[tuple[tuple[str, str], ...], tuple[str, dict]] | None = None,
    service_groups: list[dict] | None = None,
) -> tuple[list[dict], list[FailedPolicy]]:
    """Generate v4.2 Flow policy payloads for created categories.

    - Ignores subnet targets (`prefix < max`) and records them as not created.
    - Groups destinations sharing identical inbound rules/ports into one policy
      with multiple UUIDs in `securedGroupCategoryReferences`.
    - Enables hitlogs (`isHitlogEnabled: true`) on every policy.
    """
    category_uuid_lookup: dict[tuple[str, str], str] = dict(initial_uuid_lookup or {})
    for key, items in created_categories.items():
        for item in items:
            if item.uuid:
                category_uuid_lookup[(key, item.value)] = item.uuid

    payloads: list[dict] = []
    prep_failed: list[FailedPolicy] = []
    used_names: set[str] = set()
    reported_category_skips: set[tuple[str, str]] = set()
    reported_rule_skips: set[tuple[str, str, int | None]] = set()
    printed_inline_skips: set[tuple[str, str]] = set()

    def _skip_reason_for_target(target: str) -> str | None:
        cleaned = target.strip()
        if cleaned.upper() == "ANY":
            return "Ignored destination 'ANY'"
        if is_uuid_string(cleaned):
            return "Skipped unresolved NSX UUID"
        if is_subnet_target(cleaned):
            return "Ignored subnet secured entity"
        return None

    for key, items in created_categories.items():
        valid_items: list[CategoryItem] = []
        for item in items:
            skip_reason = _skip_reason_for_target(item.value)
            if skip_reason:
                reported_category_skips.add((key, item.value))
                failed_name = sanitize_policy_name(f"inbound_{key}_{item.value}")
                prep_failed.append(
                    FailedPolicy(
                        name=failed_name,
                        reason=skip_reason,
                        group_key=f"{key} = {item.value}",
                    )
                )
                if (key, item.value) not in printed_inline_skips:
                    printed_inline_skips.add((key, item.value))
                    print(
                        f"[SKIP] {key} = {item.value} ({skip_reason})",
                        file=sys.stderr,
                    )
                continue

            cat_uuid = item.uuid or category_uuid_lookup.get((key, item.value))
            if not cat_uuid:
                if dry_run or client is None:
                    cat_uuid = str(
                        uuid.uuid5(uuid.NAMESPACE_DNS, f"{key}={item.value}")
                    )
                else:
                    cat_uuid = client.get_category_uuid(key, item.value)
            if not cat_uuid:
                reason = f"Missing category extId UUID for {key}={item.value}"
                failed_name = sanitize_policy_name(f"inbound_{key}_{item.value}")
                prep_failed.append(FailedPolicy(name=failed_name, reason=reason))
                print(
                    f"[ERROR] Flow policy '{failed_name}' skipped ({reason})",
                    file=sys.stderr,
                )
                continue
            category_uuid_lookup[(key, item.value)] = cat_uuid
            valid_items.append(CategoryItem(key=key, value=item.value, uuid=cat_uuid))

        # Also report ignored/skipped destinations (subnets, ANY, NSX UUIDs) present in rules.
        for rule in excel_rules:
            if rule.policy_key != key:
                continue
            for dest in rule.destinations:
                skip_reason = _skip_reason_for_target(dest)
                if not skip_reason:
                    continue
                if (key, dest) in reported_category_skips or (
                    key,
                    dest.replace("/", "_"),
                ) in reported_category_skips:
                    continue
                if (key, dest, rule.excel_row) in reported_rule_skips:
                    continue
                reported_rule_skips.add((key, dest, rule.excel_row))
                ref = _format_excel_rule_ref(rule)
                failed_name = sanitize_policy_name(
                    f"{rule.rule_name or 'inbound'}_{key}_{dest}"
                )
                prep_failed.append(
                    FailedPolicy(
                        name=failed_name,
                        reason=skip_reason,
                        group_key=f"{key} = {dest}",
                        ref=ref,
                    )
                )
                if (key, dest) not in printed_inline_skips:
                    printed_inline_skips.add((key, dest))
                    print(
                        f"[SKIP] {key} = {dest} ({skip_reason})",
                        file=sys.stderr,
                    )

        if not valid_items:
            continue

        if group_by == "key":
            policy_name = _make_unique_policy_name(f"inbound_{key}", used_names)
            target_values = [item.value for item in valid_items]
            secured_uuids = [str(item.uuid) for item in valid_items]
            inbound_rules, rule_err = build_inbound_rules_v4(
                category_key=key,
                target_values=target_values,
                secured_group_uuids=secured_uuids,
                excel_rules=excel_rules,
                category_uuid_lookup=category_uuid_lookup,
                client=client,
                dry_run=dry_run,
                dry_run_ag_cache=dry_run_ag_cache,
                service_groups=service_groups,
            )
            if rule_err:
                prep_failed.append(FailedPolicy(name=policy_name, reason=rule_err))
                print(
                    f"[ERROR] Flow policy '{policy_name}' skipped ({rule_err})",
                    file=sys.stderr,
                )
                continue
            payloads.append(
                build_v4_policy_payload(
                    policy_name=policy_name,
                    category_key=key,
                    target_values=target_values,
                    secured_group_uuids=secured_uuids,
                    inbound_rules=inbound_rules,
                    policy_state=policy_state,
                    intra_group_action=resolve_intra_group_action(
                        target_values, intra_group_action
                    ),
                    strict_outbound=strict_outbound,
                )
            )
            continue

        # Group destinations sharing the exact same inbound rules/ports into one policy.
        grouped_by_signature: dict[str, tuple[list[CategoryItem], list[dict]]] = {}
        for item in valid_items:
            placeholder_rules, rule_err = build_inbound_rules_v4(
                category_key=key,
                target_values=[item.value],
                secured_group_uuids=["__TARGET__"],
                excel_rules=excel_rules,
                category_uuid_lookup=category_uuid_lookup,
                client=client,
                dry_run=dry_run,
                dry_run_ag_cache=dry_run_ag_cache,
                service_groups=service_groups,
            )
            if rule_err:
                failed_name = sanitize_policy_name(f"inbound_{key}_{item.value}")
                prep_failed.append(FailedPolicy(name=failed_name, reason=rule_err))
                print(
                    f"[ERROR] Flow policy '{failed_name}' skipped ({rule_err})",
                    file=sys.stderr,
                )
                continue

            signature = json.dumps(placeholder_rules, sort_keys=True)
            if signature not in grouped_by_signature:
                grouped_by_signature[signature] = ([item], placeholder_rules)
            else:
                grouped_by_signature[signature][0].append(item)

        for group_items, template_rules in grouped_by_signature.values():
            target_values = [item.value for item in group_items]
            secured_uuids = [str(item.uuid) for item in group_items]
            policy_name = _build_group_policy_name(
                key, target_values, template_rules, used_names
            )
            final_rules = _apply_secured_group_uuids(template_rules, secured_uuids)
            payloads.append(
                build_v4_policy_payload(
                    policy_name=policy_name,
                    category_key=key,
                    target_values=target_values,
                    secured_group_uuids=secured_uuids,
                    inbound_rules=final_rules,
                    policy_state=policy_state,
                    intra_group_action=resolve_intra_group_action(
                        target_values, intra_group_action
                    ),
                    strict_outbound=strict_outbound,
                )
            )

    return payloads, prep_failed


def print_grouped_policy_summary(
    items: list[FailedPolicy],
    heading: str,
    stream=sys.stderr,
) -> None:
    """Print skipped/failed Flow policies with identical targets/reasons grouped."""
    grouped: dict[tuple[str, str], list[str]] = {}
    for item in items:
        label = item.group_key or item.name
        refs = grouped.setdefault((label, item.reason), [])
        ref_val = item.ref or (item.name if item.group_key else "")
        if ref_val and ref_val not in refs:
            refs.append(ref_val)

    print(f"\n{heading} ({len(items)} occurrence(s), {len(grouped)} unique):", file=stream)
    for (label, reason), refs in grouped.items():
        count_tag = f" ({len(refs)}x)" if len(refs) > 1 else ""
        ref_tag = f" [{'; '.join(refs)}]" if refs else ""
        print(f"  - {label}{count_tag}: {reason}{ref_tag}", file=stream)


def push_flow_policies(
    client: NutanixFlowPolicyClient,
    payloads: list[dict],
) -> tuple[list[str], list[FailedPolicy]]:
    """Create each Flow v4.2 policy in Prism Central, continuing on errors."""
    created: list[str] = []
    failed: list[FailedPolicy] = []

    for payload in payloads:
        name = payload["name"]
        status, body = client.create_policy(payload)
        if status in (200, 201, 202):
            created.append(name)
            print(f"[OK] Flow policy '{name}' submitted (HTTP {status}).")
        else:
            detail = body.strip() or "No response details"
            reason = f"Request error: {detail}" if status == 0 else f"HTTP {status}: {detail}"
            failed.append(FailedPolicy(name=name, reason=reason))
            print(f"[ERROR] Flow policy '{name}' failed ({reason})", file=sys.stderr)

    return created, failed


def parse_args(argv: Iterable[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Create inbound-focused Nutanix Flow v4.2 policies for created categories."
        )
    )
    parser.add_argument(
        "--categories-file",
        type=Path,
        default=DEFAULT_CATEGORIES_FILE,
        help=f"JSON file of created categories (default: {DEFAULT_CATEGORIES_FILE.name})",
    )
    parser.add_argument(
        "--excel",
        type=Path,
        default=DEFAULT_EXCEL_FILE,
        help=f"Excel workbook for inbound sources/services (default: {DEFAULT_EXCEL_FILE.name})",
    )
    parser.add_argument(
        "--sheet",
        default=None,
        help="Worksheet name (default: active worksheet)",
    )
    parser.add_argument(
        "--group-by",
        choices=("value", "key"),
        default="value",
        help="Create one policy per category value (default) or per category key",
    )
    parser.add_argument(
        "--policy-state",
        choices=("MONITOR", "ENFORCE", "SAVE"),
        default="MONITOR",
        help="Flow v4.2 policy state (default: MONITOR)",
    )
    parser.add_argument(
        "--intra-group-action",
        choices=("DENY", "ALLOW"),
        default="DENY",
        help="Intra-group rule action inside each policy (default: DENY)",
    )
    parser.add_argument(
        "--strict-outbound",
        action="store_true",
        help="Omit the default outbound allow-all rule",
    )
    parser.add_argument(
        "--prism-api-version",
        default=DEFAULT_PRISM_API_VERSION,
        help=f"Prism v4 Categories API version path (default: {DEFAULT_PRISM_API_VERSION})",
    )
    parser.add_argument(
        "--microseg-api-version",
        default=DEFAULT_MICROSEG_API_VERSION,
        help=f"Flow Microseg API version path (default: {DEFAULT_MICROSEG_API_VERSION})",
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
        "--verify-ssl",
        action="store_true",
        help="Verify TLS certificates (disabled by default for self-signed PC certs)",
    )
    parser.add_argument(
        "--service-groups-file",
        type=Path,
        default=None,
        help=(
            f"Optional JSON file of Service Groups (default during --dry-run if present: "
            f"{DEFAULT_SERVICE_GROUPS_FILE.name})"
        ),
    )
    parser.add_argument(
        "--address-groups-file",
        type=Path,
        default=None,
        help=(
            f"Optional JSON file of Address Groups (default during --dry-run if present: "
            f"{DEFAULT_ADDRESS_GROUPS_FILE.name})"
        ),
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Build and print Flow v4.2 policy payloads without calling Nutanix",
    )
    return parser.parse_args(list(argv) if argv is not None else None)


def main(argv: Iterable[str] | None = None) -> int:
    args = parse_args(argv)

    created_categories, source_uuid_lookup, json_rules, json_prism_ver = load_policy_bundle(
        args.categories_file
    )
    if not created_categories:
        print(f"No created categories found in '{args.categories_file}'.")
        return 0

    if json_rules is not None:
        excel_rules = json_rules
    else:
        excel_rules = load_excel_inbound_rules(args.excel, sheet_name=args.sheet)

    prism_api_version = json_prism_ver or args.prism_api_version

    client: NutanixFlowPolicyClient | None = None
    normalized_service_groups: list[dict] = []
    preloaded_address_groups: list[dict] = []

    if args.service_groups_file is not None:
        normalized_service_groups = load_service_groups_from_file(args.service_groups_file)
        print(
            f"Loaded {len(normalized_service_groups)} Service Group(s) from '{args.service_groups_file}'."
        )
    elif args.dry_run and DEFAULT_SERVICE_GROUPS_FILE.exists():
        normalized_service_groups = load_service_groups_from_file(DEFAULT_SERVICE_GROUPS_FILE)
        print(
            f"Loaded {len(normalized_service_groups)} Service Group(s) from '{DEFAULT_SERVICE_GROUPS_FILE}'."
        )

    if args.address_groups_file is not None:
        preloaded_address_groups = load_address_groups_from_file(args.address_groups_file)
        print(
            f"Loaded {len(preloaded_address_groups)} Address Group(s) from '{args.address_groups_file}'."
        )
    elif args.dry_run and DEFAULT_ADDRESS_GROUPS_FILE.exists():
        preloaded_address_groups = load_address_groups_from_file(DEFAULT_ADDRESS_GROUPS_FILE)
        print(
            f"Loaded {len(preloaded_address_groups)} Address Group(s) from '{DEFAULT_ADDRESS_GROUPS_FILE}'."
        )

    used_ag_api = args.microseg_api_version
    ag_count_before = 0
    if not args.dry_run:
        pc_host = args.pc_host.strip() or input("Prism Central IP/FQDN: ").strip()
        username = args.username.strip() or input("Prism Central Username: ").strip()
        password = args.password or getpass.getpass("Prism Central Password: ")

        if not pc_host or not username or not password:
            print(
                "Prism Central host, username, and password are required.",
                file=sys.stderr,
            )
            return 1

        client = NutanixFlowPolicyClient(
            host=pc_host,
            username=username,
            password=password,
            port=args.pc_port,
            prism_api_version=prism_api_version,
            microseg_api_version=args.microseg_api_version,
            verify_ssl=args.verify_ssl,
        )
        if preloaded_address_groups:
            client.seed_address_groups(preloaded_address_groups)
        else:
            ag_mod = _load_address_groups_module()
            raw_ags, used_ag_api, ag_err = ag_mod.fetch_all_address_groups(
                host=pc_host,
                username=username,
                password=password,
                port=args.pc_port,
                api_version="auto",
                microseg_api_version=args.microseg_api_version,
                verify_ssl=args.verify_ssl,
            )
            if ag_err:
                print(
                    f"[WARN] Could not preload existing Address Groups ({ag_err}).",
                    file=sys.stderr,
                )
            else:
                client.seed_address_groups(raw_ags)
                save_address_groups_file(DEFAULT_ADDRESS_GROUPS_FILE, raw_ags, used_ag_api)
                print(
                    f"Loaded {len(raw_ags)} existing Address Group(s) from Prism Central ({used_ag_api}) "
                    f"and saved to '{DEFAULT_ADDRESS_GROUPS_FILE}'."
                )
        ag_count_before = len(client._address_group_cache)

        if not normalized_service_groups:
            sg_mod = _load_service_groups_module()
            raw_sgs, used_sg_api, sg_err = sg_mod.fetch_all_service_groups(
                host=pc_host,
                username=username,
                password=password,
                port=args.pc_port,
                api_version="auto",
                microseg_api_version=args.microseg_api_version,
                verify_ssl=args.verify_ssl,
            )
            if sg_err:
                print(
                    f"[WARN] Could not preload Service Groups ({sg_err}); falling back to custom ports.",
                    file=sys.stderr,
                )
            else:
                normalized_service_groups = [
                    sg_mod.normalize_service_group(g) for g in raw_sgs
                ]
                save_service_groups_file(DEFAULT_SERVICE_GROUPS_FILE, raw_sgs, used_sg_api)
                print(
                    f"Loaded {len(normalized_service_groups)} Service Group(s) from Prism Central ({used_sg_api}) "
                    f"and saved to '{DEFAULT_SERVICE_GROUPS_FILE}'."
                )

    dry_run_ag_cache: dict[tuple[tuple[str, str], ...], tuple[str, dict]] = {}
    if args.dry_run and preloaded_address_groups:
        ag_mod = _load_address_groups_module()
        for item in preloaded_address_groups:
            ng = ag_mod.normalize_address_group(item)
            if ng["uuid"] and ng["ip_ranges"]:
                dry_run_ag_cache[ng["ip_ranges"]] = (ng["uuid"], item)
    payloads, prep_failed = build_policies_from_categories(
        created_categories=created_categories,
        excel_rules=excel_rules,
        client=client,
        group_by=args.group_by,
        policy_state=args.policy_state,
        intra_group_action=args.intra_group_action,
        strict_outbound=args.strict_outbound,
        dry_run=args.dry_run,
        initial_uuid_lookup=source_uuid_lookup,
        dry_run_ag_cache=dry_run_ag_cache if args.dry_run else None,
        service_groups=normalized_service_groups,
    )

    print(
        f"Prepared {len(payloads)} inbound-focused Flow v4.2 policy payload(s) "
        f"(state={args.policy_state}, group_by={args.group_by}):"
    )
    for payload in payloads:
        name = payload["name"]
        refs = payload["rules"][0]["spec"]["securedGroupCategoryReferences"]
        intra_rule = next(
            (r for r in payload["rules"] if r.get("type") == "INTRA_GROUP"),
            None,
        )
        intra_action = (
            intra_rule["spec"].get("securedGroupAction", "?")
            if intra_rule
            else "NONE"
        )
        print(
            f"  - {name}: category_uuids={refs}, intra_group={intra_action}, "
            f"total_rules={len(payload['rules'])}"
        )

    if args.dry_run:
        if dry_run_ag_cache:
            print(f"\nPrepared {len(dry_run_ag_cache)} Address Group payload(s) for multi-IP inbound rules:")
            for ag_uuid, ag_payload in dry_run_ag_cache.values():
                print(f"  - {ag_payload['name']} (preview uuid={ag_uuid}, ranges={len(ag_payload['ipRanges'])})")
            first_ag = next(iter(dry_run_ag_cache.values()))[1]
            print("\nSample Address Group payload:")
            print(json.dumps(first_ag, indent=2))
        if payloads:
            ag_policy = next(
                (
                    p
                    for p in payloads
                    if any("srcAddressGroupReferences" in r["spec"] for r in p["rules"])
                ),
                payloads[0],
            )
            print(f"\nSample policy payload ({ag_policy['name']}):")
            print(json.dumps(ag_policy, indent=2))
            multi_cat_policy = next(
                (
                    p
                    for p in payloads
                    if len(p["rules"][0]["spec"]["securedGroupCategoryReferences"]) > 1
                ),
                None,
            )
            if multi_cat_policy and multi_cat_policy is not ag_policy:
                print(f"\nSample multi-category policy payload ({multi_cat_policy['name']}):")
                print(json.dumps(multi_cat_policy, indent=2))
        if prep_failed:
            print_grouped_policy_summary(
                prep_failed,
                "Skipped/not created Flow policies",
                stream=sys.stderr,
            )
        print("\nDry run enabled; no Flow policy API requests sent.")
        return 0

    assert client is not None
    if len(client._address_group_cache) > ag_count_before:
        refreshed_ags, refresh_err = client.list_address_groups(force_refresh=True)
        if not refresh_err:
            save_address_groups_file(DEFAULT_ADDRESS_GROUPS_FILE, refreshed_ags, used_ag_api)
            print(
                f"Updated '{DEFAULT_ADDRESS_GROUPS_FILE}' with {len(refreshed_ags)} Address Group(s)."
            )

    created, push_failed = push_flow_policies(client, payloads)
    all_failed = prep_failed + push_failed

    print(f"\nCreated/submitted {len(created)} Flow policy(ies).")
    if all_failed:
        print_grouped_policy_summary(
            all_failed,
            "Flow policies not created / failed",
            stream=sys.stderr,
        )
        return 1

    print("All Flow policies processed successfully.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
