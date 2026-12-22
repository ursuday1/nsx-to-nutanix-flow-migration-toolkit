#!/usr/bin/env python3
"""Fetch all Nutanix Flow Network Security Service Groups from Prism Central.

Supports Nutanix Flow Microsegmentation v4 APIs (`v4.2`, `v4.1`, `v4.0`, etc. via
auto-detection) with pagination, and falls back to the v3 `service_groups/list`
API when needed. Can print a readable summary and export all service groups to JSON.
"""

from __future__ import annotations

import argparse
import base64
import getpass
import json
import os
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Iterable

DEFAULT_PC_PORT = 9440
DEFAULT_MICROSEG_API_VERSION = "v4.2"
MICROSEG_API_CANDIDATES = ("v4.2", "v4.1", "v4.0", "v4.0.b1", "v4.0.a2")
DEFAULT_OUTPUT_FILE = Path(__file__).resolve().parent / "service_groups.json"

# Module-level variables holding the fetched Service Groups payload and UUID index
# for direct import/integration by other scripts.
SERVICE_GROUPS_DATA: list[dict] = []
SERVICE_GROUP_INDEX: dict[str, dict] = {}


class NutanixServiceGroupClient:
    """Minimal Nutanix Prism Central REST client for Flow Service Groups."""

    def __init__(
        self,
        host: str,
        username: str,
        password: str,
        port: int = DEFAULT_PC_PORT,
        microseg_api_version: str = DEFAULT_MICROSEG_API_VERSION,
        verify_ssl: bool = False,
        timeout: int = 30,
    ) -> None:
        self.base_url = f"https://{host}:{port}"
        self.microseg_api_version = microseg_api_version
        self.timeout = timeout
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
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        req = urllib.request.Request(url, data=data, headers=self.headers, method=method)
        try:
            with urllib.request.urlopen(
                req, timeout=self.timeout, context=self.ssl_context
            ) as resp:
                body = resp.read().decode("utf-8", errors="replace")
                return resp.status, body
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="replace")
            return exc.code, body
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            return 0, str(exc)

    def detect_microseg_version(self) -> tuple[str | None, int, str]:
        """Probe Flow v4 Service Groups API versions and return the first working one."""
        candidates = list(
            dict.fromkeys([self.microseg_api_version, *MICROSEG_API_CANDIDATES])
        )
        last_status, last_body = 0, ""
        for ver in candidates:
            status, body = self._request(
                "GET", f"/api/microseg/{ver}/config/service-groups?$limit=1"
            )
            last_status, last_body = status, body
            if status == 200:
                self.microseg_api_version = ver
                return ver, status, body
            if status in (0, 401, 403):
                return None, status, body
        return None, last_status, last_body

    def list_service_groups_v4(
        self,
        odata_filter: str = "",
        limit: int = 100,
    ) -> tuple[list[dict], str | None]:
        """Fetch all service groups via paginated Prism v4 GET."""
        ver, probe_status, probe_body = self.detect_microseg_version()
        if not ver:
            detail = probe_body.strip() or "No response details"
            err = (
                f"Request error: {detail}"
                if probe_status == 0
                else f"HTTP {probe_status}: {detail}"
            )
            return [], err

        all_items: list[dict] = []
        page = 0
        while True:
            params: dict[str, object] = {"$page": page, "$limit": limit}
            if odata_filter:
                params["$filter"] = odata_filter
            query = urllib.parse.urlencode(params, quote_via=urllib.parse.quote)
            status, body = self._request(
                "GET", f"/api/microseg/{ver}/config/service-groups?{query}"
            )
            if status != 200:
                detail = body.strip() or "No response details"
                err = (
                    f"Request error: {detail}"
                    if status == 0
                    else f"HTTP {status}: {detail}"
                )
                return all_items, err

            try:
                parsed = json.loads(body)
            except json.JSONDecodeError as exc:
                return all_items, f"Invalid JSON response: {exc}"

            data = parsed.get("data")
            if not isinstance(data, list) or not data:
                break
            all_items.extend(data)
            if len(data) < limit:
                break
            page += 1

        return all_items, None

    def list_service_groups_v3(self, length: int = 100) -> tuple[list[dict], str | None]:
        """Fetch all service groups via paginated Prism v3 POST list."""
        all_entities: list[dict] = []
        offset = 0
        while True:
            status, body = self._request(
                "POST",
                "/api/nutanix/v3/service_groups/list",
                {"kind": "service_group", "offset": offset, "length": length},
            )
            if status != 200:
                detail = body.strip() or "No response details"
                err = (
                    f"Request error: {detail}"
                    if status == 0
                    else f"HTTP {status}: {detail}"
                )
                return all_entities, err

            try:
                parsed = json.loads(body)
            except json.JSONDecodeError as exc:
                return all_entities, f"Invalid JSON response: {exc}"

            entities = parsed.get("entities")
            if not isinstance(entities, list) or not entities:
                break
            all_entities.extend(entities)

            total = parsed.get("metadata", {}).get("total_matches")
            offset += len(entities)
            if (isinstance(total, int) and offset >= total) or len(entities) < length:
                break

        return all_entities, None


def format_port_ranges(ranges: list[dict], start_key: str, end_key: str) -> str:
    """Format a list of `{startPort, endPort}` dicts into a compact string."""
    parts: list[str] = []
    for entry in ranges:
        start = entry.get(start_key)
        end = entry.get(end_key)
        if start is None:
            continue
        parts.append(str(start) if end in (None, start) else f"{start}-{end}")
    return ", ".join(parts)


def format_service_summary(group: dict) -> dict[str, str]:
    """Normalize a v4 or v3 service group entry into printable summary fields."""
    if "spec" in group or "status" in group:
        # v3 entity structure
        spec = group.get("spec") or group.get("status") or {}
        resources = spec.get("resources") or {}
        services_raw = resources.get("service_list") or []
        proto_parts: list[str] = []
        for svc in services_raw:
            proto = str(svc.get("protocol", "")).upper()
            if proto == "TCP":
                ports = format_port_ranges(
                    svc.get("tcp_port_range_list") or [], "start_port", "end_port"
                )
                proto_parts.append(f"TCP[{ports}]" if ports else "TCP")
            elif proto == "UDP":
                ports = format_port_ranges(
                    svc.get("udp_port_range_list") or [], "start_port", "end_port"
                )
                proto_parts.append(f"UDP[{ports}]" if ports else "UDP")
            elif proto:
                proto_parts.append(proto)
        return {
            "name": str(spec.get("name", "")),
            "uuid": str(group.get("metadata", {}).get("uuid", "")),
            "system": str(bool(resources.get("is_system_defined", False))),
            "services": "; ".join(proto_parts) or "ANY",
            "description": str(spec.get("description", "") or ""),
        }

    # v4 ServiceGroup structure
    proto_parts = []
    tcp_ports = format_port_ranges(
        group.get("tcpServices") or [], "startPort", "endPort"
    )
    if tcp_ports:
        proto_parts.append(f"TCP[{tcp_ports}]")
    udp_ports = format_port_ranges(
        group.get("udpServices") or [], "startPort", "endPort"
    )
    if udp_ports:
        proto_parts.append(f"UDP[{udp_ports}]")
    icmp_list = group.get("icmpServices") or []
    if icmp_list:
        icmp_parts = [
            f"type={item.get('type')}/code={item.get('code')}"
            if item.get("isAllAllowed") is not True
            else "ALL"
            for item in icmp_list
        ]
        proto_parts.append(f"ICMP[{', '.join(icmp_parts)}]")

    return {
        "name": str(group.get("name", "")),
        "uuid": str(group.get("extId", "")),
        "system": str(bool(group.get("isSystemDefined", False))),
        "services": "; ".join(proto_parts) or "ANY",
        "description": str(group.get("description", "") or ""),
    }


def print_service_groups(groups: list[dict]) -> None:
    """Print a readable list of all fetched service groups."""
    print(f"Found {len(groups)} service group(s):")
    for idx, group in enumerate(groups, start=1):
        info = format_service_summary(group)
        print(
            f"  {idx:>3}. {info['name']} | uuid={info['uuid']} | "
            f"system={info['system']} | services={info['services']}"
        )
        if info["description"]:
            print(f"       desc: {info['description']}")


def _normalize_range_list(
    ranges: list[dict], start_key: str, end_key: str
) -> list[tuple[int, int]]:
    normalized: list[tuple[int, int]] = []
    for entry in ranges:
        start = entry.get(start_key)
        end = entry.get(end_key)
        if start is None:
            continue
        s_int = int(start)
        e_int = int(end) if end is not None else s_int
        normalized.append((min(s_int, e_int), max(s_int, e_int)))
    return sorted(set(normalized))


def normalize_service_group(group: dict) -> dict:
    """Normalize a v4 or v3 service group object into uniform fields and port ranges."""
    if "spec" in group or "status" in group:
        spec = group.get("spec") or group.get("status") or {}
        resources = spec.get("resources") or {}
        tcp_ranges: list[tuple[int, int]] = []
        udp_ranges: list[tuple[int, int]] = []
        icmp_services: list[dict] = []
        for svc in resources.get("service_list") or []:
            proto = str(svc.get("protocol", "")).upper()
            if proto == "TCP":
                tcp_ranges.extend(
                    _normalize_range_list(
                        svc.get("tcp_port_range_list") or [], "start_port", "end_port"
                    )
                )
            elif proto == "UDP":
                udp_ranges.extend(
                    _normalize_range_list(
                        svc.get("udp_port_range_list") or [], "start_port", "end_port"
                    )
                )
            elif proto == "ICMP":
                icmp_services.append(svc)
        return {
            "uuid": str(group.get("metadata", {}).get("uuid", "")),
            "name": str(spec.get("name", "")),
            "system": bool(resources.get("is_system_defined", False)),
            "description": str(spec.get("description", "") or ""),
            "tcp_ranges": sorted(set(tcp_ranges)),
            "udp_ranges": sorted(set(udp_ranges)),
            "icmp_services": icmp_services,
            "raw": group,
        }

    return {
        "uuid": str(group.get("extId", "")),
        "name": str(group.get("name", "")),
        "system": bool(group.get("isSystemDefined", False)),
        "description": str(group.get("description", "") or ""),
        "tcp_ranges": _normalize_range_list(
            group.get("tcpServices") or [], "startPort", "endPort"
        ),
        "udp_ranges": _normalize_range_list(
            group.get("udpServices") or [], "startPort", "endPort"
        ),
        "icmp_services": list(group.get("icmpServices") or []),
        "raw": group,
    }


def _expand_port_ranges(ranges: list[tuple[int, int]]) -> set[int] | None:
    """Expand port ranges into discrete ports (returns None if too large)."""
    ports: set[int] = set()
    for start, end in ranges:
        if end - start > 1024:
            return None
        ports.update(range(start, end + 1))
    return ports


def _ranges_covered_by(
    group_ranges: list[tuple[int, int]],
    requested_ranges: list[tuple[int, int]],
) -> bool:
    """Return True if every port in `group_ranges` falls inside `requested_ranges`."""
    if not group_ranges:
        return False
    for g_start, g_end in group_ranges:
        g_ports = _expand_port_ranges([(g_start, g_end)])
        req_ports = _expand_port_ranges(requested_ranges)
        if g_ports is not None and req_ports is not None:
            if not g_ports.issubset(req_ports):
                return False
        else:
            if not any(r_start <= g_start and g_end <= r_end for r_start, r_end in requested_ranges):
                return False
    return True


def _subtract_ranges(
    requested_ranges: list[tuple[int, int]],
    covered_ranges: list[tuple[int, int]],
) -> list[tuple[int, int]]:
    """Remove `covered_ranges` from `requested_ranges`."""
    req_ports = _expand_port_ranges(requested_ranges)
    cov_ports = _expand_port_ranges(covered_ranges)
    if req_ports is not None and cov_ports is not None:
        remaining = sorted(req_ports - cov_ports)
        if not remaining:
            return []
        merged: list[tuple[int, int]] = []
        start = prev = remaining[0]
        for port in remaining[1:]:
            if port == prev + 1:
                prev = port
            else:
                merged.append((start, prev))
                start = prev = port
        merged.append((start, prev))
        return merged

    cov_set = set(covered_ranges)
    return [r for r in requested_ranges if r not in cov_set]


def match_service_groups_for_ports(
    service_groups: list[dict],
    protocol: str,
    requested_ranges: list[tuple[int, int]],
) -> tuple[list[dict], list[tuple[int, int]]]:
    """Match requested `(start, end)` ports against existing service groups.

    Only selects a service group when all of its defined ports fall within
    `requested_ranges` (and it has no unrelated protocols), preventing unintended
    extra ports from being opened. Returns `(matched_normalized_groups, remaining_ranges)`.
    """
    proto = protocol.upper()
    if proto not in ("TCP", "UDP") or not requested_ranges:
        return [], list(requested_ranges)

    normalized_groups = [
        g if "tcp_ranges" in g and "udp_ranges" in g else normalize_service_group(g)
        for g in service_groups
    ]

    candidates: list[tuple[int, dict, list[tuple[int, int]]]] = []
    for ng in normalized_groups:
        if not ng.get("uuid") or ng.get("icmp_services"):
            continue
        if proto == "TCP" and not ng["udp_ranges"] and ng["tcp_ranges"]:
            g_ranges = ng["tcp_ranges"]
        elif proto == "UDP" and not ng["tcp_ranges"] and ng["udp_ranges"]:
            g_ranges = ng["udp_ranges"]
        else:
            continue

        if _ranges_covered_by(g_ranges, requested_ranges):
            port_count = sum(end - start + 1 for start, end in g_ranges)
            candidates.append((port_count, ng, g_ranges))

    # Prefer service groups that cover more requested ports (exact/largest match first).
    candidates.sort(key=lambda item: (-item[0], not item[1]["system"], item[1]["name"]))

    matched: list[dict] = []
    remaining = sorted(set(requested_ranges))
    for _, ng, g_ranges in candidates:
        if not remaining:
            break
        if _ranges_covered_by(g_ranges, remaining):
            matched.append(ng)
            remaining = _subtract_ranges(remaining, g_ranges)

    return matched, remaining


def fetch_all_service_groups(
    host: str,
    username: str,
    password: str,
    port: int = DEFAULT_PC_PORT,
    api_version: str = "auto",
    microseg_api_version: str = DEFAULT_MICROSEG_API_VERSION,
    odata_filter: str = "",
    verify_ssl: bool = False,
) -> tuple[list[dict], str, str | None]:
    """Fetch all service groups and store them in `SERVICE_GROUPS_DATA` & `SERVICE_GROUP_INDEX`."""
    global SERVICE_GROUPS_DATA, SERVICE_GROUP_INDEX

    client = NutanixServiceGroupClient(
        host=host,
        username=username,
        password=password,
        port=port,
        microseg_api_version=microseg_api_version,
        verify_ssl=verify_ssl,
    )

    used_api = api_version
    if api_version == "v3":
        groups, err = client.list_service_groups_v3()
        used_api = "v3"
    else:
        groups, err = client.list_service_groups_v4(odata_filter=odata_filter)
        if err and api_version == "auto" and ("HTTP 404" in err or "HTTP 405" in err):
            print(
                "[INFO] Flow v4 service-groups endpoint unavailable; falling back to v3.",
                file=sys.stderr,
            )
            groups, err = client.list_service_groups_v3()
            used_api = "v3"
        else:
            used_api = f"v4 ({client.microseg_api_version})"

    if not err:
        SERVICE_GROUPS_DATA = list(groups)
        SERVICE_GROUP_INDEX = {
            ng["uuid"]: ng
            for ng in (normalize_service_group(g) for g in groups)
            if ng["uuid"]
        }

    return groups, used_api, err


def parse_args(argv: Iterable[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Get all Nutanix Flow Network Security Service Groups from Prism Central."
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
        choices=("auto", "v4", "v3"),
        default="auto",
        help="API family to query (default: auto, tries v4 then falls back to v3)",
    )
    parser.add_argument(
        "--microseg-api-version",
        default=DEFAULT_MICROSEG_API_VERSION,
        help=f"Flow Microseg v4 version path (default: {DEFAULT_MICROSEG_API_VERSION})",
    )
    parser.add_argument(
        "--filter",
        default="",
        help="Optional OData $filter for v4 API (e.g. \"name eq 'HTTP'\")",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT_FILE,
        help=f"Save full JSON output to file (default: {DEFAULT_OUTPUT_FILE.name})",
    )
    parser.add_argument(
        "--no-save",
        action="store_true",
        help="Do not write JSON output file",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print raw JSON to stdout instead of formatted summary",
    )
    parser.add_argument(
        "--verify-ssl",
        action="store_true",
        help="Verify TLS certificates (disabled by default for self-signed PC certs)",
    )
    return parser.parse_args(list(argv) if argv is not None else None)


def main(argv: Iterable[str] | None = None) -> int:
    args = parse_args(argv)

    pc_host = args.pc_host.strip() or input("Prism Central IP/FQDN: ").strip()
    username = args.username.strip() or input("Prism Central Username: ").strip()
    password = args.password or getpass.getpass("Prism Central Password: ")

    if not pc_host or not username or not password:
        print("Prism Central host, username, and password are required.", file=sys.stderr)
        return 1

    groups, used_api, err = fetch_all_service_groups(
        host=pc_host,
        username=username,
        password=password,
        port=args.pc_port,
        api_version=args.api_version,
        microseg_api_version=args.microseg_api_version,
        odata_filter=args.filter,
        verify_ssl=args.verify_ssl,
    )

    if err:
        print(f"[ERROR] Failed to fetch service groups ({used_api}): {err}", file=sys.stderr)
        return 1

    if not args.no_save:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        payload = {"api_version": used_api, "count": len(groups), "service_groups": groups}
        args.output.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        if not args.json:
            print(f"Saved {len(groups)} service group(s) to '{args.output}'.")

    if args.json:
        print(json.dumps(groups, indent=2))
    else:
        print_service_groups(groups)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
