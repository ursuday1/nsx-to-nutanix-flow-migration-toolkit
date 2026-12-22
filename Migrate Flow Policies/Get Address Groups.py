#!/usr/bin/env python3
"""Fetch all Nutanix Flow Network Security Address Groups from Prism Central.

Supports Nutanix Flow Microsegmentation v4 APIs (`v4.2`, `v4.1`, `v4.0`, etc. via
auto-detection) with pagination, and falls back to the v3 `address_groups/list`
API when needed. Stores fetched Address Groups in module variables (`ADDRESS_GROUPS_DATA`,
`ADDRESS_GROUP_INDEX`) and can export them to `address_groups.json`.
"""

from __future__ import annotations

import argparse
import base64
import getpass
import ipaddress
import json
import os
import re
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
DEFAULT_OUTPUT_FILE = Path(__file__).resolve().parent / "address_groups.json"
MAX_ADDRESS_GROUP_NAME_LEN = 64
V4_R2_RESERVED = {"$fv": "v4.r2"}

# Module-level variables holding the fetched Address Groups payload and range index
# for direct import/integration by other scripts.
ADDRESS_GROUPS_DATA: list[dict] = []
ADDRESS_GROUP_INDEX: dict[tuple[tuple[str, str], ...], str] = {}


IP_RANGE_PATTERN = re.compile(
    r"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s*-\s*(\d{1,3}(?:\.\d{1,3}){3})\s*$"
)


def try_parse_ipv4_range(source: str) -> tuple[str, str] | None:
    """Return `(start_ip, end_ip)` if `source` is an IPv4 address, CIDR, or range."""
    candidate = source.strip()
    range_match = IP_RANGE_PATTERN.fullmatch(candidate)
    if range_match:
        try:
            start_ip = ipaddress.IPv4Address(range_match.group(1))
            end_ip = ipaddress.IPv4Address(range_match.group(2))
            if start_ip <= end_ip:
                return str(start_ip), str(end_ip)
            return str(end_ip), str(start_ip)
        except ValueError:
            return None
    unsanitized_cidr = re.sub(r"_(\d{1,2})$", r"/\1", candidate)
    try:
        network = ipaddress.ip_network(unsanitized_cidr, strict=False)
        if network.version == 4:
            return str(network.network_address), str(network.broadcast_address)
    except ValueError:
        return None
    return None


def _sanitize_name(name: str) -> str:
    cleaned = name.strip().replace("&", " and ").replace("/", "_")
    cleaned = re.sub(r"[^A-Za-z0-9_.\- ]+", "_", cleaned)
    cleaned = re.sub(r"\s+", "_", cleaned).strip("_")
    if len(cleaned) > MAX_ADDRESS_GROUP_NAME_LEN:
        cleaned = cleaned[:MAX_ADDRESS_GROUP_NAME_LEN].rstrip("_")
    return cleaned or "address_group"


def _sanitize_description(text: str) -> str:
    cleaned = text.replace("&", " and ").replace("/", "_")
    cleaned = re.sub(r"[^a-zA-Z0-9 _:.()-]", " ", cleaned)
    return re.sub(r"\s+", " ", cleaned).strip()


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
        "name": _sanitize_name(name),
        "description": _sanitize_description(description),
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


def extract_address_group_ranges(
    ag: dict,
) -> tuple[tuple[str, str], ...] | None:
    """Normalize a v4 or v3 AddressGroup into canonical sorted `(start, end)` IPv4 tuples."""
    ranges: list[tuple[str, str]] = []

    if "spec" in ag or "status" in ag:
        spec = ag.get("spec") or ag.get("status") or {}
        resources = spec.get("resources") or {}
        for block in resources.get("ip_address_block_list") or []:
            ip_val = (block.get("ip") or {}).get("value") or block.get("ip")
            prefix = block.get("prefix_length", 32)
            if ip_val:
                parsed = try_parse_ipv4_range(f"{ip_val}/{prefix}")
                if parsed:
                    ranges.append(parsed)
    else:
        for r in ag.get("ipRanges") or []:
            start_ip = r.get("startIp")
            end_ip = r.get("endIp") or start_ip
            if start_ip and end_ip:
                try:
                    ipaddress.IPv4Address(str(start_ip))
                    ipaddress.IPv4Address(str(end_ip))
                    ranges.append((str(start_ip), str(end_ip)))
                except ValueError:
                    return None
        for addr in ag.get("ipv4Addresses") or []:
            val = addr.get("value")
            prefix = addr.get("prefixLength", 32)
            if val is not None:
                parsed = try_parse_ipv4_range(f"{val}/{prefix}")
                if parsed:
                    ranges.append(parsed)

    if not ranges:
        return None
    return tuple(
        sorted(
            set(ranges),
            key=lambda r: (ipaddress.IPv4Address(r[0]), ipaddress.IPv4Address(r[1])),
        )
    )


def normalize_address_group(ag: dict) -> dict:
    """Normalize a v4 or v3 AddressGroup object into uniform fields."""
    canonical = extract_address_group_ranges(ag) or ()
    if "spec" in ag or "status" in ag:
        spec = ag.get("spec") or ag.get("status") or {}
        return {
            "uuid": str(ag.get("metadata", {}).get("uuid", "")),
            "name": str(spec.get("name", "")),
            "description": str(spec.get("description", "") or ""),
            "ip_ranges": canonical,
            "raw": ag,
        }
    return {
        "uuid": str(ag.get("extId", "")),
        "name": str(ag.get("name", "")),
        "description": str(ag.get("description", "") or ""),
        "ip_ranges": canonical,
        "raw": ag,
    }


class NutanixAddressGroupClient:
    """Minimal Nutanix Prism Central REST client for Flow Address Groups."""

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
        """Probe Flow v4 Address Groups API versions and return the first working one."""
        candidates = list(
            dict.fromkeys([self.microseg_api_version, *MICROSEG_API_CANDIDATES])
        )
        last_status, last_body = 0, ""
        for ver in candidates:
            status, body = self._request(
                "GET", f"/api/microseg/{ver}/config/address-groups?$limit=1"
            )
            last_status, last_body = status, body
            if status == 200:
                self.microseg_api_version = ver
                return ver, status, body
            if status in (0, 401, 403):
                return None, status, body
        return None, last_status, last_body

    def list_address_groups_v4(
        self,
        odata_filter: str = "",
        limit: int = 100,
    ) -> tuple[list[dict], str | None]:
        """Fetch all address groups via paginated Prism v4 GET."""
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
                "GET", f"/api/microseg/{ver}/config/address-groups?{query}"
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

    def list_address_groups_v3(self, length: int = 100) -> tuple[list[dict], str | None]:
        """Fetch all address groups via paginated Prism v3 POST list."""
        all_entities: list[dict] = []
        offset = 0
        while True:
            status, body = self._request(
                "POST",
                "/api/nutanix/v3/address_groups/list",
                {"kind": "address_group", "offset": offset, "length": length},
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


def fetch_all_address_groups(
    host: str,
    username: str,
    password: str,
    port: int = DEFAULT_PC_PORT,
    api_version: str = "auto",
    microseg_api_version: str = DEFAULT_MICROSEG_API_VERSION,
    odata_filter: str = "",
    verify_ssl: bool = False,
) -> tuple[list[dict], str, str | None]:
    """Fetch all address groups and store them in `ADDRESS_GROUPS_DATA` & `ADDRESS_GROUP_INDEX`."""
    global ADDRESS_GROUPS_DATA, ADDRESS_GROUP_INDEX

    client = NutanixAddressGroupClient(
        host=host,
        username=username,
        password=password,
        port=port,
        microseg_api_version=microseg_api_version,
        verify_ssl=verify_ssl,
    )

    used_api = api_version
    if api_version == "v3":
        groups, err = client.list_address_groups_v3()
        used_api = "v3"
    else:
        groups, err = client.list_address_groups_v4(odata_filter=odata_filter)
        if err and api_version == "auto" and ("HTTP 404" in err or "HTTP 405" in err):
            print(
                "[INFO] Flow v4 address-groups endpoint unavailable; falling back to v3.",
                file=sys.stderr,
            )
            groups, err = client.list_address_groups_v3()
            used_api = "v3"
        else:
            used_api = f"v4 ({client.microseg_api_version})"

    if not err:
        ADDRESS_GROUPS_DATA = list(groups)
        ADDRESS_GROUP_INDEX = {}
        for g in groups:
            ng = normalize_address_group(g)
            if ng["uuid"] and ng["ip_ranges"]:
                ADDRESS_GROUP_INDEX[ng["ip_ranges"]] = ng["uuid"]

    return groups, used_api, err


def format_address_summary(group: dict) -> dict[str, str]:
    """Normalize a v4 or v3 address group entry into printable summary fields."""
    ng = normalize_address_group(group)
    ranges_str = ", ".join(
        s if s == e else f"{s}-{e}" for s, e in ng["ip_ranges"]
    )
    return {
        "name": ng["name"],
        "uuid": ng["uuid"],
        "ranges": ranges_str or "(none)",
        "description": ng["description"],
    }


def print_address_groups(groups: list[dict]) -> None:
    """Print a readable list of all fetched address groups."""
    print(f"Found {len(groups)} address group(s):")
    for idx, group in enumerate(groups, start=1):
        info = format_address_summary(group)
        print(
            f"  {idx:>3}. {info['name']} | uuid={info['uuid']} | ranges={info['ranges']}"
        )
        if info["description"]:
            print(f"       desc: {info['description']}")


def parse_args(argv: Iterable[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Get all Nutanix Flow Network Security Address Groups from Prism Central."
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
        help="Optional OData $filter for v4 API (e.g. \"name eq 'test'\")",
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

    groups, used_api, err = fetch_all_address_groups(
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
        print(f"[ERROR] Failed to fetch address groups ({used_api}): {err}", file=sys.stderr)
        return 1

    if not args.no_save:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        payload = {"api_version": used_api, "count": len(groups), "address_groups": groups}
        args.output.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        if not args.json:
            print(f"Saved {len(groups)} address group(s) to '{args.output}'.")

    if args.json:
        print(json.dumps(groups, indent=2))
    else:
        print_address_groups(groups)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
