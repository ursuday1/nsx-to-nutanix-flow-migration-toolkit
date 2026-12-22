#!/usr/bin/env python3
"""Tag VMs on named Nutanix subnet(s) with a default category if they lack a Flow policy.

Resolves the configured subnet name(s) in `TARGET_SUBNET_NAMES` (or `--subnet`)
via Nutanix Networking v4 / v3 APIs, finds all VMs attached to those subnets,
inspects all Nutanix Flow Network Security Policies to determine which
categories are secured by a policy, and tags any VM on those subnets that either:
  1. Has no categories assigned at all, or
  2. Only has categories that are not referenced as a secured entity in any
     Flow Security Policy

with the configured default category (`DEFAULT_CATEGORY_KEY` /
`DEFAULT_CATEGORY_VALUE`).

Usage (Automated / Non-Interactive):
  Pass `--yes` (or `-y`) to skip the post-scan confirmation prompt, and pass
  Prism Central IP and credentials at runtime via CLI flags or env vars:

    python3 tag_unprotected_subnet_vms.py \\
      --pc-host <PC_IP_OR_FQDN> \\
      --username <PC_USER> \\
      --password <PC_PASSWORD> \\
      --yes

  Or using environment variables (`NUTANIX_PC_HOST`, `NUTANIX_USERNAME`,
  `NUTANIX_PASSWORD`):

    python3 tag_unprotected_subnet_vms.py --yes

  Add `--dry-run` to preview without creating categories or modifying VMs.
"""

from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass, field
import getpass
import ipaddress
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Iterable

# Subnet & Category Values to be placed here or passed as arguments.

TARGET_SUBNET_NAMES: list[str] = ["NTNX-NEW"]#, "VLAN124-App"]
DEFAULT_CATEGORY_KEY = "Test-VMs"
DEFAULT_CATEGORY_VALUE = "Default"
DEFAULT_CATEGORY_DESCRIPTION = (
    "Default category assigned to subnet VMs with no Flow security policy"
)
CREATE_DEFAULT_CATEGORY_IF_MISSING = True

DEFAULT_PC_PORT = 9440
DEFAULT_PRISM_API_VERSION = "v4.2"
DEFAULT_VMM_API_VERSION = "v4.2"
DEFAULT_NETWORKING_API_VERSION = "v4.2"
DEFAULT_MICROSEG_API_VERSION = "v4.2"
API_VERSION_CANDIDATES = ("v4.2", "v4.1", "v4.0", "v4.0.b1", "v4.0.a2")


@dataclass(frozen=True)
class SubnetRecord:
    """Normalized Nutanix Subnet entry."""

    ext_id: str
    name: str


@dataclass
class VmRecord:
    """Normalized Nutanix VM with attached subnet UUIDs, IPs, and categories."""

    ext_id: str
    name: str
    subnet_uuids: list[str] = field(default_factory=list)
    ips: list[str] = field(default_factory=list)
    existing_cat_uuids: set[str] = field(default_factory=set)
    existing_cat_pairs: set[tuple[str, str]] = field(default_factory=set)


@dataclass(frozen=True)
class VmTagTarget:
    """A subnet VM selected to receive the default category."""

    vm: VmRecord
    matched_subnets: list[str]
    reason: str


@dataclass(frozen=True)
class TagFailure:
    """Details of a VM that failed to be tagged."""

    vm_name: str
    vm_uuid: str
    reason: str


def format_error_reason(status: int, body: str) -> str:
    """Format an HTTP status or transport error into a concise reason string."""
    detail = body.strip() or "No response details"
    if status == 0:
        return f"Request error: {detail}"
    return f"HTTP {status}: {detail}"


def _v4_has_more_pages(
    parsed: dict, page_count: int, fetched_total: int, limit: int
) -> bool:
    """Return True if another v4 `$page` should be requested."""
    total = (parsed.get("metadata") or {}).get("totalAvailableResults")
    if isinstance(total, int):
        return fetched_total < total
    return page_count >= limit


def _v3_has_more_pages(
    parsed: dict, page_count: int, offset: int, length: int
) -> bool:
    """Return True if another v3 `offset` should be requested."""
    total = (parsed.get("metadata") or {}).get("total_matches")
    if isinstance(total, int):
        return offset < total
    return page_count >= length


def normalize_ip(value: str) -> str | None:
    """Return canonical IP string if `value` is a valid IPv4/IPv6 address."""
    candidate = value.strip()
    if not candidate:
        return None
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return None


def split_target_entries(raw_entries: Iterable[str]) -> list[str]:
    """Split target subnet entries (supporting comma-separated strings)."""
    items: list[str] = []
    for raw in raw_entries:
        for part in str(raw).split(","):
            cleaned = part.strip()
            if cleaned and cleaned not in items:
                items.append(cleaned)
    return items


def try_parse_cidr(value: str) -> ipaddress._BaseNetwork | None:
    """Return an IP network if `value` is an explicit CIDR (e.g. `172.31.124.0/24`)."""
    candidate = value.strip()
    if "/" not in candidate:
        return None
    try:
        return ipaddress.ip_network(candidate, strict=False)
    except ValueError:
        return None


def extract_vm_v4(vm: dict) -> VmRecord:
    """Normalize a Nutanix v4 VMM AHV VM payload."""
    ext_id = str(vm.get("extId", "")).strip()
    name = str(vm.get("name", "")).strip()

    subnet_uuids: list[str] = []
    seen_subnets: set[str] = set()
    ips: list[str] = []
    seen_ips: set[str] = set()

    def _add_subnet(raw_uuid: object) -> None:
        if not raw_uuid:
            return
        sid = str(raw_uuid).strip()
        if sid and sid not in seen_subnets:
            seen_subnets.add(sid)
            subnet_uuids.append(sid)

    def _add_ip(raw_ip: object) -> None:
        if not raw_ip:
            return
        ip_str = normalize_ip(str(raw_ip))
        if ip_str and ip_str not in seen_ips:
            seen_ips.add(ip_str)
            ips.append(ip_str)

    for nic in vm.get("nics") or []:
        if not isinstance(nic, dict):
            continue
        net_info = nic.get("networkInfo") or nic.get("nicNetworkInfo") or {}
        if not isinstance(net_info, dict):
            continue

        subnet_obj = net_info.get("subnet") or {}
        if isinstance(subnet_obj, dict):
            _add_subnet(subnet_obj.get("extId"))

        for info_key in ("ipv4Info", "ipv6Info"):
            ip_info = net_info.get(info_key) or {}
            if isinstance(ip_info, dict):
                for learned in ip_info.get("learnedIpAddresses") or []:
                    if isinstance(learned, dict):
                        _add_ip(learned.get("value"))
                    else:
                        _add_ip(learned)

        for cfg_key in ("ipv4Config", "ipv6Config"):
            ip_cfg = net_info.get(cfg_key) or {}
            if isinstance(ip_cfg, dict):
                ip_obj = ip_cfg.get("ipAddress")
                if isinstance(ip_obj, dict):
                    _add_ip(ip_obj.get("value"))
                elif ip_obj:
                    _add_ip(ip_obj)
                for sec_key in ("secondaryIpAddressList", "secondary_ip_address_list"):
                    for sec in ip_cfg.get(sec_key) or []:
                        if isinstance(sec, dict):
                            _add_ip(sec.get("value"))
                        else:
                            _add_ip(sec)

    existing_cat_uuids: set[str] = set()
    for cat in vm.get("categories") or []:
        if isinstance(cat, dict) and cat.get("extId"):
            existing_cat_uuids.add(str(cat["extId"]).strip())
        elif isinstance(cat, str) and cat.strip():
            existing_cat_uuids.add(cat.strip())

    return VmRecord(
        ext_id=ext_id,
        name=name,
        subnet_uuids=subnet_uuids,
        ips=ips,
        existing_cat_uuids=existing_cat_uuids,
    )


def extract_vm_v3(vm: dict) -> VmRecord:
    """Normalize a Nutanix v3 VM payload."""
    metadata = vm.get("metadata") or {}
    spec = vm.get("spec") or {}
    status = vm.get("status") or {}

    ext_id = str(metadata.get("uuid", "")).strip()
    name = str(spec.get("name") or status.get("name") or "").strip()

    subnet_uuids: list[str] = []
    seen_subnets: set[str] = set()
    ips: list[str] = []
    seen_ips: set[str] = set()

    def _add_subnet(raw_uuid: object) -> None:
        if not raw_uuid:
            return
        sid = str(raw_uuid).strip()
        if sid and sid not in seen_subnets:
            seen_subnets.add(sid)
            subnet_uuids.append(sid)

    def _add_ip(raw_ip: object) -> None:
        if not raw_ip:
            return
        ip_str = normalize_ip(str(raw_ip))
        if ip_str and ip_str not in seen_ips:
            seen_ips.add(ip_str)
            ips.append(ip_str)

    for block in (status, spec):
        resources = block.get("resources") or {}
        for nic in resources.get("nic_list") or []:
            if not isinstance(nic, dict):
                continue
            subnet_ref = nic.get("subnet_reference") or {}
            if isinstance(subnet_ref, dict):
                _add_subnet(subnet_ref.get("uuid"))
            for ep in nic.get("ip_endpoint_list") or []:
                if isinstance(ep, dict):
                    _add_ip(ep.get("ip"))

    existing_pairs: set[tuple[str, str]] = set()
    cat_map = metadata.get("categories_mapping") or {}
    if isinstance(cat_map, dict):
        for key, vals in cat_map.items():
            if isinstance(vals, list):
                for val in vals:
                    existing_pairs.add((str(key), str(val)))
            elif vals is not None:
                existing_pairs.add((str(key), str(vals)))
    cats = metadata.get("categories") or {}
    if isinstance(cats, dict):
        for key, val in cats.items():
            if val is not None:
                existing_pairs.add((str(key), str(val)))

    return VmRecord(
        ext_id=ext_id,
        name=name,
        subnet_uuids=subnet_uuids,
        ips=ips,
        existing_cat_pairs=existing_pairs,
    )


def extract_protected_categories_v4(
    policies: list[dict],
    ignore_saved: bool = False,
) -> set[str]:
    """Collect all category extId UUIDs secured by Flow v4 Network Security Policies."""
    protected_uuids: set[str] = set()
    for policy in policies:
        if not isinstance(policy, dict):
            continue
        state = str(policy.get("state", "")).strip().upper()
        if ignore_saved and state == "SAVE":
            continue

        def _collect_from_mapping(mapping: object) -> None:
            if not isinstance(mapping, dict):
                return
            for field_name in (
                "securedGroupCategoryReferences",
                "firstIsolationGroup",
                "secondIsolationGroup",
                "categoryReferences",
            ):
                refs = mapping.get(field_name) or []
                if isinstance(refs, list):
                    for ref in refs:
                        if isinstance(ref, str) and ref.strip():
                            protected_uuids.add(ref.strip())
                        elif isinstance(ref, dict) and ref.get("extId"):
                            protected_uuids.add(str(ref["extId"]).strip())

        _collect_from_mapping(policy)
        for rule in policy.get("rules") or []:
            if not isinstance(rule, dict):
                continue
            _collect_from_mapping(rule)
            _collect_from_mapping(rule.get("spec"))
    return protected_uuids


def extract_protected_categories_v3(
    policies: list[dict],
) -> set[tuple[str, str]]:
    """Collect `(key, value)` category pairs secured by Nutanix v3 network security rules."""
    protected_pairs: set[tuple[str, str]] = set()

    def _collect_filter_params(filter_obj: object) -> None:
        if not isinstance(filter_obj, dict):
            return
        params = filter_obj.get("params") or {}
        if not isinstance(params, dict):
            return
        for key, vals in params.items():
            if isinstance(vals, list):
                for val in vals:
                    protected_pairs.add((str(key), str(val)))
            elif vals is not None:
                protected_pairs.add((str(key), str(vals)))

    for policy in policies:
        if not isinstance(policy, dict):
            continue
        spec = policy.get("spec") or policy.get("status") or {}
        resources = spec.get("resources") or {}
        app_rule = resources.get("app_rule") or {}
        _collect_filter_params((app_rule.get("target_group") or {}).get("filter"))
        iso_rule = resources.get("isolation_rule") or {}
        _collect_filter_params(iso_rule.get("first_entity_filter"))
        _collect_filter_params(iso_rule.get("second_entity_filter"))
        quarantine_rule = resources.get("quarantine_rule") or {}
        _collect_filter_params((quarantine_rule.get("target_group") or {}).get("filter"))

    return protected_pairs


class NutanixSubnetTaggerClient:
    """Prism Central REST client for subnets, policies, categories, and VM tagging."""

    def __init__(
        self,
        host: str,
        username: str,
        password: str,
        port: int = DEFAULT_PC_PORT,
        prism_api_version: str = DEFAULT_PRISM_API_VERSION,
        vmm_api_version: str = DEFAULT_VMM_API_VERSION,
        networking_api_version: str = DEFAULT_NETWORKING_API_VERSION,
        microseg_api_version: str = DEFAULT_MICROSEG_API_VERSION,
        verify_ssl: bool = False,
        timeout: int = 60,
        max_retries: int = 3,
    ) -> None:
        self.base_url = f"https://{host}:{port}"
        self.prism_api_version = prism_api_version
        self.vmm_api_version = vmm_api_version
        self.networking_api_version = networking_api_version
        self.microseg_api_version = microseg_api_version
        self.timeout = timeout
        self.max_retries = max_retries
        self._detected_prism_version: str | None = None
        self._prism_probe_done = False
        self._detected_vmm_version: str | None = None
        self._vmm_probe_done = False
        self._detected_networking_version: str | None = None
        self._networking_probe_done = False
        self._detected_microseg_version: str | None = None
        self._microseg_probe_done = False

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
        self,
        method: str,
        path: str,
        payload: dict | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> tuple[int, str, dict[str, str]]:
        url = f"{self.base_url}{path}"
        headers = dict(self.headers)
        if extra_headers:
            headers.update(extra_headers)
        if method in ("POST", "PUT", "DELETE") and "NTNX-Request-Id" not in headers:
            headers["NTNX-Request-Id"] = str(uuid.uuid4())
        data = json.dumps(payload).encode("utf-8") if payload is not None else None

        last_status = 0
        last_body = ""
        last_headers: dict[str, str] = {}
        for attempt in range(1, max(1, self.max_retries) + 1):
            req = urllib.request.Request(url, data=data, headers=headers, method=method)
            try:
                with urllib.request.urlopen(
                    req, timeout=self.timeout, context=self.ssl_context
                ) as resp:
                    body = resp.read().decode("utf-8", errors="replace")
                    resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                    return resp.status, body, resp_headers
            except urllib.error.HTTPError as exc:
                last_status = exc.code
                last_body = exc.read().decode("utf-8", errors="replace")
                last_headers = (
                    {k.lower(): v for k, v in exc.headers.items()}
                    if exc.headers
                    else {}
                )
                if exc.code not in (429, 502, 503, 504) or attempt >= self.max_retries:
                    return last_status, last_body, last_headers
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                last_status = 0
                last_body = str(exc)
                last_headers = {}
                if attempt >= self.max_retries:
                    return last_status, last_body, last_headers

            time.sleep(1.5 * attempt)

        return last_status, last_body, last_headers

    def _detect_version(
        self,
        probe_template: str,
        preferred: str,
        done_attr: str,
        cached_attr: str,
        target_attr: str,
    ) -> tuple[str | None, int, str]:
        if getattr(self, done_attr):
            ver = getattr(self, cached_attr)
            return ver, 200 if ver else 0, ""
        setattr(self, done_attr, True)

        candidates = list(dict.fromkeys([preferred, *API_VERSION_CANDIDATES]))
        last_status, last_body = 0, ""
        for ver in candidates:
            status, body, _ = self._request("GET", probe_template.format(ver=ver))
            last_status, last_body = status, body
            if status == 200:
                setattr(self, target_attr, ver)
                setattr(self, cached_attr, ver)
                return ver, status, body
            if status in (0, 401, 403):
                return None, status, body
        return None, last_status, last_body

    def detect_prism_version(self) -> tuple[str | None, int, str]:
        return self._detect_version(
            "/api/prism/{ver}/config/categories?$limit=1",
            self.prism_api_version,
            "_prism_probe_done",
            "_detected_prism_version",
            "prism_api_version",
        )

    def detect_vmm_version(self) -> tuple[str | None, int, str]:
        return self._detect_version(
            "/api/vmm/{ver}/ahv/config/vms?$limit=1",
            self.vmm_api_version,
            "_vmm_probe_done",
            "_detected_vmm_version",
            "vmm_api_version",
        )

    def detect_networking_version(self) -> tuple[str | None, int, str]:
        return self._detect_version(
            "/api/networking/{ver}/config/subnets?$limit=1",
            self.networking_api_version,
            "_networking_probe_done",
            "_detected_networking_version",
            "networking_api_version",
        )

    def detect_microseg_version(self) -> tuple[str | None, int, str]:
        return self._detect_version(
            "/api/microseg/{ver}/config/policies?$limit=1",
            self.microseg_api_version,
            "_microseg_probe_done",
            "_detected_microseg_version",
            "microseg_api_version",
        )

    def list_subnets_v4(self, limit: int = 100) -> tuple[list[SubnetRecord], str | None]:
        """Fetch all subnets via paginated Networking v4 GET."""
        ver, probe_status, probe_body = self.detect_networking_version()
        if not ver:
            return [], format_error_reason(probe_status, probe_body)

        subnets: list[SubnetRecord] = []
        page = 0
        raw_count = 0
        while True:
            query = urllib.parse.urlencode(
                {"$page": page, "$limit": limit},
                quote_via=urllib.parse.quote,
            )
            status, body, _ = self._request(
                "GET", f"/api/networking/{ver}/config/subnets?{query}"
            )
            if status != 200:
                return subnets, format_error_reason(status, body)
            try:
                parsed = json.loads(body)
            except json.JSONDecodeError as exc:
                return subnets, f"Invalid JSON response: {exc}"

            data = parsed.get("data")
            if not isinstance(data, list) or not data:
                break
            raw_count += len(data)
            for item in data:
                if not isinstance(item, dict):
                    continue
                ext_id = str(item.get("extId", "")).strip()
                name = str(item.get("name", "")).strip()
                if ext_id and name:
                    subnets.append(SubnetRecord(ext_id=ext_id, name=name))
            if not _v4_has_more_pages(parsed, len(data), raw_count, limit):
                break
            page += 1

        return subnets, None

    def list_subnets_v3(self, length: int = 100) -> tuple[list[SubnetRecord], str | None]:
        """Fetch all subnets via paginated Prism v3 POST list."""
        subnets: list[SubnetRecord] = []
        offset = 0
        while True:
            status, body, _ = self._request(
                "POST",
                "/api/nutanix/v3/subnets/list",
                {"kind": "subnet", "offset": offset, "length": length},
            )
            if status != 200:
                return subnets, format_error_reason(status, body)
            try:
                parsed = json.loads(body)
            except json.JSONDecodeError as exc:
                return subnets, f"Invalid JSON response: {exc}"

            entities = parsed.get("entities")
            if not isinstance(entities, list) or not entities:
                break
            for item in entities:
                if not isinstance(item, dict):
                    continue
                ext_id = str((item.get("metadata") or {}).get("uuid", "")).strip()
                name = str(
                    (item.get("spec") or {}).get("name")
                    or (item.get("status") or {}).get("name")
                    or ""
                ).strip()
                if ext_id and name:
                    subnets.append(SubnetRecord(ext_id=ext_id, name=name))
            offset += len(entities)
            if not _v3_has_more_pages(parsed, len(entities), offset, length):
                break

        return subnets, None

    def list_vms_v4(self, limit: int = 100) -> tuple[list[VmRecord], str | None]:
        """Fetch all AHV VMs via paginated VMM v4 GET."""
        ver, probe_status, probe_body = self.detect_vmm_version()
        if not ver:
            return [], format_error_reason(probe_status, probe_body)

        vms: list[VmRecord] = []
        page = 0
        raw_count = 0
        while True:
            query = urllib.parse.urlencode(
                {"$page": page, "$limit": limit},
                quote_via=urllib.parse.quote,
            )
            status, body, _ = self._request(
                "GET", f"/api/vmm/{ver}/ahv/config/vms?{query}"
            )
            if status != 200:
                return vms, format_error_reason(status, body)
            try:
                parsed = json.loads(body)
            except json.JSONDecodeError as exc:
                return vms, f"Invalid JSON response: {exc}"

            data = parsed.get("data")
            if not isinstance(data, list) or not data:
                break
            raw_count += len(data)
            for item in data:
                if isinstance(item, dict):
                    rec = extract_vm_v4(item)
                    if rec.ext_id:
                        vms.append(rec)
            if not _v4_has_more_pages(parsed, len(data), raw_count, limit):
                break
            page += 1

        return vms, None

    def get_vm_v4(self, vm_ext_id: str) -> tuple[VmRecord | None, str | None]:
        """Fetch a single AHV VM detail record via VMM v4 GET."""
        ver, probe_status, probe_body = self.detect_vmm_version()
        if not ver:
            return None, format_error_reason(probe_status, probe_body)
        encoded_id = urllib.parse.quote(vm_ext_id, safe="")
        status, body, _ = self._request(
            "GET", f"/api/vmm/{ver}/ahv/config/vms/{encoded_id}"
        )
        if status != 200:
            return None, format_error_reason(status, body)
        try:
            data = json.loads(body).get("data")
        except json.JSONDecodeError as exc:
            return None, f"Invalid JSON response: {exc}"
        if isinstance(data, dict):
            return extract_vm_v4(data), None
        return None, "VM detail response missing 'data' object"

    def list_vms_v3(self, length: int = 100) -> tuple[list[VmRecord], str | None]:
        """Fetch all VMs via paginated Prism v3 POST list."""
        vms: list[VmRecord] = []
        offset = 0
        while True:
            status, body, _ = self._request(
                "POST",
                "/api/nutanix/v3/vms/list",
                {"kind": "vm", "offset": offset, "length": length},
            )
            if status != 200:
                return vms, format_error_reason(status, body)
            try:
                parsed = json.loads(body)
            except json.JSONDecodeError as exc:
                return vms, f"Invalid JSON response: {exc}"

            entities = parsed.get("entities")
            if not isinstance(entities, list) or not entities:
                break
            for item in entities:
                if isinstance(item, dict):
                    rec = extract_vm_v3(item)
                    if rec.ext_id:
                        vms.append(rec)
            offset += len(entities)
            if not _v3_has_more_pages(parsed, len(entities), offset, length):
                break

        return vms, None

    def _fetch_policy_rules_v4(
        self, ver: str, policy_ext_id: str, limit: int = 100
    ) -> tuple[list[dict], str | None]:
        """Fetch rules for one v4 Flow policy via `/policies/{extId}/rules` or detail GET."""
        encoded_id = urllib.parse.quote(policy_ext_id, safe="")
        rules: list[dict] = []
        page = 0
        use_detail_fallback = False

        while True:
            query = urllib.parse.urlencode(
                {"$page": page, "$limit": limit},
                quote_via=urllib.parse.quote,
            )
            status, body, _ = self._request(
                "GET", f"/api/microseg/{ver}/config/policies/{encoded_id}/rules?{query}"
            )
            if status in (404, 405, 501):
                use_detail_fallback = True
                break
            if status != 200:
                return rules, format_error_reason(status, body)
            try:
                parsed = json.loads(body)
            except json.JSONDecodeError as exc:
                return rules, f"Invalid JSON response: {exc}"

            data = parsed.get("data")
            if not isinstance(data, list) or not data:
                break
            rules.extend(item for item in data if isinstance(item, dict))
            if not _v4_has_more_pages(parsed, len(data), len(rules), limit):
                break
            page += 1

        if use_detail_fallback or not rules:
            d_status, d_body, _ = self._request(
                "GET", f"/api/microseg/{ver}/config/policies/{encoded_id}"
            )
            if d_status == 200:
                try:
                    detail = json.loads(d_body).get("data") or {}
                    inline_rules = detail.get("rules")
                    if isinstance(inline_rules, list) and inline_rules:
                        return [r for r in inline_rules if isinstance(r, dict)], None
                except json.JSONDecodeError as exc:
                    return rules, f"Invalid policy detail JSON: {exc}"
            elif use_detail_fallback:
                return rules, format_error_reason(d_status, d_body)

        return rules, None

    def list_policies_v4(self, limit: int = 100) -> tuple[list[dict], str | None]:
        """Fetch all Flow Network Security Policies (including rules) via Microseg v4 GET."""
        ver, probe_status, probe_body = self.detect_microseg_version()
        if not ver:
            return [], format_error_reason(probe_status, probe_body)

        policies: list[dict] = []
        page = 0
        while True:
            query = urllib.parse.urlencode(
                {"$page": page, "$limit": limit},
                quote_via=urllib.parse.quote,
            )
            status, body, _ = self._request(
                "GET", f"/api/microseg/{ver}/config/policies?{query}"
            )
            if status != 200:
                return policies, format_error_reason(status, body)
            try:
                parsed = json.loads(body)
            except json.JSONDecodeError as exc:
                return policies, f"Invalid JSON response: {exc}"

            data = parsed.get("data")
            if not isinstance(data, list) or not data:
                break
            policies.extend(item for item in data if isinstance(item, dict))
            if not _v4_has_more_pages(parsed, len(data), len(policies), limit):
                break
            page += 1

        # The v4 policies list endpoint often omits or returns null for `rules`.
        # Hydrate rules per policy when missing so protected categories are never missed.
        for policy in policies:
            if policy.get("rules"):
                continue
            ext_id = str(policy.get("extId", "")).strip()
            if not ext_id:
                continue
            rules, rules_err = self._fetch_policy_rules_v4(ver, ext_id, limit=limit)
            if rules_err:
                return policies, (
                    f"Failed fetching rules for policy '{policy.get('name', ext_id)}' "
                    f"({ext_id}): {rules_err}"
                )
            policy["rules"] = rules

        return policies, None

    def list_policies_v3(self, length: int = 100) -> tuple[list[dict], str | None]:
        """Fetch all Network Security Rules via paginated Prism v3 POST list."""
        policies: list[dict] = []
        offset = 0
        while True:
            status, body, _ = self._request(
                "POST",
                "/api/nutanix/v3/network_security_rules/list",
                {"kind": "network_security_rule", "offset": offset, "length": length},
            )
            if status != 200:
                return policies, format_error_reason(status, body)
            try:
                parsed = json.loads(body)
            except json.JSONDecodeError as exc:
                return policies, f"Invalid JSON response: {exc}"

            entities = parsed.get("entities")
            if not isinstance(entities, list) or not entities:
                break
            policies.extend(item for item in entities if isinstance(item, dict))
            offset += len(entities)
            if not _v3_has_more_pages(parsed, len(entities), offset, length):
                break

        return policies, None

    def find_category_uuid_v4(self, key: str, value: str) -> tuple[str | None, str | None]:
        """Look up a category `extId` via Prism v4 GET `$filter`."""
        ver, probe_status, probe_body = self.detect_prism_version()
        if not ver:
            return None, format_error_reason(probe_status, probe_body)

        escaped_key = key.replace("'", "\\'")
        escaped_val = value.replace("'", "\\'")
        query = urllib.parse.urlencode(
            {"$filter": f"key eq '{escaped_key}' and value eq '{escaped_val}'"},
            quote_via=urllib.parse.quote,
        )
        status, body, _ = self._request(
            "GET", f"/api/prism/{ver}/config/categories?{query}"
        )
        if status != 200:
            return None, format_error_reason(status, body)
        try:
            items = json.loads(body).get("data")
        except json.JSONDecodeError as exc:
            return None, f"Invalid JSON response: {exc}"
        if isinstance(items, list):
            for item in items:
                if (
                    isinstance(item, dict)
                    and item.get("key") == key
                    and item.get("value") == value
                    and item.get("extId")
                ):
                    return str(item["extId"]), None
        return None, None

    def ensure_category_v4(
        self,
        key: str,
        value: str,
        description: str,
        create_if_missing: bool = True,
    ) -> tuple[str | None, bool, str | None]:
        """Resolve `extId` for `key=value`, optionally creating it if absent.

        Returns `(ext_id, created_now, error)`.
        """
        existing_uuid, lookup_err = self.find_category_uuid_v4(key, value)
        if existing_uuid:
            return existing_uuid, False, None
        if lookup_err:
            return None, False, lookup_err
        if not create_if_missing:
            return None, False, f"Category '{key}={value}' does not exist in Prism Central"

        ver, _, _ = self.detect_prism_version()
        payload = {"key": key, "value": value, "description": description}
        status, body, _ = self._request(
            "POST", f"/api/prism/{ver}/config/categories", payload=payload
        )
        if status in (200, 201, 202):
            try:
                data = json.loads(body).get("data") or {}
                if isinstance(data, dict) and data.get("extId"):
                    return str(data["extId"]), True, None
            except json.JSONDecodeError:
                pass
            resolved, err = self.find_category_uuid_v4(key, value)
            if resolved:
                return resolved, True, None
            return None, True, err or f"Created '{key}={value}' but could not read extId"
        if status == 409:
            resolved, err = self.find_category_uuid_v4(key, value)
            if resolved:
                return resolved, False, None
            return None, False, err or f"Category '{key}={value}' conflict (HTTP 409)"
        return None, False, format_error_reason(status, body)

    def ensure_category_v3(
        self,
        key: str,
        value: str,
        description: str,
        create_if_missing: bool = True,
    ) -> tuple[bool, bool, str | None]:
        """Ensure `key=value` exists in Prism v3; returns `(exists_or_created, created_now, err)`."""
        enc_key = urllib.parse.quote(key, safe="")
        enc_val = urllib.parse.quote(value, safe="")
        v_get_status, _, _ = self._request(
            "GET", f"/api/nutanix/v3/categories/{enc_key}/{enc_val}"
        )
        if v_get_status == 200:
            return True, False, None
        if not create_if_missing:
            return False, False, f"Category '{key}={value}' does not exist in Prism Central"

        k_status, k_body, _ = self._request(
            "PUT",
            f"/api/nutanix/v3/categories/{enc_key}",
            {
                "api_version": "3.1.0",
                "name": key,
                "description": description,
                "capabilities": {"cardinality": 64},
            },
        )
        if k_status not in (200, 201, 202):
            return False, False, format_error_reason(k_status, k_body)

        v_status, v_body, _ = self._request(
            "PUT",
            f"/api/nutanix/v3/categories/{enc_key}/{enc_val}",
            {"api_version": "3.1.0", "value": value, "description": description},
        )
        if v_status in (200, 201, 202):
            return True, True, None
        return False, False, format_error_reason(v_status, v_body)

    def _get_vm_etag_v4(self, vm_ext_id: str) -> tuple[str | None, str | None]:
        encoded_id = urllib.parse.quote(vm_ext_id, safe="")
        status, body, headers = self._request(
            "GET",
            f"/api/vmm/{self.vmm_api_version}/ahv/config/vms/{encoded_id}",
        )
        if status != 200:
            return None, format_error_reason(status, body)
        etag = headers.get("etag")
        if etag:
            return etag, None
        try:
            data = json.loads(body).get("data") or {}
            reserved = data.get("$reserved") or {}
            if "ETag" in reserved and reserved["ETag"] is not None:
                return f'"{reserved["ETag"]}"', None
        except json.JSONDecodeError:
            pass
        return None, "VM GET response did not include an ETag header"

    def wait_for_task(
        self, task_ext_id: str, timeout_seconds: int = 60
    ) -> tuple[bool, str | None]:
        """Poll Prism v4 task endpoint until completion."""
        ver, _, _ = self.detect_prism_version()
        task_ver = ver or self.prism_api_version
        encoded_task = urllib.parse.quote(task_ext_id, safe="")
        deadline = time.monotonic() + timeout_seconds
        while time.monotonic() < deadline:
            status, body, _ = self._request(
                "GET", f"/api/prism/{task_ver}/config/tasks/{encoded_task}"
            )
            if status == 200:
                try:
                    data = json.loads(body).get("data") or {}
                except json.JSONDecodeError as exc:
                    return False, f"Invalid task JSON for '{task_ext_id}': {exc}"
                task_status = str(data.get("status", "")).upper()
                if task_status == "SUCCEEDED":
                    return True, None
                if task_status in ("FAILED", "CANCELED"):
                    errors = data.get("errorMessages") or []
                    messages = [
                        str(e.get("message") or e)
                        for e in errors
                        if isinstance(e, dict) or e
                    ]
                    detail = "; ".join(messages) or json.dumps(data)
                    return False, f"Task {task_status}: {detail}"
            elif status in (401, 403, 404):
                return False, format_error_reason(status, body)
            time.sleep(0.5)

        return False, f"Timed out waiting for task '{task_ext_id}'"

    def associate_category_v4(
        self,
        vm_ext_id: str,
        category_ext_id: str,
        wait_for_task: bool = True,
    ) -> tuple[bool, str | None]:
        """Attach a category extId to a VM via VMM v4 `$actions/associate-categories`."""
        etag, etag_err = self._get_vm_etag_v4(vm_ext_id)
        if not etag:
            return False, f"Could not obtain VM ETag: {etag_err}"

        encoded_id = urllib.parse.quote(vm_ext_id, safe="")
        path = (
            f"/api/vmm/{self.vmm_api_version}/ahv/config/vms/"
            f"{encoded_id}/$actions/associate-categories"
        )
        payload = {"categories": [{"extId": category_ext_id}]}
        status, body, _ = self._request(
            "POST", path, payload=payload, extra_headers={"If-Match": etag}
        )
        if status not in (200, 201, 202, 204):
            return False, format_error_reason(status, body)

        if wait_for_task and status == 202 and body.strip():
            try:
                data = json.loads(body).get("data") or {}
                obj_type = str(data.get("$objectType", ""))
                task_id = data.get("extId")
                if task_id and (
                    "TaskReference" in obj_type or str(task_id).startswith("ZXJnb24=:")
                ):
                    return self.wait_for_task(str(task_id))
            except json.JSONDecodeError:
                pass

        return True, None

    def associate_category_v3(
        self,
        vm_uuid: str,
        cat_key: str,
        cat_value: str,
    ) -> tuple[bool, str | None]:
        """Attach `(cat_key, cat_value)` to a VM via Prism v3 GET + PUT `categories_mapping`."""
        encoded_id = urllib.parse.quote(vm_uuid, safe="")
        status, body, _ = self._request("GET", f"/api/nutanix/v3/vms/{encoded_id}")
        if status != 200:
            return False, format_error_reason(status, body)
        try:
            vm_doc = json.loads(body)
        except json.JSONDecodeError as exc:
            return False, f"Invalid VM JSON: {exc}"

        metadata = vm_doc.get("metadata") or {}
        cat_mapping = metadata.get("categories_mapping")
        if not isinstance(cat_mapping, dict):
            cat_mapping = {}
        legacy_cats = metadata.get("categories")
        if isinstance(legacy_cats, dict):
            for k, v in legacy_cats.items():
                if v is not None:
                    vals = cat_mapping.setdefault(str(k), [])
                    if str(v) not in vals:
                        vals.append(str(v))

        vals = cat_mapping.setdefault(cat_key, [])
        if cat_value not in vals:
            vals.append(cat_value)

        metadata["categories_mapping"] = cat_mapping
        metadata.pop("categories", None)
        update_payload = {
            "api_version": vm_doc.get("api_version", "3.1.0"),
            "metadata": metadata,
            "spec": vm_doc.get("spec", {}),
        }
        put_status, put_body, _ = self._request(
            "PUT", f"/api/nutanix/v3/vms/{encoded_id}", payload=update_payload
        )
        if put_status in (200, 201, 202):
            return True, None
        return False, format_error_reason(put_status, put_body)


def resolve_target_subnets(
    requested_targets: list[str],
    pc_subnets: list[SubnetRecord],
) -> tuple[dict[str, str], list[ipaddress._BaseNetwork], list[str]]:
    """Resolve requested subnet names (or optional CIDRs) against Prism Central subnets.

    Returns:
        - `subnet_uuid_to_name`: `{subnet_ext_id: subnet_name}` for matched PC subnets.
        - `cidr_networks`: any explicit CIDR targets if provided.
        - `missing_names`: requested subnet names not found in Prism Central.
    """
    by_lower_name: dict[str, list[SubnetRecord]] = {}
    for sub in pc_subnets:
        by_lower_name.setdefault(sub.name.strip().lower(), []).append(sub)

    subnet_uuid_to_name: dict[str, str] = {}
    cidr_networks: list[ipaddress._BaseNetwork] = []
    missing_names: list[str] = []

    for entry in requested_targets:
        net = try_parse_cidr(entry)
        if net is not None:
            cidr_networks.append(net)
            continue
        matches = by_lower_name.get(entry.strip().lower())
        if not matches:
            missing_names.append(entry)
            continue
        for sub in matches:
            subnet_uuid_to_name[sub.ext_id] = sub.name

    return subnet_uuid_to_name, cidr_networks, missing_names


def select_unprotected_subnet_vms(
    vms: list[VmRecord],
    subnet_uuid_to_name: dict[str, str],
    use_v4: bool,
    cidr_networks: list[ipaddress._BaseNetwork] | None = None,
    protected_cat_uuids: set[str] | None = None,
    protected_cat_pairs: set[tuple[str, str]] | None = None,
    default_cat_uuid: str | None = None,
    default_cat_pair: tuple[str, str] | None = None,
) -> tuple[list[VmTagTarget], list[VmRecord], list[VmRecord]]:
    """Filter VMs attached to target subnets and find those without any Flow policy.

    Returns:
        - `to_tag`: subnet VMs needing `default_cat_*`.
        - `already_protected`: subnet VMs already covered by a Flow policy.
        - `already_default_tagged`: subnet VMs already holding the default category.
    """
    prot_uuids = protected_cat_uuids or set()
    prot_pairs = protected_cat_pairs or set()
    cidrs = cidr_networks or []

    to_tag: list[VmTagTarget] = []
    already_protected: list[VmRecord] = []
    already_default_tagged: list[VmRecord] = []

    for vm in vms:
        matched_labels: list[str] = []
        for sub_uuid in vm.subnet_uuids:
            if sub_uuid in subnet_uuid_to_name:
                label = subnet_uuid_to_name[sub_uuid]
                if label not in matched_labels:
                    matched_labels.append(label)

        if cidrs:
            for ip_str in vm.ips:
                try:
                    ip_obj = ipaddress.ip_address(ip_str)
                except ValueError:
                    continue
                for net in cidrs:
                    if ip_obj.version == net.version and ip_obj in net:
                        label = f"{net} ({ip_str})"
                        if label not in matched_labels:
                            matched_labels.append(label)

        if not matched_labels:
            continue

        if use_v4:
            if default_cat_uuid and default_cat_uuid in vm.existing_cat_uuids:
                already_default_tagged.append(vm)
                continue
            has_policy = bool(vm.existing_cat_uuids & prot_uuids)
            if has_policy:
                already_protected.append(vm)
                continue
            reason = (
                "No categories assigned"
                if not vm.existing_cat_uuids
                else f"Existing category UUID(s) {sorted(vm.existing_cat_uuids)} not secured by any Flow policy"
            )
            to_tag.append(
                VmTagTarget(vm=vm, matched_subnets=matched_labels, reason=reason)
            )
        else:
            if default_cat_pair and default_cat_pair in vm.existing_cat_pairs:
                already_default_tagged.append(vm)
                continue
            has_policy = bool(vm.existing_cat_pairs & prot_pairs)
            if has_policy:
                already_protected.append(vm)
                continue
            if not vm.existing_cat_pairs:
                reason = "No categories assigned"
            else:
                labels = [f"{k}={v}" for k, v in sorted(vm.existing_cat_pairs)]
                reason = f"Existing categories {labels} not secured by any Flow policy"
            to_tag.append(
                VmTagTarget(vm=vm, matched_subnets=matched_labels, reason=reason)
            )

    return to_tag, already_protected, already_default_tagged


def parse_args(argv: Iterable[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Tag all VMs on named Nutanix subnet(s) with a default category when "
            "they have no categories or none of their categories are secured by a Flow policy."
        )
    )
    parser.add_argument(
        "--subnet",
        "--subnet-name",
        dest="subnets",
        action="append",
        default=None,
        help=(
            f"Target Nutanix subnet name (repeatable or comma-separated; "
            f"default: {', '.join(TARGET_SUBNET_NAMES)})"
        ),
    )
    parser.add_argument(
        "--category-key",
        default=DEFAULT_CATEGORY_KEY,
        help=f"Default category key (default: {DEFAULT_CATEGORY_KEY})",
    )
    parser.add_argument(
        "--category-value",
        default=DEFAULT_CATEGORY_VALUE,
        help=f"Default category value (default: {DEFAULT_CATEGORY_VALUE})",
    )
    parser.add_argument(
        "--category-description",
        default=DEFAULT_CATEGORY_DESCRIPTION,
        help="Description used if the default category needs to be created",
    )
    parser.add_argument(
        "--no-create-category",
        action="store_true",
        help="Fail instead of creating the default category if it does not exist in PC",
    )
    parser.add_argument(
        "--ignore-saved",
        action="store_true",
        help="Do not treat v4 policies in SAVE state as protecting a category",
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
        help="API family to use (default: auto, tries v4 then falls back to v3)",
    )
    parser.add_argument(
        "--prism-api-version",
        default=DEFAULT_PRISM_API_VERSION,
        help=f"Prism v4 Categories/Tasks API version (default: {DEFAULT_PRISM_API_VERSION})",
    )
    parser.add_argument(
        "--vmm-api-version",
        default=DEFAULT_VMM_API_VERSION,
        help=f"VMM v4 AHV VMs API version (default: {DEFAULT_VMM_API_VERSION})",
    )
    parser.add_argument(
        "--networking-api-version",
        default=DEFAULT_NETWORKING_API_VERSION,
        help=f"Networking v4 Subnets API version (default: {DEFAULT_NETWORKING_API_VERSION})",
    )
    parser.add_argument(
        "--microseg-api-version",
        default=DEFAULT_MICROSEG_API_VERSION,
        help=f"Flow Microseg v4 Policies API version (default: {DEFAULT_MICROSEG_API_VERSION})",
    )
    parser.add_argument(
        "--report",
        type=Path,
        default=None,
        help="Optional JSON file path to save subnet VM analysis and tagging results",
    )
    parser.add_argument(
        "--no-wait",
        action="store_true",
        help="Do not poll Prism v4 async tasks after submitting category associations",
    )
    parser.add_argument(
        "--yes",
        "-y",
        action="store_true",
        help="Skip interactive confirmation prompt",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview matching subnet VMs without creating categories or modifying VMs",
    )
    parser.add_argument(
        "--verify-ssl",
        action="store_true",
        help="Verify TLS certificates (disabled by default for self-signed PC certs)",
    )
    return parser.parse_args(list(argv) if argv is not None else None)


def main(argv: Iterable[str] | None = None) -> int:
    args = parse_args(argv)

    requested_targets = split_target_entries(
        args.subnets if args.subnets else TARGET_SUBNET_NAMES
    )
    if not requested_targets:
        print("[ERROR] At least one target subnet name is required.", file=sys.stderr)
        return 1

    cat_key = args.category_key.strip()
    cat_value = args.category_value.strip()
    if not cat_key or not cat_value:
        print("[ERROR] Default category key and value are required.", file=sys.stderr)
        return 1

    pc_host = args.pc_host.strip() or input("Prism Central IP/FQDN: ").strip()
    username = args.username.strip() or input("Prism Central Username: ").strip()
    password = args.password or getpass.getpass("Prism Central Password: ")

    if not pc_host or not username or not password:
        print("Prism Central host, username, and password are required.", file=sys.stderr)
        return 1

    client = NutanixSubnetTaggerClient(
        host=pc_host,
        username=username,
        password=password,
        port=args.pc_port,
        prism_api_version=args.prism_api_version,
        vmm_api_version=args.vmm_api_version,
        networking_api_version=args.networking_api_version,
        microseg_api_version=args.microseg_api_version,
        verify_ssl=args.verify_ssl,
    )

    if args.api_version == "v3":
        pc_subnets, sub_err = client.list_subnets_v3()
        vms, vm_err = client.list_vms_v3() if not sub_err else ([], None)
        policies, pol_err = client.list_policies_v3() if not vm_err else ([], None)
        use_v4 = False
        used_api = "v3"
    else:
        pc_subnets, sub_err = client.list_subnets_v4()
        if sub_err and args.api_version == "auto" and (
            "HTTP 404" in sub_err or "HTTP 405" in sub_err
        ):
            print(
                "[INFO] Networking v4 subnets endpoint unavailable; falling back to v3.",
                file=sys.stderr,
            )
            pc_subnets, sub_err = client.list_subnets_v3()
            vms, vm_err = client.list_vms_v3() if not sub_err else ([], None)
            policies, pol_err = client.list_policies_v3() if not vm_err else ([], None)
            use_v4 = False
            used_api = "v3"
        elif not sub_err:
            vms, vm_err = client.list_vms_v4()
            policies, pol_err = client.list_policies_v4() if not vm_err else ([], None)
            if ((vm_err and ("HTTP 404" in vm_err or "HTTP 405" in vm_err)) or (
                pol_err and ("HTTP 404" in pol_err or "HTTP 405" in pol_err)
            )) and args.api_version == "auto":
                print(
                    "[INFO] VMM/Microseg v4 endpoint unavailable; falling back to v3.",
                    file=sys.stderr,
                )
                pc_subnets, sub_err = client.list_subnets_v3()
                vms, vm_err = client.list_vms_v3() if not sub_err else ([], None)
                policies, pol_err = client.list_policies_v3() if not vm_err else ([], None)
                use_v4 = False
                used_api = "v3"
            else:
                use_v4 = True
                used_api = (
                    f"v4 (networking={client.networking_api_version}, "
                    f"vmm={client.vmm_api_version}, "
                    f"microseg={client.microseg_api_version})"
                )
        else:
            vms, vm_err = [], None
            policies, pol_err = [], None
            use_v4 = True
            used_api = f"v4 (networking={client.networking_api_version})"

    if sub_err:
        print(f"[ERROR] Failed to list subnets ({used_api}): {sub_err}", file=sys.stderr)
        return 1
    if vm_err:
        print(f"[ERROR] Failed to list VMs ({used_api}): {vm_err}", file=sys.stderr)
        return 1
    if pol_err:
        print(f"[ERROR] Failed to list Flow policies ({used_api}): {pol_err}", file=sys.stderr)
        return 1

    subnet_uuid_to_name, cidr_networks, missing_names = resolve_target_subnets(
        requested_targets, pc_subnets
    )
    if missing_names:
        available = sorted({s.name for s in pc_subnets})
        print(
            f"[ERROR] Subnet name(s) not found in Prism Central: {', '.join(missing_names)}",
            file=sys.stderr,
        )
        if available:
            print(f"Available subnet names: {', '.join(available)}", file=sys.stderr)
        return 1

    create_if_missing = (
        CREATE_DEFAULT_CATEGORY_IF_MISSING and not args.no_create_category
    )
    default_cat_uuid: str | None = None
    if use_v4:
        if args.dry_run:
            default_cat_uuid, lookup_err = client.find_category_uuid_v4(cat_key, cat_value)
            if lookup_err:
                print(
                    f"[WARN] Could not look up default category '{cat_key}={cat_value}': {lookup_err}",
                    file=sys.stderr,
                )
        else:
            default_cat_uuid, created_now, cat_err = client.ensure_category_v4(
                key=cat_key,
                value=cat_value,
                description=args.category_description,
                create_if_missing=create_if_missing,
            )
            if cat_err or not default_cat_uuid:
                print(
                    f"[ERROR] Failed to resolve/create default category '{cat_key}={cat_value}': {cat_err}",
                    file=sys.stderr,
                )
                return 1
            if created_now:
                print(
                    f"[OK] Created default category '{cat_key}={cat_value}' (uuid={default_cat_uuid})."
                )
            else:
                print(
                    f"Using existing default category '{cat_key}={cat_value}' (uuid={default_cat_uuid})."
                )
    else:
        if not args.dry_run:
            ok, created_now, cat_err = client.ensure_category_v3(
                key=cat_key,
                value=cat_value,
                description=args.category_description,
                create_if_missing=create_if_missing,
            )
            if not ok:
                print(
                    f"[ERROR] Failed to resolve/create default category '{cat_key}={cat_value}': {cat_err}",
                    file=sys.stderr,
                )
                return 1
            if created_now:
                print(f"[OK] Created default category '{cat_key}={cat_value}'.")

    protected_uuids = (
        extract_protected_categories_v4(policies, ignore_saved=args.ignore_saved)
        if use_v4
        else set()
    )
    protected_pairs = (
        set() if use_v4 else extract_protected_categories_v3(policies)
    )

    # In v4, double-check candidate subnet VMs that appear to have no categories
    # via single-VM GET in case the list endpoint omitted `categories`.
    if use_v4:
        for vm in vms:
            if vm.existing_cat_uuids:
                continue
            if not any(sid in subnet_uuid_to_name for sid in vm.subnet_uuids):
                continue
            detail_vm, detail_err = client.get_vm_v4(vm.ext_id)
            if detail_vm and not detail_err and detail_vm.existing_cat_uuids:
                vm.existing_cat_uuids = detail_vm.existing_cat_uuids

    to_tag, already_protected, already_default = select_unprotected_subnet_vms(
        vms=vms,
        subnet_uuid_to_name=subnet_uuid_to_name,
        use_v4=use_v4,
        cidr_networks=cidr_networks,
        protected_cat_uuids=protected_uuids,
        protected_cat_pairs=protected_pairs,
        default_cat_uuid=default_cat_uuid,
        default_cat_pair=(cat_key, cat_value),
    )

    targets_desc = ", ".join(requested_targets)
    protected_count = len(protected_uuids) if use_v4 else len(protected_pairs)
    total_subnet_vms = len(to_tag) + len(already_protected) + len(already_default)
    print(
        f"Scanned {len(pc_subnets)} subnet(s), {len(vms)} VM(s), and "
        f"{len(policies)} Flow policy(ies) ({protected_count} protected category(ies)) via {used_api}."
    )
    print(
        f"Target subnets [{targets_desc}] ({len(subnet_uuid_to_name)} matched PC subnet UUID(s)): "
        f"{total_subnet_vms} VM(s) total — "
        f"{len(already_protected)} already covered by a Flow policy, "
        f"{len(already_default)} already tagged with '{cat_key}={cat_value}', "
        f"{len(to_tag)} to tag."
    )

    for idx, target in enumerate(to_tag, start=1):
        vm_label = target.vm.name or target.vm.ext_id
        subnets_str = ", ".join(target.matched_subnets)
        ips_str = ", ".join(target.vm.ips) or "no-ip"
        print(
            f"  {idx:>3}. VM '{vm_label}' [subnets={subnets_str}; ips={ips_str}] "
            f"<- {cat_key}={cat_value} ({target.reason})"
        )

    failures: list[TagFailure] = []
    tagged_count = 0

    if not to_tag:
        print("No subnet VMs need default category tagging.")
    elif args.dry_run:
        if use_v4 and not default_cat_uuid:
            print(
                f"\nDry run note: default category '{cat_key}={cat_value}' does not exist yet "
                f"({'would be created' if create_if_missing else 'would fail with --no-create-category'})."
            )
        print("\nDry run enabled; no VM updates sent.")
    else:
        if not args.yes:
            confirm = input(
                f"\nType 'TAG' to assign '{cat_key}={cat_value}' to "
                f"{len(to_tag)} VM(s): "
            ).strip()
            if confirm != "TAG":
                print("Aborted; no VMs were modified.")
                return 1

        for idx, target in enumerate(to_tag, start=1):
            vm_label = target.vm.name or target.vm.ext_id
            if use_v4:
                assert default_cat_uuid is not None
                ok, tag_err = client.associate_category_v4(
                    vm_ext_id=target.vm.ext_id,
                    category_ext_id=default_cat_uuid,
                    wait_for_task=not args.no_wait,
                )
            else:
                ok, tag_err = client.associate_category_v3(
                    vm_uuid=target.vm.ext_id,
                    cat_key=cat_key,
                    cat_value=cat_value,
                )

            if ok:
                tagged_count += 1
                print(
                    f"[{idx}/{len(to_tag)}] [OK] Tagged VM '{vm_label}' ({target.vm.ext_id}) "
                    f"with '{cat_key}={cat_value}'."
                )
            else:
                reason = tag_err or "Unknown error"
                failures.append(
                    TagFailure(
                        vm_name=vm_label,
                        vm_uuid=target.vm.ext_id,
                        reason=reason,
                    )
                )
                print(
                    f"[{idx}/{len(to_tag)}] [ERROR] Failed tagging VM '{vm_label}' "
                    f"({target.vm.ext_id}): {reason}",
                    file=sys.stderr,
                )

        print(
            f"\nSummary: tagged {tagged_count}/{len(to_tag)} unprotected subnet VM(s) "
            f"with '{cat_key}={cat_value}'."
        )

    if args.report is not None:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        report_payload = {
            "api_version": used_api,
            "dry_run": args.dry_run,
            "requested_subnets": requested_targets,
            "matched_pc_subnets": [
                {"uuid": sid, "name": sname}
                for sid, sname in subnet_uuid_to_name.items()
            ],
            "default_category": {
                "key": cat_key,
                "value": cat_value,
                "uuid": default_cat_uuid,
            },
            "summary": {
                "total_subnets_scanned": len(pc_subnets),
                "total_vms_scanned": len(vms),
                "total_policies_scanned": len(policies),
                "subnet_vms_total": total_subnet_vms,
                "already_protected_count": len(already_protected),
                "already_default_tagged_count": len(already_default),
                "targeted_count": len(to_tag),
                "tagged_count": tagged_count,
                "failed_count": len(failures),
            },
            "to_tag": [
                {
                    "vm_name": t.vm.name,
                    "vm_uuid": t.vm.ext_id,
                    "matched_subnets": t.matched_subnets,
                    "vm_ips": t.vm.ips,
                    "reason": t.reason,
                }
                for t in to_tag
            ],
            "already_protected_vms": [
                {"vm_name": v.name, "vm_uuid": v.ext_id, "ips": v.ips}
                for v in already_protected
            ],
            "failures": [
                {"vm_name": f.vm_name, "vm_uuid": f.vm_uuid, "reason": f.reason}
                for f in failures
            ],
        }
        args.report.write_text(json.dumps(report_payload, indent=2), encoding="utf-8")
        print(f"Saved report to '{args.report}'.")

    if failures:
        print(f"Failed ({len(failures)}):", file=sys.stderr)
        for fail in failures:
            print(
                f"  - {fail.vm_name} ({fail.vm_uuid}): {fail.reason}",
                file=sys.stderr,
            )
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
