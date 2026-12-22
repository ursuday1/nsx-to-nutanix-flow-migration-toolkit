#!/usr/bin/env python3
"""Assign Nutanix Prism Central categories to VMs matching by IP or hostname.

Fetches all categories and all VMs from Prism Central, matches each VM's IP
addresses and hostnames/names against category values, and assigns matching
categories to the corresponding VMs (skipping categories already attached).

Supports Nutanix v4 APIs (Prism Categories + VMM AHV VMs with auto-detected
API versions and async task polling) and falls back to v3 APIs when needed.
"""

from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass, field
import getpass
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

DEFAULT_PC_PORT = 9440
DEFAULT_PRISM_API_VERSION = "v4.2"
DEFAULT_VMM_API_VERSION = "v4.2"
API_VERSION_CANDIDATES = ("v4.2", "v4.1", "v4.0", "v4.0.b1", "v4.0.a2")


@dataclass(frozen=True)
class CategoryEntry:
    """Normalized Prism Central category key/value pair."""

    ext_id: str
    key: str
    value: str
    cat_type: str = "USER"


@dataclass
class VmEntry:
    """Normalized Nutanix VM with extracted names, hostnames, IPs, and categories."""

    ext_id: str
    name: str
    hostnames: list[str] = field(default_factory=list)
    ips: list[str] = field(default_factory=list)
    existing_cat_uuids: set[str] = field(default_factory=set)
    existing_cat_pairs: set[tuple[str, str]] = field(default_factory=set)
    raw: dict = field(default_factory=dict)


@dataclass(frozen=True)
class VmAssignmentPlan:
    """Pending category assignments for a single VM."""

    vm: VmEntry
    matches: list[tuple[CategoryEntry, str]]  # (category, match_reason)


@dataclass(frozen=True)
class AssignmentFailure:
    """Failure details for a VM category assignment."""

    vm_name: str
    vm_uuid: str
    categories: list[str]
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


def normalize_hostname_candidates(name: str) -> set[str]:
    """Return lowercase exact name and short hostname (before first dot)."""
    cleaned = name.strip().lower().rstrip(".")
    if not cleaned:
        return set()
    candidates = {cleaned}
    if "." in cleaned and normalize_ip(cleaned) is None:
        short = cleaned.split(".", 1)[0].strip()
        if short:
            candidates.add(short)
    return candidates


def expand_shorthand_hostname_aliases(category_value: str) -> set[str]:
    """Expand numeric shorthand suffixes in composite category values.

    For example, `mvsql8_808` yields `{'mvsql808'}`, `mvad01_02` yields
    `{'mvad02'}`, and `mcsqlprod202_mcsqlprod7_707` yields `{'mcsqlprod707'}`.
    """
    cleaned = category_value.strip().lower()
    if not cleaned or normalize_ip(cleaned) is not None or re.search(r"\d+\.\d+", cleaned):
        return set()
    tokens = [t for t in re.split(r"[^a-z0-9]+", cleaned) if t]
    aliases: set[str] = set()
    last_prefix: str | None = None
    for tok in tokens:
        if tok.isdigit():
            if last_prefix:
                aliases.add(f"{last_prefix}{tok}")
        else:
            match = re.fullmatch(r"([a-z0-9]*[a-z])(\d+)", tok)
            last_prefix = match.group(1) if match else None
    return aliases


def extract_vm_v4(vm: dict) -> VmEntry:
    """Normalize a Nutanix v4 VMM AHV VM payload."""
    ext_id = str(vm.get("extId", "")).strip()
    name = str(vm.get("name", "")).strip()

    hostnames: list[str] = []
    if name:
        hostnames.append(name)

    guest_info = vm.get("guestInfo") or {}
    if isinstance(guest_info, dict):
        for field_name in ("hostName", "hostname"):
            val = guest_info.get(field_name)
            if val and str(val).strip():
                hostnames.append(str(val).strip())

    guest_tools = vm.get("nutanixGuestTools") or {}
    if isinstance(guest_tools, dict):
        for field_name in ("hostName", "hostname"):
            val = guest_tools.get(field_name)
            if val and str(val).strip():
                hostnames.append(str(val).strip())

    ips: list[str] = []
    seen_ips: set[str] = set()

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

    dedup_hosts = list(dict.fromkeys(hostnames))
    return VmEntry(
        ext_id=ext_id,
        name=name,
        hostnames=dedup_hosts,
        ips=ips,
        existing_cat_uuids=existing_cat_uuids,
        raw=vm,
    )


def extract_vm_v3(vm: dict) -> VmEntry:
    """Normalize a Nutanix v3 VM payload."""
    metadata = vm.get("metadata") or {}
    spec = vm.get("spec") or {}
    status = vm.get("status") or {}

    ext_id = str(metadata.get("uuid", "")).strip()
    name = str(spec.get("name") or status.get("name") or "").strip()

    hostnames: list[str] = [name] if name else []
    ips: list[str] = []
    seen_ips: set[str] = set()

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

    return VmEntry(
        ext_id=ext_id,
        name=name,
        hostnames=hostnames,
        ips=ips,
        existing_cat_pairs=existing_pairs,
        raw=vm,
    )


class NutanixVmTaggerClient:
    """Prism Central REST client for listing categories/VMs and assigning categories."""

    def __init__(
        self,
        host: str,
        username: str,
        password: str,
        port: int = DEFAULT_PC_PORT,
        prism_api_version: str = DEFAULT_PRISM_API_VERSION,
        vmm_api_version: str = DEFAULT_VMM_API_VERSION,
        verify_ssl: bool = False,
        timeout: int = 60,
        max_retries: int = 3,
    ) -> None:
        self.base_url = f"https://{host}:{port}"
        self.prism_api_version = prism_api_version
        self.vmm_api_version = vmm_api_version
        self.timeout = timeout
        self.max_retries = max_retries
        self._detected_prism_version: str | None = None
        self._prism_probe_done = False
        self._detected_vmm_version: str | None = None
        self._vmm_probe_done = False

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

    def detect_prism_version(self) -> tuple[str | None, int, str]:
        """Probe Prism v4 Categories API versions and cache the working one."""
        if self._prism_probe_done:
            return self._detected_prism_version, 200 if self._detected_prism_version else 0, ""
        self._prism_probe_done = True

        candidates = list(
            dict.fromkeys([self.prism_api_version, *API_VERSION_CANDIDATES])
        )
        last_status, last_body = 0, ""
        for ver in candidates:
            status, body, _ = self._request(
                "GET", f"/api/prism/{ver}/config/categories?$limit=1"
            )
            last_status, last_body = status, body
            if status == 200:
                self.prism_api_version = ver
                self._detected_prism_version = ver
                return ver, status, body
            if status in (0, 401, 403):
                return None, status, body
        return None, last_status, last_body

    def detect_vmm_version(self) -> tuple[str | None, int, str]:
        """Probe VMM v4 AHV VMs API versions and cache the working one."""
        if self._vmm_probe_done:
            return self._detected_vmm_version, 200 if self._detected_vmm_version else 0, ""
        self._vmm_probe_done = True

        candidates = list(
            dict.fromkeys([self.vmm_api_version, *API_VERSION_CANDIDATES])
        )
        last_status, last_body = 0, ""
        for ver in candidates:
            status, body, _ = self._request(
                "GET", f"/api/vmm/{ver}/ahv/config/vms?$limit=1"
            )
            last_status, last_body = status, body
            if status == 200:
                self.vmm_api_version = ver
                self._detected_vmm_version = ver
                return ver, status, body
            if status in (0, 401, 403):
                return None, status, body
        return None, last_status, last_body

    def list_categories_v4(
        self, odata_filter: str = "", limit: int = 100
    ) -> tuple[list[CategoryEntry], str | None]:
        """Fetch all categories from Prism Central via v4 GET."""
        ver, probe_status, probe_body = self.detect_prism_version()
        if not ver:
            return [], format_error_reason(probe_status, probe_body)

        entries: list[CategoryEntry] = []
        page = 0
        raw_count = 0
        while True:
            params: dict[str, object] = {"$page": page, "$limit": limit}
            if odata_filter:
                params["$filter"] = odata_filter
            query = urllib.parse.urlencode(params, quote_via=urllib.parse.quote)
            status, body, _ = self._request(
                "GET", f"/api/prism/{ver}/config/categories?{query}"
            )
            if status != 200:
                return entries, format_error_reason(status, body)
            try:
                parsed = json.loads(body)
            except json.JSONDecodeError as exc:
                return entries, f"Invalid JSON response: {exc}"

            data = parsed.get("data")
            if not isinstance(data, list) or not data:
                break

            raw_count += len(data)
            for item in data:
                if not isinstance(item, dict):
                    continue
                key = str(item.get("key", "")).strip()
                val = str(item.get("value", "")).strip()
                ext_id = str(item.get("extId", "")).strip()
                cat_type = str(item.get("type", "USER")).strip().upper()
                if key and val and ext_id:
                    entries.append(
                        CategoryEntry(
                            ext_id=ext_id,
                            key=key,
                            value=val,
                            cat_type=cat_type,
                        )
                    )
            if not _v4_has_more_pages(parsed, len(data), raw_count, limit):
                break
            page += 1

        return entries, None

    def list_categories_v3(self, length: int = 100) -> tuple[list[CategoryEntry], str | None]:
        """Fetch all categories from Prism Central via v3 POST list."""
        keys: list[dict] = []
        offset = 0
        while True:
            status, body, _ = self._request(
                "POST",
                "/api/nutanix/v3/categories/list",
                {"kind": "category", "offset": offset, "length": length},
            )
            if status != 200:
                return [], format_error_reason(status, body)
            try:
                parsed = json.loads(body)
            except json.JSONDecodeError as exc:
                return [], f"Invalid JSON response: {exc}"
            entities = parsed.get("entities")
            if not isinstance(entities, list) or not entities:
                break
            keys.extend(entities)
            offset += len(entities)
            if not _v3_has_more_pages(parsed, len(entities), offset, length):
                break

        entries: list[CategoryEntry] = []
        for key_obj in keys:
            key_name = str(key_obj.get("name", "")).strip()
            if not key_name:
                continue
            is_system = bool(key_obj.get("system_defined", False))
            enc_key = urllib.parse.quote(key_name, safe="")
            val_offset = 0
            while True:
                v_status, v_body, _ = self._request(
                    "POST",
                    f"/api/nutanix/v3/categories/{enc_key}/list",
                    {"kind": "category", "offset": val_offset, "length": length},
                )
                if v_status != 200:
                    return entries, format_error_reason(v_status, v_body)
                try:
                    v_parsed = json.loads(v_body)
                except json.JSONDecodeError as exc:
                    return entries, f"Invalid JSON response: {exc}"
                val_entities = v_parsed.get("entities")
                if not isinstance(val_entities, list) or not val_entities:
                    break
                for v_obj in val_entities:
                    val_name = str(v_obj.get("value", "")).strip()
                    if val_name:
                        entries.append(
                            CategoryEntry(
                                ext_id="",
                                key=key_name,
                                value=val_name,
                                cat_type="SYSTEM" if is_system else "USER",
                            )
                        )
                val_offset += len(val_entities)
                if not _v3_has_more_pages(v_parsed, len(val_entities), val_offset, length):
                    break

        return entries, None

    def list_vms_v4(self, limit: int = 100) -> tuple[list[VmEntry], str | None]:
        """Fetch all AHV VMs via paginated VMM v4 GET."""
        ver, probe_status, probe_body = self.detect_vmm_version()
        if not ver:
            return [], format_error_reason(probe_status, probe_body)

        vms: list[VmEntry] = []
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
                    vm_entry = extract_vm_v4(item)
                    if vm_entry.ext_id:
                        vms.append(vm_entry)
            if not _v4_has_more_pages(parsed, len(data), raw_count, limit):
                break
            page += 1

        return vms, None

    def list_vms_v3(self, length: int = 100) -> tuple[list[VmEntry], str | None]:
        """Fetch all VMs via paginated Prism v3 POST list."""
        vms: list[VmEntry] = []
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
                    vm_entry = extract_vm_v3(item)
                    if vm_entry.ext_id:
                        vms.append(vm_entry)
            offset += len(entities)
            if not _v3_has_more_pages(parsed, len(entities), offset, length):
                break

        return vms, None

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

    def associate_categories_v4(
        self,
        vm_ext_id: str,
        category_ext_ids: list[str],
        wait_for_task: bool = True,
    ) -> tuple[bool, str | None]:
        """Assign category UUIDs to a VM via VMM v4 `$actions/associate-categories`."""
        etag, etag_err = self._get_vm_etag_v4(vm_ext_id)
        if not etag:
            return False, f"Could not obtain VM ETag: {etag_err}"

        encoded_id = urllib.parse.quote(vm_ext_id, safe="")
        path = (
            f"/api/vmm/{self.vmm_api_version}/ahv/config/vms/"
            f"{encoded_id}/$actions/associate-categories"
        )
        payload = {"categories": [{"extId": cid} for cid in category_ext_ids]}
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

    def associate_categories_v3(
        self,
        vm_uuid: str,
        categories_to_add: list[CategoryEntry],
    ) -> tuple[bool, str | None]:
        """Assign categories to a VM via Prism v3 GET + PUT `categories_mapping`."""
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
        # Migrate legacy single-value `categories` entries if present.
        legacy_cats = metadata.get("categories")
        if isinstance(legacy_cats, dict):
            for k, v in legacy_cats.items():
                if v is not None:
                    vals = cat_mapping.setdefault(str(k), [])
                    if str(v) not in vals:
                        vals.append(str(v))

        for cat in categories_to_add:
            vals = cat_mapping.setdefault(cat.key, [])
            if cat.value not in vals:
                vals.append(cat.value)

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


def build_assignment_plans(
    categories: list[CategoryEntry],
    vms: list[VmEntry],
    use_v4: bool,
    match_hostname_words: bool = True,
) -> tuple[list[VmAssignmentPlan], list[tuple[VmEntry, CategoryEntry, str]], list[CategoryEntry]]:
    """Match categories to VMs by IP or hostname and return pending/already-tagged/unmatched.

    When `match_hostname_words=True` (default), also matches when a VM's exact
    hostname/short-name appears as a delimited word inside a composite category
    value (e.g. VM `mvsql10` or `mvsql1010` inside `avs_mvsql10_mvsql1010`).

    Returns:
        - `plans`: VMs with one or more *new* categories to attach.
        - `already_assigned`: `(vm, category, match_reason)` pairs already present on the VM.
        - `unmatched_categories`: categories that matched zero VMs.
    """
    ip_index: dict[str, list[CategoryEntry]] = {}
    name_index: dict[str, list[CategoryEntry]] = {}
    shorthand_index: dict[str, list[CategoryEntry]] = {}
    non_ip_categories: list[tuple[CategoryEntry, str]] = []

    for cat in categories:
        cat_ip = normalize_ip(cat.value)
        if cat_ip:
            ip_index.setdefault(cat_ip, []).append(cat)
        else:
            non_ip_categories.append((cat, cat.value.strip().lower()))
            for host_key in normalize_hostname_candidates(cat.value):
                name_index.setdefault(host_key, []).append(cat)
            if match_hostname_words:
                for alias in expand_shorthand_hostname_aliases(cat.value):
                    shorthand_index.setdefault(alias, []).append(cat)

    matched_cat_keys: set[tuple[str, str, str]] = set()
    plans: list[VmAssignmentPlan] = []
    already_assigned: list[tuple[VmEntry, CategoryEntry, str]] = []

    for vm in vms:
        pending_for_vm: list[tuple[CategoryEntry, str]] = []
        seen_for_vm: set[tuple[str, str, str]] = set()

        def _record_match(cat: CategoryEntry, reason: str) -> None:
            cat_ident = (cat.ext_id, cat.key, cat.value)
            matched_cat_keys.add(cat_ident)
            if cat_ident in seen_for_vm:
                return
            seen_for_vm.add(cat_ident)

            is_attached = (
                (cat.ext_id in vm.existing_cat_uuids)
                if use_v4
                else ((cat.key, cat.value) in vm.existing_cat_pairs)
            )
            if is_attached:
                already_assigned.append((vm, cat, reason))
            else:
                pending_for_vm.append((cat, reason))

        for ip_addr in vm.ips:
            for cat in ip_index.get(ip_addr, []):
                _record_match(cat, f"IP {ip_addr}")

        vm_host_tokens: set[str] = set()
        for h in vm.hostnames:
            vm_host_tokens.update(normalize_hostname_candidates(h))
        sorted_tokens = sorted(vm_host_tokens)
        for token in sorted_tokens:
            for cat in name_index.get(token, []):
                _record_match(cat, f"hostname '{vm.name or token}'")

        if match_hostname_words:
            for token in sorted_tokens:
                for cat in shorthand_index.get(token, []):
                    _record_match(cat, f"shorthand '{token}' from '{cat.value}'")
                if len(token) < 2 or token.isdigit():
                    continue
                word_re = re.compile(
                    rf"(?<![a-z0-9]){re.escape(token)}(?![a-z0-9])"
                )
                for cat, cat_lower in non_ip_categories:
                    if token in cat_lower and word_re.search(cat_lower):
                        _record_match(cat, f"word '{token}' in '{cat.value}'")

        if pending_for_vm:
            plans.append(VmAssignmentPlan(vm=vm, matches=pending_for_vm))

    unmatched = [
        cat
        for cat in categories
        if (cat.ext_id, cat.key, cat.value) not in matched_cat_keys
    ]
    return plans, already_assigned, unmatched


def parse_args(argv: Iterable[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Fetch all categories and VMs from Prism Central and assign matching "
            "categories to VMs by IP address or hostname."
        )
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
        "--key",
        action="append",
        default=[],
        help="Optional category key filter (repeatable; default processes all keys in PC)",
    )
    parser.add_argument(
        "--filter",
        default="",
        help="Optional OData $filter when listing v4 categories",
    )
    parser.add_argument(
        "--include-system",
        action="store_true",
        help="Include SYSTEM/INTERNAL Prism Central categories (skipped by default)",
    )
    parser.add_argument(
        "--exact-hostname-only",
        action="store_true",
        help=(
            "Only match full/short hostnames exactly; disable matching VM names "
            "as exact words inside composite category values like 'avs_mvsql10_mvsql1010'"
        ),
    )
    parser.add_argument(
        "--report",
        type=Path,
        default=None,
        help="Optional JSON file path to save assignment plan/results and unmatched categories",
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
        help="Preview matched VM-to-category assignments without modifying VMs",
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

    client = NutanixVmTaggerClient(
        host=pc_host,
        username=username,
        password=password,
        port=args.pc_port,
        prism_api_version=args.prism_api_version,
        vmm_api_version=args.vmm_api_version,
        verify_ssl=args.verify_ssl,
    )

    if args.api_version == "v3":
        categories, cat_err = client.list_categories_v3()
        vms, vm_err = client.list_vms_v3() if not cat_err else ([], None)
        use_v4 = False
        used_api = "v3"
    else:
        categories, cat_err = client.list_categories_v4(odata_filter=args.filter)
        if cat_err and args.api_version == "auto" and (
            "HTTP 404" in cat_err or "HTTP 405" in cat_err
        ):
            print(
                "[INFO] Prism v4 categories endpoint unavailable; falling back to v3.",
                file=sys.stderr,
            )
            categories, cat_err = client.list_categories_v3()
            vms, vm_err = client.list_vms_v3() if not cat_err else ([], None)
            use_v4 = False
            used_api = "v3"
        elif not cat_err:
            vms, vm_err = client.list_vms_v4()
            if vm_err and args.api_version == "auto" and (
                "HTTP 404" in vm_err or "HTTP 405" in vm_err
            ):
                print(
                    "[INFO] VMM v4 VMs endpoint unavailable; falling back to v3.",
                    file=sys.stderr,
                )
                categories, cat_err = client.list_categories_v3()
                vms, vm_err = client.list_vms_v3() if not cat_err else ([], None)
                use_v4 = False
                used_api = "v3"
            else:
                use_v4 = True
                used_api = (
                    f"v4 (prism={client.prism_api_version}, vmm={client.vmm_api_version})"
                )
        else:
            vms, vm_err = [], None
            use_v4 = True
            used_api = f"v4 (prism={client.prism_api_version})"

    if cat_err:
        print(f"[ERROR] Failed to list categories ({used_api}): {cat_err}", file=sys.stderr)
        return 1
    if vm_err:
        print(f"[ERROR] Failed to list VMs ({used_api}): {vm_err}", file=sys.stderr)
        return 1

    if not args.include_system:
        categories = [c for c in categories if c.cat_type == "USER"]
    if args.key:
        allowed_keys = set(args.key)
        categories = [c for c in categories if c.key in allowed_keys]

    print(f"Fetched {len(categories)} category value(s) and {len(vms)} VM(s) via {used_api}.")

    plans, already_assigned, unmatched = build_assignment_plans(
        categories=categories,
        vms=vms,
        use_v4=use_v4,
        match_hostname_words=not args.exact_hostname_only,
    )

    total_new_assignments = sum(len(p.matches) for p in plans)
    print(
        f"Matched {total_new_assignments} new category assignment(s) across {len(plans)} VM(s); "
        f"{len(already_assigned)} already assigned; {len(unmatched)} category value(s) unmatched."
    )

    for idx, plan in enumerate(plans, start=1):
        vm_label = plan.vm.name or plan.vm.ext_id
        vm_ips = ", ".join(plan.vm.ips) or "no-ip"
        cats_desc = ", ".join(
            f"{cat.key}={cat.value} ({reason})" for cat, reason in plan.matches
        )
        print(f"  {idx:>3}. VM '{vm_label}' [{vm_ips}] <- {cats_desc}")

    failures: list[AssignmentFailure] = []
    assigned_vm_count = 0
    assigned_cat_count = 0

    if not plans:
        print("No new VM category assignments needed.")
    elif args.dry_run:
        print("\nDry run enabled; no VM updates sent.")
    else:
        if not args.yes:
            confirm = input(
                f"\nType 'ASSIGN' to attach {total_new_assignments} category(ies) "
                f"to {len(plans)} VM(s): "
            ).strip()
            if confirm != "ASSIGN":
                print("Aborted; no VMs were modified.")
                return 1

        for idx, plan in enumerate(plans, start=1):
            vm_label = plan.vm.name or plan.vm.ext_id
            cat_labels = [f"{cat.key}={cat.value}" for cat, _ in plan.matches]
            if use_v4:
                ok, err = client.associate_categories_v4(
                    vm_ext_id=plan.vm.ext_id,
                    category_ext_ids=[cat.ext_id for cat, _ in plan.matches],
                    wait_for_task=not args.no_wait,
                )
            else:
                ok, err = client.associate_categories_v3(
                    vm_uuid=plan.vm.ext_id,
                    categories_to_add=[cat for cat, _ in plan.matches],
                )

            if ok:
                assigned_vm_count += 1
                assigned_cat_count += len(plan.matches)
                print(
                    f"[{idx}/{len(plans)}] [OK] Assigned {', '.join(cat_labels)} "
                    f"to VM '{vm_label}' ({plan.vm.ext_id})."
                )
            else:
                reason = err or "Unknown error"
                failures.append(
                    AssignmentFailure(
                        vm_name=vm_label,
                        vm_uuid=plan.vm.ext_id,
                        categories=cat_labels,
                        reason=reason,
                    )
                )
                print(
                    f"[{idx}/{len(plans)}] [ERROR] Failed assigning {', '.join(cat_labels)} "
                    f"to VM '{vm_label}' ({plan.vm.ext_id}): {reason}",
                    file=sys.stderr,
                )

        print(
            f"\nSummary: assigned {assigned_cat_count} category(ies) to "
            f"{assigned_vm_count}/{len(plans)} VM(s)."
        )

    if args.report is not None:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        report_payload = {
            "api_version": used_api,
            "dry_run": args.dry_run,
            "total_categories_evaluated": len(categories),
            "total_vms_evaluated": len(vms),
            "planned_assignments": [
                {
                    "vm_name": p.vm.name,
                    "vm_uuid": p.vm.ext_id,
                    "vm_ips": p.vm.ips,
                    "categories": [
                        {
                            "key": cat.key,
                            "value": cat.value,
                            "uuid": cat.ext_id,
                            "matched_by": reason,
                        }
                        for cat, reason in p.matches
                    ],
                }
                for p in plans
            ],
            "already_assigned_count": len(already_assigned),
            "unmatched_categories": [
                {"key": c.key, "value": c.value, "uuid": c.ext_id}
                for c in unmatched
            ],
            "failures": [
                {
                    "vm_name": f.vm_name,
                    "vm_uuid": f.vm_uuid,
                    "categories": f.categories,
                    "reason": f.reason,
                }
                for f in failures
            ],
        }
        args.report.write_text(json.dumps(report_payload, indent=2), encoding="utf-8")
        print(f"Saved report to '{args.report}'.")

    if failures:
        print(f"Failed ({len(failures)}):", file=sys.stderr)
        for fail in failures:
            print(
                f"  - {fail.vm_name} ({fail.vm_uuid}) [{', '.join(fail.categories)}]: "
                f"{fail.reason}",
                file=sys.stderr,
            )
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
