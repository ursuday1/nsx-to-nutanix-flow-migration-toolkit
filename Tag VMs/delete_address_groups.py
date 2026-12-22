#!/usr/bin/env python3
"""Delete all Nutanix Flow Network Security Address Groups from Prism Central.

Supports Nutanix Flow Microsegmentation v4 APIs (`v4.2`, `v4.1`, `v4.0`, etc. via
auto-detection) with pagination and async task tracking, and falls back to the
v3 `address_groups` API when needed.
"""

from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass
import getpass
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

DEFAULT_PC_PORT = 9440
DEFAULT_MICROSEG_API_VERSION = "v4.2"
DEFAULT_PRISM_API_VERSION = "v4.2"
MICROSEG_API_CANDIDATES = ("v4.2", "v4.1", "v4.0", "v4.0.b1", "v4.0.a2")
PRISM_TASK_API_CANDIDATES = ("v4.2", "v4.1", "v4.0", "v4.0.b1", "v4.0.a2")


@dataclass(frozen=True)
class AddressGroupItem:
    """Normalized representation of a Nutanix Flow Address Group."""

    uuid: str
    name: str
    description: str
    is_system_defined: bool
    raw: dict


@dataclass(frozen=True)
class DeleteFailure:
    """Details of an Address Group that failed to delete."""

    uuid: str
    name: str
    reason: str


def normalize_address_group(ag: dict) -> AddressGroupItem:
    """Normalize a v4 or v3 AddressGroup payload into uniform fields."""
    if "spec" in ag or "status" in ag:
        spec = ag.get("spec") or ag.get("status") or {}
        metadata = ag.get("metadata") or {}
        return AddressGroupItem(
            uuid=str(metadata.get("uuid", "")).strip(),
            name=str(spec.get("name", "")).strip(),
            description=str(spec.get("description", "") or "").strip(),
            is_system_defined=bool(spec.get("system_defined", False)),
            raw=ag,
        )

    return AddressGroupItem(
        uuid=str(ag.get("extId", "")).strip(),
        name=str(ag.get("name", "")).strip(),
        description=str(ag.get("description", "") or "").strip(),
        is_system_defined=bool(ag.get("isSystemDefined", False)),
        raw=ag,
    )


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


def format_error_reason(status: int, body: str) -> str:
    """Format an HTTP status or transport error into a concise reason string."""
    detail = body.strip() or "No response details"
    if status == 0:
        return f"Request error: {detail}"
    return f"HTTP {status}: {detail}"


class NutanixAddressGroupDeleter:
    """Minimal Nutanix Prism Central REST client for listing and deleting Address Groups."""

    def __init__(
        self,
        host: str,
        username: str,
        password: str,
        port: int = DEFAULT_PC_PORT,
        microseg_api_version: str = DEFAULT_MICROSEG_API_VERSION,
        prism_api_version: str = DEFAULT_PRISM_API_VERSION,
        verify_ssl: bool = False,
        timeout: int = 60,
        max_retries: int = 3,
    ) -> None:
        self.base_url = f"https://{host}:{port}"
        self.microseg_api_version = microseg_api_version
        self.prism_api_version = prism_api_version
        self.timeout = timeout
        self.max_retries = max_retries
        self._detected_prism_version: str | None = None
        self._prism_probe_done = False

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

    def detect_microseg_version(self) -> tuple[str | None, int, str]:
        """Probe Flow v4 Address Groups API versions and return the first working one."""
        candidates = list(
            dict.fromkeys([self.microseg_api_version, *MICROSEG_API_CANDIDATES])
        )
        last_status, last_body = 0, ""
        for ver in candidates:
            status, body, _ = self._request(
                "GET", f"/api/microseg/{ver}/config/address-groups?$limit=1"
            )
            last_status, last_body = status, body
            if status == 200:
                self.microseg_api_version = ver
                return ver, status, body
            if status in (0, 401, 403):
                return None, status, body
        return None, last_status, last_body

    def detect_prism_task_version(self) -> str | None:
        """Probe Prism v4 Tasks API versions and cache the working one."""
        if self._prism_probe_done:
            return self._detected_prism_version
        self._prism_probe_done = True

        candidates = list(
            dict.fromkeys([self.prism_api_version, *PRISM_TASK_API_CANDIDATES])
        )
        for ver in candidates:
            status, _, _ = self._request(
                "GET", f"/api/prism/{ver}/config/tasks?$limit=1"
            )
            if status == 200:
                self.prism_api_version = ver
                self._detected_prism_version = ver
                return ver
            if status in (401, 403):
                self._detected_prism_version = ver
                return ver
        return None

    def list_address_groups_v4(
        self,
        odata_filter: str = "",
        limit: int = 100,
    ) -> tuple[list[dict], str | None]:
        """Fetch all address groups via paginated Prism v4 GET."""
        ver, probe_status, probe_body = self.detect_microseg_version()
        if not ver:
            return [], format_error_reason(probe_status, probe_body)

        all_items: list[dict] = []
        page = 0
        while True:
            params: dict[str, object] = {"$page": page, "$limit": limit}
            if odata_filter:
                params["$filter"] = odata_filter
            query = urllib.parse.urlencode(params, quote_via=urllib.parse.quote)
            status, body, _ = self._request(
                "GET", f"/api/microseg/{ver}/config/address-groups?{query}"
            )
            if status != 200:
                return all_items, format_error_reason(status, body)

            try:
                parsed = json.loads(body)
            except json.JSONDecodeError as exc:
                return all_items, f"Invalid JSON response: {exc}"

            data = parsed.get("data")
            if not isinstance(data, list) or not data:
                break
            all_items.extend(data)
            if not _v4_has_more_pages(parsed, len(data), len(all_items), limit):
                break
            page += 1

        return all_items, None

    def list_address_groups_v3(self, length: int = 100) -> tuple[list[dict], str | None]:
        """Fetch all address groups via paginated Prism v3 POST list."""
        all_entities: list[dict] = []
        offset = 0
        while True:
            status, body, _ = self._request(
                "POST",
                "/api/nutanix/v3/address_groups/list",
                {"kind": "address_group", "offset": offset, "length": length},
            )
            if status != 200:
                return all_entities, format_error_reason(status, body)

            try:
                parsed = json.loads(body)
            except json.JSONDecodeError as exc:
                return all_entities, f"Invalid JSON response: {exc}"

            entities = parsed.get("entities")
            if not isinstance(entities, list) or not entities:
                break
            all_entities.extend(entities)
            offset += len(entities)
            if not _v3_has_more_pages(parsed, len(entities), offset, length):
                break

        return all_entities, None

    def _get_address_group_etag_v4(self, ext_id: str) -> str | None:
        encoded_id = urllib.parse.quote(ext_id, safe="")
        status, body, headers = self._request(
            "GET",
            f"/api/microseg/{self.microseg_api_version}/config/address-groups/{encoded_id}",
        )
        if status != 200:
            return None
        etag = headers.get("etag")
        if etag:
            return etag
        try:
            data = json.loads(body).get("data") or {}
            reserved = data.get("$reserved") or {}
            if "ETag" in reserved and reserved["ETag"] is not None:
                return f'"{reserved["ETag"]}"'
        except json.JSONDecodeError:
            pass
        return None

    def wait_for_task(
        self, task_ext_id: str, timeout_seconds: int = 60
    ) -> tuple[bool, str | None]:
        """Poll Prism v4 task endpoint until completion.

        Returns `(True, None)` on success or `(False, reason)` on failure/timeout.
        """
        ver = self.detect_prism_task_version() or self.prism_api_version
        encoded_task = urllib.parse.quote(task_ext_id, safe="")
        deadline = time.monotonic() + timeout_seconds
        while time.monotonic() < deadline:
            status, body, _ = self._request(
                "GET", f"/api/prism/{ver}/config/tasks/{encoded_task}"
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

    def delete_address_group_v4(
        self, ext_id: str, wait_for_task: bool = True
    ) -> tuple[bool, str | None]:
        """Delete a single Address Group via Flow v4 DELETE."""
        encoded_id = urllib.parse.quote(ext_id, safe="")
        path = f"/api/microseg/{self.microseg_api_version}/config/address-groups/{encoded_id}"

        status, body, _ = self._request("DELETE", path)
        if status in (412, 428) or (
            status == 400 and ("if-match" in body.lower() or "etag" in body.lower())
        ):
            etag = self._get_address_group_etag_v4(ext_id)
            if etag:
                status, body, _ = self._request(
                    "DELETE", path, extra_headers={"If-Match": etag}
                )

        if status not in (200, 202, 204):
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

    def delete_address_group_v3(self, group_uuid: str) -> tuple[bool, str | None]:
        """Delete a single Address Group via Prism v3 DELETE."""
        encoded_id = urllib.parse.quote(group_uuid, safe="")
        status, body, _ = self._request(
            "DELETE", f"/api/nutanix/v3/address_groups/{encoded_id}"
        )
        if status in (200, 202, 204):
            return True, None
        return False, format_error_reason(status, body)


def parse_args(argv: Iterable[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Delete all Nutanix Flow Network Security Address Groups from Prism Central."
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
        "--microseg-api-version",
        default=DEFAULT_MICROSEG_API_VERSION,
        help=f"Flow Microseg v4 version path (default: {DEFAULT_MICROSEG_API_VERSION})",
    )
    parser.add_argument(
        "--prism-api-version",
        default=DEFAULT_PRISM_API_VERSION,
        help=f"Prism v4 Tasks API version path (default: {DEFAULT_PRISM_API_VERSION})",
    )
    parser.add_argument(
        "--filter",
        default="",
        help="Optional OData $filter for v4 listing (e.g. \"startswith(name, 'ag_')\")",
    )
    parser.add_argument(
        "--name-prefix",
        default="",
        help="Optional case-sensitive prefix filter on Address Group names before deletion",
    )
    parser.add_argument(
        "--include-system",
        action="store_true",
        help="Attempt to delete system-defined Address Groups as well (skipped by default)",
    )
    parser.add_argument(
        "--backup",
        type=Path,
        default=None,
        help="Optional file path to save fetched Address Groups JSON before deleting",
    )
    parser.add_argument(
        "--no-wait",
        action="store_true",
        help="Do not poll Prism v4 async tasks after submitting each DELETE",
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
        help="List Address Groups that would be deleted without sending DELETE requests",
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

    client = NutanixAddressGroupDeleter(
        host=pc_host,
        username=username,
        password=password,
        port=args.pc_port,
        microseg_api_version=args.microseg_api_version,
        prism_api_version=args.prism_api_version,
        verify_ssl=args.verify_ssl,
    )

    if args.api_version == "v3":
        raw_groups, err = client.list_address_groups_v3()
        used_api = "v3"
        use_v4 = False
    else:
        raw_groups, err = client.list_address_groups_v4(odata_filter=args.filter)
        if err and args.api_version == "auto" and ("HTTP 404" in err or "HTTP 405" in err):
            print(
                "[INFO] Flow v4 address-groups endpoint unavailable; falling back to v3.",
                file=sys.stderr,
            )
            raw_groups, err = client.list_address_groups_v3()
            used_api = "v3"
            use_v4 = False
        else:
            used_api = f"v4 ({client.microseg_api_version})"
            use_v4 = True

    if err:
        print(f"[ERROR] Failed to list address groups ({used_api}): {err}", file=sys.stderr)
        return 1

    if args.backup is not None:
        args.backup.parent.mkdir(parents=True, exist_ok=True)
        backup_payload = {
            "api_version": used_api,
            "count": len(raw_groups),
            "address_groups": raw_groups,
        }
        args.backup.write_text(json.dumps(backup_payload, indent=2), encoding="utf-8")
        print(f"Saved backup of {len(raw_groups)} address group(s) to '{args.backup}'.")

    normalized = [normalize_address_group(g) for g in raw_groups]
    if args.name_prefix:
        normalized = [g for g in normalized if g.name.startswith(args.name_prefix)]

    targets: list[AddressGroupItem] = []
    skipped_system: list[AddressGroupItem] = []
    skipped_no_uuid: list[AddressGroupItem] = []
    for item in normalized:
        if not item.uuid:
            skipped_no_uuid.append(item)
        elif item.is_system_defined and not args.include_system:
            skipped_system.append(item)
        else:
            targets.append(item)

    print(f"Found {len(targets)} address group(s) to delete via {used_api}.")
    if skipped_system:
        print(f"Skipping {len(skipped_system)} system-defined address group(s).")
    if skipped_no_uuid:
        print(
            f"Skipping {len(skipped_no_uuid)} address group(s) missing UUID/extId.",
            file=sys.stderr,
        )

    if not targets:
        print("No address groups to delete.")
        return 0

    for idx, item in enumerate(targets, start=1):
        print(f"  {idx:>3}. {item.name or '(unnamed)'} | uuid={item.uuid}")

    if args.dry_run:
        print("\nDry run enabled; no DELETE requests sent.")
        return 0

    if not args.yes:
        confirm = input(
            f"\nType 'DELETE' to permanently delete {len(targets)} address group(s): "
        ).strip()
        if confirm != "DELETE":
            print("Aborted; no address groups were deleted.")
            return 1

    deleted = 0
    failures: list[DeleteFailure] = []
    for idx, item in enumerate(targets, start=1):
        label = item.name or item.uuid
        if use_v4:
            ok, del_err = client.delete_address_group_v4(
                item.uuid, wait_for_task=not args.no_wait
            )
        else:
            ok, del_err = client.delete_address_group_v3(item.uuid)

        if ok:
            deleted += 1
            print(f"[{idx}/{len(targets)}] [OK] Deleted '{label}' ({item.uuid}).")
        else:
            reason = del_err or "Unknown error"
            failures.append(DeleteFailure(uuid=item.uuid, name=label, reason=reason))
            print(
                f"[{idx}/{len(targets)}] [ERROR] Failed to delete '{label}' ({item.uuid}): {reason}",
                file=sys.stderr,
            )

    print(f"\nSummary: deleted {deleted}/{len(targets)} address group(s).")
    if failures:
        print(f"Failed ({len(failures)}):", file=sys.stderr)
        for fail in failures:
            print(f"  - {fail.name} ({fail.uuid}): {fail.reason}", file=sys.stderr)
        print(
            "\nNote: Address groups still referenced by a Flow Security Policy cannot be "
            "deleted until the policy rule reference is removed or the policy is deleted.",
            file=sys.stderr,
        )
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
