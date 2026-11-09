"""Named entity lists shared by the triage scorer and the guardrails.

A list groups logins or addresses the operator cares about -- the admins whose
after-hours VPN is expected, the attacker IPs to escalate, the segment a
response action must never touch. Two kinds:

- ``accounts``: logins (sAMAccountName or UPN), matched normalised (case- and
  domain-insensitive, trailing ``$`` of machine accounts stripped).
- ``ips``: individual IPs and CIDRs together; a value matches when it equals an
  entry or falls inside a CIDR entry.

Two sources:

- ``static``: entries typed by the operator.
- ``dynamic``: entries synced from a directory group (Active Directory now;
  Entra ID / Okta once those connectors exist). The members are MATERIALISED
  into the stored list, so the triage scorer checks membership synchronously --
  no live directory call on the triage hot path.

Stored in ``runtime_config`` under ``LISTS_KEY`` as ``{id: list}``.
"""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from typing import Any, Optional

LISTS_KEY = "entity_lists"

KIND_ACCOUNTS = "accounts"
KIND_IPS = "ips"
KINDS = (KIND_ACCOUNTS, KIND_IPS)

SOURCE_STATIC = "static"
SOURCE_DYNAMIC = "dynamic"
SOURCES = (SOURCE_STATIC, SOURCE_DYNAMIC)

_SLUG = re.compile(r"[^a-z0-9]+")


def slugify(name: str) -> str:
    base = _SLUG.sub("-", str(name or "").strip().lower()).strip("-")
    return base or "lista"


def normalize_account(value: Any) -> str:
    """A login reduced to its comparable core: lower-case, no domain, no
    trailing ``$`` (``LAB\\jdoe`` / ``jdoe@lab.local`` / ``JDOE`` all match)."""
    text = str(value or "").strip().lower()
    if "\\" in text:
        text = text.split("\\", 1)[1]
    if "@" in text:
        text = text.split("@", 1)[0]
    return text.rstrip("$")


def _ip(value: Any):
    try:
        return ipaddress.ip_address(str(value).strip())
    except (ValueError, TypeError):
        return None


def _net(value: Any):
    try:
        return ipaddress.ip_network(str(value).strip(), strict=False)
    except (ValueError, TypeError):
        return None


def list_contains(lst: dict, value: Any) -> bool:
    kind = (lst or {}).get("kind")
    entries = (lst or {}).get("entries") or []
    if kind == KIND_ACCOUNTS:
        target = normalize_account(value)
        return bool(target) and target in {normalize_account(e) for e in entries}
    if kind == KIND_IPS:
        ip = _ip(value)
        if ip is None:
            return False
        for entry in entries:
            net = _net(entry)
            if net is not None and ip in net:
                return True
        return False
    return False


def lists_matching(lists_by_id: dict, ids: Any, value: Any) -> list[str]:
    """Display names of the referenced lists that contain *value*."""
    out: list[str] = []
    for lid in ids or []:
        lst = lists_by_id.get(lid)
        if lst and list_contains(lst, value):
            out.append(lst.get("name") or lid)
    return out


def value_in_any(lists_by_id: dict, ids: Any, value: Any) -> bool:
    return bool(lists_matching(lists_by_id, ids, value))


def validate_entries(kind: str, entries: Any) -> list[str]:
    """Clean and validate entries for *kind*; raises ValueError on a bad one."""
    out: list[str] = []
    for raw in entries or []:
        text = str(raw or "").strip()
        if not text:
            continue
        if kind == KIND_IPS and _ip(text) is None and _net(text) is None:
            raise ValueError(f"'{text}' no es una IP ni un CIDR válido")
        if text not in out:
            out.append(text)
    return out


def normalize_list(raw: dict, *, existing: Optional[dict] = None) -> dict:
    """Validate a list payload into its stored shape. *existing* preserves the
    id and synced entries when the operator edits metadata."""
    name = str(raw.get("name") or (existing or {}).get("name") or "").strip()
    if not name:
        raise ValueError("La lista necesita un nombre")
    kind = raw.get("kind") or (existing or {}).get("kind") or KIND_ACCOUNTS
    if kind not in KINDS:
        raise ValueError(f"kind debe ser uno de {', '.join(KINDS)}")
    source = raw.get("source") or (existing or {}).get("source") or SOURCE_STATIC
    if source not in SOURCES:
        raise ValueError(f"source debe ser uno de {', '.join(SOURCES)}")
    lid = (existing or {}).get("id") or raw.get("id") or slugify(name)

    out: dict = {
        "id": lid,
        "name": name,
        "kind": kind,
        "source": source,
        "description": str(raw.get("description") or (existing or {}).get("description") or ""),
    }
    if source == SOURCE_DYNAMIC:
        dyn = raw.get("dynamic") or (existing or {}).get("dynamic") or {}
        plugin = str(dyn.get("plugin") or "")
        group = str(dyn.get("group") or "")
        if not plugin or not group:
            raise ValueError("Una lista dinámica necesita un proveedor y un grupo")
        out["dynamic"] = {"plugin": plugin, "group": group}
        # Dynamic entries come from the sync; keep what the last sync wrote
        # unless the caller explicitly passes a fresh set.
        if "entries" in raw:
            out["entries"] = validate_entries(kind, raw["entries"])
        else:
            out["entries"] = list((existing or {}).get("entries") or [])
        out["synced_at"] = (existing or {}).get("synced_at")
        out["sync_error"] = (existing or {}).get("sync_error")
    else:
        out["entries"] = validate_entries(kind, raw.get("entries", (existing or {}).get("entries") or []))
    return out


async def load_lists(config_service: Any) -> dict:
    """``{id: list}`` from storage; ``{}`` when nothing is stored or on error
    (the scorer and guardrails must degrade softly, never block an incident)."""
    if config_service is None:
        return {}
    try:
        stored = await config_service.get(LISTS_KEY, default={}) or {}
    except Exception:  # noqa: BLE001 - a missing/garbled store is just "no lists"
        return {}
    return dict(stored) if isinstance(stored, dict) else {}


async def load_lists_or_raise(config_service: Any) -> dict:
    """Like :func:`load_lists` but fail-CLOSED: a read error or a corrupt
    (non-dict) stored value RAISES instead of degrading to ``{}``.

    The block-effect guardrail path (``evaluate_guardrails_or_raise``) uses this
    so a transient store outage OR a single corrupted ``entity_lists`` row is
    treated as "cannot verify the protection lists" -> the executor refuses to
    dispatch, rather than silently letting a list-based block rule stop matching
    and an already-approved destructive action slip through."""
    if config_service is None:
        return {}
    stored = await config_service.get(LISTS_KEY, default={})  # may raise -> fail closed
    if stored is None:
        return {}
    if not isinstance(stored, dict):
        raise ValueError("entity_lists corrupto: se esperaba un dict de listas")
    return dict(stored)


async def save_lists(config_service: Any, lists_by_id: dict, updated_by: str = "system") -> None:
    await config_service.set(LISTS_KEY, dict(lists_by_id), updated_by=updated_by)


def apply_sync_result(lst: dict, members: list[str], error: Optional[str]) -> dict:
    """Return *lst* with the materialised members (or the error) recorded."""
    updated = dict(lst)
    now = datetime.now(timezone.utc).isoformat()
    if error is None:
        updated["entries"] = validate_entries(lst.get("kind", KIND_ACCOUNTS), members)
        updated["synced_at"] = now
        updated["sync_error"] = None
    else:
        updated["sync_error"] = error
        updated["synced_at"] = updated.get("synced_at")
    return updated
