"""Fortinet FortiGate action plugin -- ``block_ip`` with a TTL.

Ported from the Grupo Albanesi deployment's ``FortinetBlockIPHandler``
(soc-albanesi) onto this product's plugin contract (``plugins/base.py``).

How a block works on the firewall (FortiGate REST API v2, ``/api/v2/cmdb``):

1. An address object ``SOAR_<ip>`` (``<ip>/32``) is created idempotently.
   FortiGate address objects have no native expiry, so the block's expiry
   (ISO-8601, UTC) travels in the object's ``comment`` -- the firewall
   itself is the only state store; nothing has to be remembered here.
2. That object is added as a member of a pre-provisioned address group
   (default ``SOAR_Blocklist``) that a DENY firewall policy already
   references. The admin wires the group into a deny policy ONCE; this
   plugin only ever manages the group's membership.
3. ``maintain()`` (called periodically by ``agents/runner.py`` for every
   enabled action plugin that exposes it) removes each member whose comment
   expiry is in the past and deletes its address object.

A missing TTL means the configured default (24h), never "forever": an IP
may be reassigned to a legitimate customer a week later. A permanent block
must be asked for explicitly with ``ttl_seconds = -1``.

``dry_run`` simulates (no API call) so shadow mode validates the whole
decision path without cutting anything. In real mode an unconfigured
plugin (no url/token) fails honestly -- no success is ever reported for an
action that did nothing.
"""

from __future__ import annotations

import os
from datetime import UTC, datetime, timedelta
from typing import Any, Optional

import httpx
import structlog

from plugins.base import pick_config

logger = structlog.get_logger()

_ADDR_NAME_FMT = "SOAR_{ip}"
_COMMENT_PREFIX = "auto-block SOC L1; expires="
_TTL_NEVER = -1


def _resolve_ttl(raw: Any, default: int) -> int:
    """Coerce a plan's ``ttl_seconds`` to an effective TTL in seconds.

    Absent, unparseable or ``0`` -> *default*. Only an explicit ``-1`` means
    "never expires".
    """
    try:
        ttl = int(raw)
    except (TypeError, ValueError):
        return default
    if ttl == _TTL_NEVER:
        return _TTL_NEVER
    return ttl if ttl > 0 else default


def _ttl_label(ttl_seconds: int) -> str:
    if ttl_seconds == _TTL_NEVER:
        return "sin vencimiento"
    if ttl_seconds % 3600 == 0:
        return f"{ttl_seconds // 3600}h"
    return f"{ttl_seconds}s"


def _missing_parameter(name: str, action_type: Any, params: dict) -> dict:
    """Same structured refusal shape as ``plugins/wazuh/action.py``."""
    logger.error(
        "action_missing_required_parameter",
        action_type=action_type,
        parameter=name,
        params=sorted(params),
    )
    return {
        "status": "failed",
        "ok": False,
        "error": f"missing required parameter: {name}",
    }


class FortiGateClient:
    """Thin async client over the FortiGate REST API for the blocklist group.

    ``transport`` is only for tests (``httpx.MockTransport``); production
    leaves it ``None``.
    """

    def __init__(
        self,
        url: str,
        token: str,
        address_group: str = "SOAR_Blocklist",
        vdom: str = "root",
        verify_ssl: bool = False,
        timeout: float = 15.0,
        transport: Optional[httpx.AsyncBaseTransport] = None,
    ) -> None:
        self.url = url.rstrip("/")
        self.token = token
        self.address_group = address_group
        self.vdom = vdom
        self.verify_ssl = verify_ssl
        self.timeout = timeout
        self._transport = transport

    @property
    def configured(self) -> bool:
        return bool(self.url and self.token)

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            base_url=self.url,
            headers={"Authorization": f"Bearer {self.token}"},
            params={"vdom": self.vdom},
            verify=self.verify_ssl,
            timeout=self.timeout,
            transport=self._transport,
        )

    async def _members(self, client: httpx.AsyncClient) -> list[dict]:
        resp = await client.get(f"/api/v2/cmdb/firewall/addrgrp/{self.address_group}")
        resp.raise_for_status()
        return list(resp.json()["results"][0].get("member", []))

    async def block(self, ip: str, ttl_seconds: int) -> dict:
        addr_name = _ADDR_NAME_FMT.format(ip=ip)
        expiry = (
            (datetime.now(UTC) + timedelta(seconds=ttl_seconds)).isoformat(timespec="seconds")
            if ttl_seconds > 0
            else "never"
        )
        async with self._client() as client:
            # POST answers 500 (-5, duplicate) when the object already exists:
            # that is idempotent success, not a failure.
            resp = await client.post(
                "/api/v2/cmdb/firewall/address",
                json={
                    "name": addr_name,
                    "type": "ipmask",
                    "subnet": f"{ip} 255.255.255.255",
                    "comment": f"{_COMMENT_PREFIX}{expiry}",
                },
            )
            if resp.status_code not in (200, 500):
                resp.raise_for_status()

            members = await self._members(client)
            if not any(m.get("name") == addr_name for m in members):
                members.append({"name": addr_name})
                put = await client.put(
                    f"/api/v2/cmdb/firewall/addrgrp/{self.address_group}",
                    json={"member": members},
                )
                put.raise_for_status()
        return {"address": addr_name, "expires_at": expiry}

    async def unblock(self, ip: str) -> None:
        """Remove *ip* from the group and delete its address object."""
        addr_name = _ADDR_NAME_FMT.format(ip=ip)
        async with self._client() as client:
            members = [m for m in await self._members(client) if m.get("name") != addr_name]
            put = await client.put(
                f"/api/v2/cmdb/firewall/addrgrp/{self.address_group}",
                json={"member": members},
            )
            put.raise_for_status()
            await client.delete(f"/api/v2/cmdb/firewall/address/{addr_name}")

    async def reap_expired(self, now: Optional[datetime] = None) -> list[str]:
        """Lift every ``SOAR_*`` member whose comment expiry is in the past.

        Self-contained: the expiry is read back from the firewall, so this
        needs no local state. Returns the IPs unblocked.
        """
        now = now or datetime.now(UTC)
        unblocked: list[str] = []
        async with self._client() as client:
            names = [m.get("name") for m in await self._members(client)]
            expired: list[str] = []
            for name in names:
                if not name or not name.startswith("SOAR_"):
                    continue
                obj = await client.get(f"/api/v2/cmdb/firewall/address/{name}")
                if obj.status_code != 200:
                    continue
                comment = str(obj.json()["results"][0].get("comment", ""))
                if not comment.startswith(_COMMENT_PREFIX):
                    continue
                expiry_raw = comment[len(_COMMENT_PREFIX):].strip()
                if expiry_raw == "never":
                    continue
                try:
                    expiry = datetime.fromisoformat(expiry_raw)
                except ValueError:
                    continue
                if expiry <= now:
                    expired.append(name[len("SOAR_"):])
        for ip in expired:
            await self.unblock(ip)
            unblocked.append(ip)
            logger.info("fortigate_block_reaped", ip=ip)
        return unblocked

    async def probe(self) -> dict:
        """Live check for the marketplace: token accepted and the blocklist
        group exists. Never raises."""
        target = f"{self.url} (vdom {self.vdom}, grupo {self.address_group})"
        try:
            async with self._client() as client:
                resp = await client.get(f"/api/v2/cmdb/firewall/addrgrp/{self.address_group}")
        except Exception as exc:  # noqa: BLE001 -- unreachable, TLS, timeout
            return {"success": False, "detail": f"FortiGate {target}: no se pudo conectar ({exc.__class__.__name__}: {exc})"}
        if resp.status_code in (401, 403):
            return {"success": False, "detail": f"FortiGate {target}: HTTP {resp.status_code} -- token rechazado o sin permisos"}
        if resp.status_code == 404:
            return {
                "success": False,
                "detail": (
                    f"FortiGate {target}: el grupo de direcciones no existe. Crearlo y referenciarlo "
                    "en una política DENY; este plugin sólo administra sus miembros."
                ),
            }
        if resp.status_code != 200:
            return {"success": False, "detail": f"FortiGate {target}: HTTP {resp.status_code}"}
        members = resp.json().get("results", [{}])[0].get("member", [])
        blocked = sum(1 for m in members if str(m.get("name", "")).startswith("SOAR_"))
        return {"success": True, "detail": f"FortiGate {target}: ok, {blocked} IP(s) bloqueadas actualmente"}


class FortinetActionPlugin:
    """Adapts ``FortiGateClient`` to the ``ActionPlugin`` shape (``block_ip``)."""

    def __init__(self, client: Optional[FortiGateClient] = None) -> None:
        env = os.environ.get
        self._client = client or FortiGateClient(
            url=env("FORTIGATE_API_URL", ""),
            token=env("FORTIGATE_API_TOKEN", ""),
            address_group=env("FORTIGATE_ADDRESS_GROUP", "SOAR_Blocklist"),
            vdom=env("FORTIGATE_VDOM", "root"),
            verify_ssl=env("FORTIGATE_VERIFY_SSL", "false").lower() == "true",
            timeout=float(env("FORTIGATE_TIMEOUT", "15")),
        )
        self._default_ttl = int(env("FORTIGATE_BLOCK_TTL_SECONDS", "86400"))

    def reconfigure(self, cfg: dict) -> None:
        """Rebuild the client from the operator's override (see plugin.yaml);
        an unset field keeps its current, environment-derived value."""
        current = self._client
        self._client = FortiGateClient(
            url=str(pick_config(cfg, "url", current.url)),
            token=str(pick_config(cfg, "token", current.token)),
            address_group=str(pick_config(cfg, "address_group", current.address_group)),
            vdom=str(pick_config(cfg, "vdom", current.vdom)),
            verify_ssl=bool(pick_config(cfg, "verify_ssl", current.verify_ssl)),
            timeout=float(pick_config(cfg, "timeout", current.timeout)),
            transport=current._transport,
        )
        self._default_ttl = int(pick_config(cfg, "default_ttl_seconds", self._default_ttl))

    async def execute(self, action: Any, dry_run: bool = False) -> dict:
        action_type = getattr(action, "action_type", None)
        if action_type is None and isinstance(action, dict):
            action_type = action.get("action_type")
        params = getattr(action, "params", None)
        if params is None and isinstance(action, dict):
            params = action.get("params")
        params = params or {}

        if action_type != "block_ip":
            raise ValueError(f"unsupported action_type for fortinet action plugin: {action_type!r}")

        ip = params.get("ip")
        if not ip:
            return _missing_parameter("ip", action_type, params)
        ttl_seconds = _resolve_ttl(params.get("ttl_seconds"), self._default_ttl)

        if dry_run:
            return {"status": "simulated", "action_type": action_type, "params": params, "ttl_seconds": ttl_seconds}

        if not self._client.configured:
            return {
                "status": "failed",
                "ok": False,
                "error": "fortigate_not_configured",
                "message": f"FortiGate sin configurar (faltan url/token): no se puede bloquear {ip}",
            }

        try:
            result = await self._client.block(ip, ttl_seconds)
        except httpx.HTTPError as exc:
            logger.error("fortigate_block_ip_failed", ip=ip, error=str(exc))
            return {
                "status": "failed",
                "ok": False,
                "error": str(exc),
                "message": f"FortiGate rechazó el bloqueo de {ip}: {exc}",
            }

        logger.info("fortigate_block_ip_ok", ip=ip, ttl=ttl_seconds, group=self._client.address_group)
        return {
            "status": "executed",
            "ok": True,
            "ip": ip,
            "ttl_seconds": ttl_seconds,
            "expires_at": result["expires_at"],
            "address_group": self._client.address_group,
            "message": f"IP {ip} bloqueada en FortiGate ({self._client.address_group}, TTL {_ttl_label(ttl_seconds)})",
        }

    async def test_connection(self, cfg: dict) -> dict:
        """Live probe for the marketplace's "Probar conexión" (duck-typed
        hook in api/marketplace.py): built from *cfg* -- the merged
        effective config -- not from this instance, so what the operator
        just typed is what gets tested."""
        client = FortiGateClient(
            url=str(cfg.get("url") or ""),
            token=str(cfg.get("token") or ""),
            address_group=str(cfg.get("address_group") or "SOAR_Blocklist"),
            vdom=str(cfg.get("vdom") or "root"),
            verify_ssl=bool(cfg.get("verify_ssl", False)),
            timeout=float(cfg.get("timeout") or 15),
            transport=self._client._transport,
        )
        result = await client.probe()
        return {"tested": True, **result}

    async def maintain(self, dry_run: bool = False) -> dict:
        """Periodic upkeep (``agents/runner.py``): lift expired blocks. In
        dry run nothing was ever blocked, so there is nothing to lift."""
        if dry_run or not self._client.configured:
            return {"status": "skipped", "reason": "dry_run" if dry_run else "not_configured"}
        unblocked = await self._client.reap_expired()
        return {"status": "executed", "unblocked": unblocked}


action = FortinetActionPlugin()
