"""Zammad action: ``create_ticket`` for an incident.

Mirrors the other action plugins in shape. The ticket's content is built from
the executor's bounded incident context (``action["incident"]`` --
``ExecutorAgent._incident_context``), which carries the title, priority,
narrative, plan and metadata. A Zammad rejection or an unreachable host comes
back as ``status="failed"`` with the reason, never an unhandled exception.
"""

from __future__ import annotations

from typing import Any, Optional

from plugins.zammad.client import ZammadConfig, configured, create_ticket, probe
from plugins.zammad.config import merge_zammad_config, zammad_config_from_env


class ZammadActionPlugin:
    """Adapts the Zammad client to the ``ActionPlugin`` shape."""

    def __init__(self, cfg: Optional[ZammadConfig] = None) -> None:
        self._cfg = cfg or zammad_config_from_env()

    def reconfigure(self, cfg: dict) -> None:
        self._cfg = merge_zammad_config(cfg, self._cfg)

    async def test_connection(self, cfg: dict) -> dict:
        """Read-only auth check (``/api/v1/users/me``) -- confirms the token
        without creating a ticket. Never raises."""
        candidate = merge_zammad_config(cfg, zammad_config_from_env())
        if not configured(candidate):
            missing = [n for n, v in (("base_url", candidate.base_url), ("api_token", candidate.api_token)) if not v]
            return {"success": False, "tested": True, "detail": f"Falta configurar: {', '.join(missing)}."}
        target = candidate.base_url
        try:
            import asyncio
            who = await asyncio.to_thread(probe, candidate)
        except Exception as exc:  # noqa: BLE001 -- httpx/HTTP error
            return {"success": False, "tested": True, "detail": f"Zammad {target}: falló ({exc.__class__.__name__}: {exc})"}
        return {"success": True, "tested": True, "detail": f"Zammad {target}: token ok como '{who}'"}

    async def execute(self, action: Any, dry_run: bool = False) -> dict:
        import asyncio

        action_type = getattr(action, "action_type", None)
        if action_type is None and isinstance(action, dict):
            action_type = action.get("action_type")
        incident = action.get("incident") if isinstance(action, dict) else getattr(action, "incident", None)

        if dry_run:
            return {"status": "simulated", "action_type": action_type, "params": (action.get("params") if isinstance(action, dict) else {}) or {}}

        if action_type != "create_ticket":
            raise ValueError(f"unsupported action_type for zammad action plugin: {action_type!r}")

        result = await asyncio.to_thread(create_ticket, self._cfg, incident or {})
        return {
            "status": "executed" if result["ok"] else "failed",
            "ok": result["ok"],
            "action": action_type,
            "ticket_number": result.get("ticket_number"),
            "ticket_id": result.get("ticket_id"),
            "message": result.get("message"),
        }


action = ZammadActionPlugin()
