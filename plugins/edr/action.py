"""Generic EDR action: ``isolate_host`` via a configurable REST endpoint.

Mirrors ``plugins/ad/action.py`` / ``plugins/entra/action.py`` in shape:
``execute`` duck-types ``action_type`` + ``params``, a missing identity is
refused before any network call, and a rejected or unreachable EDR comes back
as ``status="failed"`` with the reason -- never an unhandled exception.

The host identifier arrives in ``params["agent_id"]`` (what
``agents/narrator_planner.py`` sets for ``isolate_host``); ``hostname``/``host``
are accepted as fallbacks for a client whose pipeline carries the name instead
of the Wazuh agent id.
"""

from __future__ import annotations

from typing import Any, Optional

from plugins.edr.client import EdrConfig, configured, isolate
from plugins.edr.config import edr_config_from_env, merge_edr_config


class EdrActionPlugin:
    """Adapts the generic EDR isolation client to the ``ActionPlugin`` shape."""

    def __init__(self, cfg: Optional[EdrConfig] = None) -> None:
        self._cfg = cfg or edr_config_from_env()

    def reconfigure(self, cfg: dict) -> None:
        self._cfg = merge_edr_config(cfg, self._cfg)

    async def test_connection(self, cfg: dict) -> dict:
        """Validate the configuration WITHOUT isolating anything -- a "test"
        must never actually cut a host off the network. Confirms the endpoint
        and key are set; the real isolate call is exercised the first time a
        host is contained."""
        candidate = merge_edr_config(cfg, edr_config_from_env())
        if not configured(candidate):
            missing = [n for n, v in (("isolate_url", candidate.isolate_url), ("api_key", candidate.api_key)) if not v]
            return {"success": False, "tested": True, "detail": f"Falta configurar: {', '.join(missing)}."}
        return {
            "success": True,
            "tested": True,
            "detail": (
                f"EDR '{candidate.vendor}' configurado ({candidate.isolate_url}). "
                "El aislamiento real se valida al contener el primer host (no se prueba "
                "acá para no aislar un equipo durante una prueba)."
            ),
        }

    async def execute(self, action: Any, dry_run: bool = False) -> dict:
        import asyncio

        action_type = getattr(action, "action_type", None)
        if action_type is None and isinstance(action, dict):
            action_type = action.get("action_type")
        params = getattr(action, "params", None)
        if params is None and isinstance(action, dict):
            params = action.get("params")
        params = params or {}
        host = params.get("agent_id") or params.get("hostname") or params.get("host")

        if dry_run:
            return {"status": "simulated", "action_type": action_type, "params": params}

        if action_type != "isolate_host":
            raise ValueError(f"unsupported action_type for edr action plugin: {action_type!r}")

        if not host:
            return {
                "status": "failed",
                "ok": False,
                "action": action_type,
                "error": "missing required parameter: agent_id",
                "message": "missing required parameter: agent_id",
            }

        result = await asyncio.to_thread(isolate, self._cfg, host)
        return {
            "status": "executed" if result["ok"] else "failed",
            "ok": result["ok"],
            "action": action_type,
            "target_host": str(host),
            "message": result.get("message"),
        }


action = EdrActionPlugin()
