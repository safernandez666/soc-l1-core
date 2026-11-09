"""Entra ID action: adapts ``disable_user`` / ``reset_password`` to the
``ActionPlugin`` shape, via Microsoft Graph -- the cloud analogue of
``plugins/ad/action.py``.

``execute`` duck-types its ``action`` argument (``action_type`` + ``params``)
exactly like the AD and Wazuh action plugins. The identity to act on arrives
in ``params["sam_account_name"]`` (the UPN's local part -- what
``agents/narrator_planner.py`` sets); ``graph_client`` resolves it to the
user's object id before writing, so a bare login still targets the right
cloud account.

Action mapping (ported from soc-albanesi, which runs Entra identity response
in production):
- ``disable_user``   -> ``accountEnabled=false``.
- ``reset_password`` -> ``revokeSignInSessions`` (force re-auth everywhere).
  A full credential reset for a cloud account needs an admin workflow; this is
  the standard containment equivalent, the same choice the AD plugin makes
  (``reset_password`` -> "must change at next logon") for the same reason.

A write that Graph rejects, or an identity the tenant does not know, comes back
as ``status="failed", ok=False`` with the reason -- never an unhandled
exception -- matching the guarantee ``plugins/ad/action.py`` makes.
"""

from __future__ import annotations

from typing import Any, Optional

from plugins.entra.config import entra_config_from_env, merge_entra_config
from plugins.entra.graph_client import EntraConfig, disable_user, revoke_sessions

# Action types this plugin accepts. ``reset_password`` is the
# ``core.models.ActionType`` value the planner emits; here it maps to
# ``revokeSignInSessions`` (see module docstring).
_SUPPORTED = ("disable_user", "reset_password")


class EntraActionPlugin:
    """Adapts the Graph write tools to the ``ActionPlugin`` shape."""

    def __init__(self, cfg: Optional[EntraConfig] = None) -> None:
        self._cfg = cfg or entra_config_from_env()

    def reconfigure(self, cfg: dict) -> None:
        """Apply the operator's marketplace-stored configuration."""
        self._cfg = merge_entra_config(cfg, self._cfg)

    async def execute(self, action: Any, dry_run: bool = False) -> dict:
        import asyncio

        action_type = getattr(action, "action_type", None)
        if action_type is None and isinstance(action, dict):
            action_type = action.get("action_type")
        params = getattr(action, "params", None)
        if params is None and isinstance(action, dict):
            params = action.get("params")
        params = params or {}
        user = params.get("sam_account_name")

        if dry_run:
            return {"status": "simulated", "action_type": action_type, "params": params}

        if action_type not in _SUPPORTED:
            raise ValueError(f"unsupported action_type for entra action plugin: {action_type!r}")

        # Refuse before calling Graph (same discipline as the AD plugin): acting
        # on a missing identity is a pointless call whose result reads like a
        # real answer. Say which parameter is missing instead.
        if not user:
            return {
                "status": "failed",
                "ok": False,
                "action": action_type,
                "error": "missing required parameter: sam_account_name",
                "message": "missing required parameter: sam_account_name",
            }

        if action_type == "disable_user":
            result = await asyncio.to_thread(disable_user, self._cfg, user)
        else:
            result = await asyncio.to_thread(revoke_sessions, self._cfg, user)

        return {
            "status": "executed" if result["ok"] else "failed",
            "ok": result["ok"],
            "action": action_type,
            "target_upn": result.get("upn"),
            "message": result.get("message"),
        }


action = EntraActionPlugin()
