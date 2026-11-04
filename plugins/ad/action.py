"""AD/LDAP action: adapts ``disable_user``/``force_password_change`` to the
``ActionPlugin`` shape.

``execute`` duck-types its ``action`` argument (``action_type`` + ``params``)
for the same reason ``WazuhActionPlugin.execute`` does in
``plugins/wazuh/action.py``: no shared ``ResponseAction``/``ExecutedAction``
model exists yet in this repo (see ``plugins/base.py``'s deviation note).

Review Focus item 3 (binding, from the phase-1 plan): disabling or
force-password-changing a ``sAMAccountName`` that doesn't exist must come
back as ``ok=False`` with a clear message, never an unhandled LDAP
exception. ``ldap_client.disable_user``/``force_password_change`` already
guarantee this (they search first and return an ``ok=False,
message="user not found"`` ``LdapActionResult`` instead of raising when the
search comes back empty) -- this adapter is a thin pass-through and
preserves that guarantee rather than re-implementing it.
"""

from __future__ import annotations

from typing import Any, Optional

from plugins.ad.config import ldap_config_from_env, merge_ldap_config
from plugins.ad.ldap_client import LdapConfig, disable_user, force_password_change

# Action types this plugin accepts, mapped to the LDAP tool that performs
# them. ``reset_password`` is the ``core.models.ActionType`` value the
# planner emits (and what this plugin's ``plugin.yaml`` declares in
# ``action_types``); ``force_password_change`` is the plugin's own native
# name for the same operation and is kept as an accepted synonym. AD has no
# "set a new password" primitive here -- a reset is expressed as
# ``pwdLastSet=0``, i.e. "must change at next logon".
_PASSWORD_ACTIONS = ("reset_password", "force_password_change")


class ADActionPlugin:
    """Adapts the ported LDAP action tools to the ``ActionPlugin`` shape.

    ``reconfigure`` (finding C2) accepts the operator's marketplace-stored
    configuration, so the directory connection is not frozen to whatever
    ``os.environ`` held when this module was imported.
    """

    def __init__(self, cfg: Optional[LdapConfig] = None) -> None:
        self._cfg = cfg or ldap_config_from_env()

    def reconfigure(self, cfg: dict) -> None:
        """Apply the operator's marketplace-stored configuration."""
        self._cfg = merge_ldap_config(cfg, self._cfg)

    async def execute(self, action: Any, dry_run: bool = False) -> dict:
        action_type = getattr(action, "action_type", None)
        if action_type is None and isinstance(action, dict):
            action_type = action.get("action_type")
        params = getattr(action, "params", None)
        if params is None and isinstance(action, dict):
            params = action.get("params")
        params = params or {}
        sam = params.get("sam_account_name")

        if dry_run:
            return {"status": "simulated", "action_type": action_type, "params": params}

        if action_type not in ("disable_user", *_PASSWORD_ACTIONS):
            raise ValueError(f"unsupported action_type for ad action plugin: {action_type!r}")

        # Refuse before binding to the directory (finding C4): searching for
        # a ``None`` sAMAccountName is a pointless round trip whose
        # "user not found" result reads like a real answer about a real
        # account. Say which parameter is missing instead.
        if not sam:
            return {
                "status": "failed",
                "ok": False,
                "action": action_type,
                "error": "missing required parameter: sam_account_name",
                "message": "missing required parameter: sam_account_name",
            }

        if action_type == "disable_user":
            result = disable_user(self._cfg, sam)
        else:
            result = force_password_change(self._cfg, sam)

        return {
            "status": "executed" if result.ok else "failed",
            "ok": result.ok,
            "action": result.action,
            "target_sam": result.target_sam,
            "target_dn": result.target_dn,
            "message": result.message,
        }


action = ADActionPlugin()
