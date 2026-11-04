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

import os
from typing import Any, Optional

from plugins.ad.ldap_client import LdapConfig, disable_user, force_password_change


class ADActionPlugin:
    """Adapts the ported LDAP action tools to the ``ActionPlugin`` shape."""

    def __init__(self, cfg: Optional[LdapConfig] = None) -> None:
        self._cfg = cfg or LdapConfig(
            host=os.environ.get("LDAP_HOST", "192.0.2.10"),
            port=int(os.environ.get("LDAP_PORT", "389")),
            bind_dn=os.environ.get("LDAP_BIND_DN", ""),
            bind_password=os.environ.get("LDAP_BIND_PASSWORD", ""),
            base_dn=os.environ.get("LDAP_BASE_DN", "DC=example,DC=local"),
            use_starttls=os.environ.get("LDAP_USE_STARTTLS", "true").lower() == "true",
            timeout=int(os.environ.get("LDAP_TIMEOUT", "10")),
        )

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

        if action_type == "disable_user":
            result = disable_user(self._cfg, sam)
        elif action_type == "force_password_change":
            result = force_password_change(self._cfg, sam)
        else:
            raise ValueError(f"unsupported action_type for ad action plugin: {action_type!r}")

        return {
            "status": "executed" if result.ok else "failed",
            "ok": result.ok,
            "action": result.action,
            "target_sam": result.target_sam,
            "target_dn": result.target_dn,
            "message": result.message,
        }


action = ADActionPlugin()
