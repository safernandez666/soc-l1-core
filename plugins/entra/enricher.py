"""Entra ID enricher: resolves the incident's user against Microsoft Entra ID
(Graph), the cloud analogue of ``plugins/ad/enricher.py``.

It returns its result under the SAME ``"ad_user"`` key the AD enricher uses --
deliberately, because ``agents/enrichment_agent.py`` maps that shape onto the
incident's typed ``user_context`` regardless of which plugin produced it (its
``DIRECTORY_RESULT_KEY`` is a shape contract, not a plugin id). So enabling
Entra lights up the same user-context panel on-prem AD does, for a cloud tenant.

Also exposes ``list_members(group)`` so the dynamic entity lists
(``core/entity_lists.py`` + ``api/lists.py``) can be synced from an Entra group
-- the tie-in the lists feature was built to accept ("Active Directory now;
Entra ID / Okta once those connectors exist").

Actions (disable sign-in / revoke sessions via Graph) are a deliberate
follow-up: this plugin is enricher-only, so it declares no ``action_types`` and
no MITRE coverage.
"""

from __future__ import annotations

import asyncio
from typing import Any, Optional

from plugins.entra.config import entra_config_from_env, merge_entra_config
from plugins.entra.graph_client import EntraConfig, get_user, list_group_members, probe


def user_from_incident(incident: Any) -> str:
    """The identifier to search Graph by: the incident's ``user`` field, as-is
    (a UPN, email or bare sAMAccountName). ``graph_client.get_user`` handles all
    three forms, so -- unlike the on-prem plugin -- the UPN's domain is NOT
    stripped here (``jdoe@lab.com`` is how Entra knows the account)."""
    user = getattr(incident, "user", None)
    if user is None and isinstance(incident, dict):
        user = incident.get("user")
    return str(user or "").strip()


class EntraEnricherPlugin:
    """Looks up the incident's involved user in Microsoft Entra ID."""

    def __init__(self, cfg: Optional[EntraConfig] = None) -> None:
        self._cfg = cfg or entra_config_from_env()

    def list_members(self, group: str) -> list[str]:
        """Members of *group* (transitive) -- for dynamic entity lists."""
        return list_group_members(self._cfg, group)

    def reconfigure(self, cfg: dict) -> None:
        """Apply the operator's marketplace-stored configuration."""
        self._cfg = merge_entra_config(cfg, self._cfg)

    async def test_connection(self, cfg: dict) -> dict:
        """Live probe behind the marketplace's "Probar": a real
        client-credentials token plus a read of the tenant's organization, run
        in a worker thread (httpx is sync). Never raises -- Graph's own reason
        (bad secret, consent missing, unknown tenant) comes back in ``detail``."""
        probe_cfg = merge_entra_config(cfg, entra_config_from_env())
        target = probe_cfg.tenant_id or "(sin tenant)"
        try:
            org = await asyncio.to_thread(probe, probe_cfg)
        except Exception as exc:  # noqa: BLE001 -- httpx/HTTP/RuntimeError above
            return {
                "success": False,
                "tested": True,
                "detail": f"Entra/Graph {target}: falló ({exc.__class__.__name__}: {exc})",
            }
        return {
            "success": True,
            "tested": True,
            "detail": f"Entra/Graph {target}: token ok; organización '{org}'",
        }

    async def enrich(self, incident: Any) -> dict:
        user = user_from_incident(incident)
        account = await asyncio.to_thread(get_user, self._cfg, user) if user else None
        return {"ad_user": account}


enricher = EntraEnricherPlugin()
