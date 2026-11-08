"""AD/LDAP enricher: adapts ``ldap_client.search_user`` to the ``EnricherPlugin`` shape.

``enrich`` duck-types its ``incident`` argument (a plain dict -- see
``plugins/base.py``'s ``EnricherPlugin``) for the same reason
``WazuhEnricherPlugin.enrich`` does in ``plugins/wazuh/enricher.py``.

Two final-review fixes live here:

- **C3**: this used to read ``incident["sam"]`` -- a key nothing in the
  pipeline ever sets, so the AD lookup silently never ran and every
  ``enrich()`` returned ``{"ad_user": None}``. It now reads ``incident["user"]``,
  the same field ``plugins/wazuh/enricher.py`` reads and the only identifier
  an incident actually carries (see ``core.models.Incident.user``).

  **Known simplification:** this assumes the incident's ``user`` is already
  AD-shaped (a ``sAMAccountName``, with a UPN's ``@domain`` suffix stripped).
  That is the same bounded heuristic ``agents/narrator_planner.py`` applies
  in the other direction when it derives ``sam_account_name`` from a UPN
  prefix. Real account resolution -- UPN vs sAMAccountName vs display name,
  with mismatch detection (``ACCOUNT_RESOLUTION_MISMATCH`` in
  ``core/models.py``) -- is explicitly out of scope for this phase.
- **C2**: ``reconfigure`` accepts the operator's marketplace-stored config,
  so the directory connection is not frozen to whatever ``os.environ`` held
  at import time.
"""

from __future__ import annotations

import asyncio
from typing import Any, Optional

from ldap3 import BASE

from plugins.ad.config import ldap_config_from_env, merge_ldap_config
from plugins.ad.ldap_client import ADUser, LdapConfig, _connection, list_group_members, search_user


def _bind_probe(cfg: LdapConfig) -> str:
    """Open, STARTTLS (if configured), bind, then a BASE search of
    ``base_dn`` so a typo there fails here and not on the first real
    enrichment. Synchronous (ldap3 is); raises on any failure with the
    directory's own reason. Returns the server's reported vendor/name."""
    with _connection(cfg) as conn:
        if not conn.search(cfg.base_dn, "(objectClass=*)", search_scope=BASE, attributes=[]):
            raise RuntimeError(f"base_dn '{cfg.base_dn}' no existe o no es visible: {conn.result}")
        info = conn.server.info
        return str(getattr(info, "vendor_name", None) or getattr(info, "other", {}).get("vendorName", "") or "LDAP")


def sam_from_incident(incident: Any) -> str:
    """The best available ``sAMAccountName`` to search by, or ``""``.

    Reads the incident's ``user`` field (attribute or dict key, matching how
    the Wazuh enricher reads it) and strips a UPN's domain suffix. See this
    module's docstring for the simplification this encodes.
    """
    user = getattr(incident, "user", None)
    if user is None and isinstance(incident, dict):
        user = incident.get("user")
    return str(user or "").strip().split("@", 1)[0]


class ADEnricherPlugin:
    """Looks up the incident's involved user (by ``sAMAccountName``) in AD."""

    def __init__(self, cfg: Optional[LdapConfig] = None) -> None:
        self._cfg = cfg or ldap_config_from_env()

    def list_members(self, group: str) -> list[str]:
        """sAMAccountNames of *group* (transitive) -- for dynamic entity lists."""
        return list_group_members(self._cfg, group)

    def reconfigure(self, cfg: dict) -> None:
        """Apply the operator's marketplace-stored configuration."""
        self._cfg = merge_ldap_config(cfg, self._cfg)

    async def test_connection(self, cfg: dict) -> dict:
        """Live probe behind the marketplace's "Probar conexión": a real
        bind with the service account plus a BASE search of ``base_dn``,
        run in a worker thread (ldap3 blocks). Never raises -- the
        directory's reason (bad password, STARTTLS refused, unknown
        base_dn, unreachable host) comes back in ``detail``."""
        ldap_cfg = merge_ldap_config(cfg, ldap_config_from_env())
        target = f"{ldap_cfg.host}:{ldap_cfg.port}" + (" (STARTTLS)" if ldap_cfg.use_starttls else "")
        try:
            vendor = await asyncio.to_thread(_bind_probe, ldap_cfg)
        except Exception as exc:  # noqa: BLE001 -- LDAPException, socket, TLS, RuntimeError above
            return {
                "success": False,
                "tested": True,
                "detail": f"LDAP {target}: falló ({exc.__class__.__name__}: {exc})",
            }
        return {
            "success": True,
            "tested": True,
            "detail": f"LDAP {target}: bind ok como {ldap_cfg.bind_dn}; base_dn '{ldap_cfg.base_dn}' encontrado ({vendor})",
        }

    async def enrich(self, incident: Any) -> dict:
        sam = sam_from_incident(incident)
        ad_user: Optional[ADUser] = search_user(self._cfg, sam) if sam else None
        return {"ad_user": ad_user}


enricher = ADEnricherPlugin()
