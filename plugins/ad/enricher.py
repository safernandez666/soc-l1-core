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

from typing import Any, Optional

from plugins.ad.config import ldap_config_from_env, merge_ldap_config
from plugins.ad.ldap_client import ADUser, LdapConfig, search_user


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

    def reconfigure(self, cfg: dict) -> None:
        """Apply the operator's marketplace-stored configuration."""
        self._cfg = merge_ldap_config(cfg, self._cfg)

    async def enrich(self, incident: Any) -> dict:
        sam = sam_from_incident(incident)
        ad_user: Optional[ADUser] = search_user(self._cfg, sam) if sam else None
        return {"ad_user": ad_user}


enricher = ADEnricherPlugin()
