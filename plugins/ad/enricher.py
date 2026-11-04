"""AD/LDAP enricher: adapts ``ldap_client.search_user`` to the ``EnricherPlugin`` shape.

``enrich`` duck-types its ``incident`` argument for the same reason
``WazuhEnricherPlugin.enrich`` does in ``plugins/wazuh/enricher.py``: no
shared ``Incident`` model exists yet in this repo (see
``plugins/base.py``'s deviation note).
"""

from __future__ import annotations

import os
from typing import Any, Optional

from plugins.ad.ldap_client import ADUser, LdapConfig, search_user


class ADEnricherPlugin:
    """Looks up the incident's involved user (by ``sAMAccountName``) in AD."""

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

    async def enrich(self, incident: Any) -> dict:
        sam = getattr(incident, "sam", None)
        if sam is None and isinstance(incident, dict):
            sam = incident.get("sam")

        ad_user: Optional[ADUser] = search_user(self._cfg, sam) if sam else None
        return {"ad_user": ad_user}


enricher = ADEnricherPlugin()
