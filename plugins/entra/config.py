"""How the Entra plugin's ``EntraConfig`` is resolved at runtime -- the same
precedence (operator override > environment > manifest default) and the same
``pick_config`` discipline ``plugins/ad/config.py`` uses, so the enricher's
Graph connection follows the marketplace form without a restart (finding C2).
"""

from __future__ import annotations

import os

from plugins.base import pick_config
from plugins.entra.graph_client import EntraConfig


def entra_config_from_env() -> EntraConfig:
    """The env-derived default connection settings (``ENTRA_*``)."""
    return EntraConfig(
        tenant_id=os.environ.get("ENTRA_TENANT_ID", ""),
        client_id=os.environ.get("ENTRA_CLIENT_ID", ""),
        client_secret=os.environ.get("ENTRA_CLIENT_SECRET", ""),
        authority=os.environ.get("ENTRA_AUTHORITY", "https://login.microsoftonline.com"),
        graph_base=os.environ.get("ENTRA_GRAPH_BASE", "https://graph.microsoft.com/v1.0"),
        timeout=int(os.environ.get("ENTRA_TIMEOUT", "10")),
    )


def merge_entra_config(cfg: dict, current: EntraConfig) -> EntraConfig:
    """Merge an operator's marketplace config *cfg* over *current*. Keys map to
    the ``entra`` plugin's ``config_schema``."""
    return EntraConfig(
        tenant_id=str(pick_config(cfg, "tenant_id", current.tenant_id)),
        client_id=str(pick_config(cfg, "client_id", current.client_id)),
        client_secret=str(pick_config(cfg, "client_secret", current.client_secret)),
        authority=str(pick_config(cfg, "authority", current.authority)),
        graph_base=str(pick_config(cfg, "graph_base", current.graph_base)),
        timeout=int(pick_config(cfg, "timeout", current.timeout)),
    )
