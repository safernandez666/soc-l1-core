"""Runtime resolution of the Zammad plugin's ``ZammadConfig`` -- the same
precedence (operator override > environment > manifest default) and
``pick_config`` discipline every other plugin uses.
"""

from __future__ import annotations

import os

from plugins.base import pick_config
from plugins.zammad.client import ZammadConfig


def zammad_config_from_env() -> ZammadConfig:
    return ZammadConfig(
        base_url=os.environ.get("ZAMMAD_BASE_URL", ""),
        api_token=os.environ.get("ZAMMAD_API_TOKEN", ""),
        group=os.environ.get("ZAMMAD_GROUP", "Users"),
        customer=os.environ.get("ZAMMAD_CUSTOMER", ""),
        timeout=int(os.environ.get("ZAMMAD_TIMEOUT", "15")),
    )


def merge_zammad_config(cfg: dict, current: ZammadConfig) -> ZammadConfig:
    return ZammadConfig(
        base_url=str(pick_config(cfg, "base_url", current.base_url)),
        api_token=str(pick_config(cfg, "api_token", current.api_token)),
        group=str(pick_config(cfg, "group", current.group)),
        customer=str(pick_config(cfg, "customer", current.customer)),
        timeout=int(pick_config(cfg, "timeout", current.timeout)),
    )
