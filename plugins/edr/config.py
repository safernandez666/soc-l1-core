"""Runtime resolution of the EDR plugin's ``EdrConfig`` -- the same precedence
(operator override > environment > manifest default) and ``pick_config``
discipline every other plugin uses, so the marketplace form takes effect
without a restart.
"""

from __future__ import annotations

import os

from plugins.base import pick_config
from plugins.edr.client import EdrConfig


def edr_config_from_env() -> EdrConfig:
    return EdrConfig(
        vendor=os.environ.get("EDR_VENDOR", "EDR"),
        isolate_url=os.environ.get("EDR_ISOLATE_URL", ""),
        query_url=os.environ.get("EDR_QUERY_URL", ""),
        api_key=os.environ.get("EDR_API_KEY", ""),
        auth_header=os.environ.get("EDR_AUTH_HEADER", "Authorization"),
        auth_prefix=os.environ.get("EDR_AUTH_PREFIX", "Bearer "),
        host_param=os.environ.get("EDR_HOST_PARAM", "host"),
        timeout=int(os.environ.get("EDR_TIMEOUT", "15")),
    )


def merge_edr_config(cfg: dict, current: EdrConfig) -> EdrConfig:
    return EdrConfig(
        vendor=str(pick_config(cfg, "vendor", current.vendor)),
        isolate_url=str(pick_config(cfg, "isolate_url", current.isolate_url)),
        query_url=str(pick_config(cfg, "query_url", current.query_url)),
        api_key=str(pick_config(cfg, "api_key", current.api_key)),
        auth_header=str(pick_config(cfg, "auth_header", current.auth_header)),
        auth_prefix=str(pick_config(cfg, "auth_prefix", current.auth_prefix)),
        host_param=str(pick_config(cfg, "host_param", current.host_param)),
        timeout=int(pick_config(cfg, "timeout", current.timeout)),
    )
