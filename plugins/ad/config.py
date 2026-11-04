"""How this plugin's ``LdapConfig`` is resolved at runtime.

Shared by ``plugins/ad/enricher.py`` and ``plugins/ad/action.py`` so the
enricher and the action can never resolve configuration differently.

Precedence (finding C2 -- the marketplace's config form previously had no
runtime effect at all, because both objects built an ``LdapConfig`` from
``os.environ`` once, at import time, as module-level singletons):

1. the operator's marketplace override, persisted via ``ConfigService``
   and merged with the manifest defaults by ``api/plugin_state.effective_config``
   (highest -- pushed in through each object's ``reconfigure``),
2. otherwise the environment (``LDAP_*``), read once to build the
   module-level default instances,
3. otherwise ``LdapConfig``'s own field defaults.

See ``plugins.base.pick_config`` for why step 1 cannot blank out step 2 with
an empty manifest default.
"""

from __future__ import annotations

import os

from plugins.ad.ldap_client import LdapConfig
from plugins.base import pick_config


def ldap_config_from_env() -> LdapConfig:
    """The env-derived default connection settings."""
    return LdapConfig(
        host=os.environ.get("LDAP_HOST", "192.0.2.10"),
        port=int(os.environ.get("LDAP_PORT", "389")),
        bind_dn=os.environ.get("LDAP_BIND_DN", ""),
        bind_password=os.environ.get("LDAP_BIND_PASSWORD", ""),
        base_dn=os.environ.get("LDAP_BASE_DN", "DC=example,DC=local"),
        use_starttls=os.environ.get("LDAP_USE_STARTTLS", "true").lower() == "true",
        validate_tls=os.environ.get("LDAP_VALIDATE_TLS", "true").lower() == "true",
        timeout=int(os.environ.get("LDAP_TIMEOUT", "10")),
    )


def merge_ldap_config(cfg: dict, current: LdapConfig) -> LdapConfig:
    """Merge an operator's marketplace config *cfg* over *current*.

    Keys map to the ``ad`` plugin's ``config_schema``: ``host``, ``port``,
    ``bind_dn``, ``bind_password``, ``base_dn``, ``use_starttls``,
    ``validate_tls``, ``timeout``.
    """
    return LdapConfig(
        host=str(pick_config(cfg, "host", current.host)),
        port=int(pick_config(cfg, "port", current.port)),
        bind_dn=str(pick_config(cfg, "bind_dn", current.bind_dn)),
        bind_password=str(pick_config(cfg, "bind_password", current.bind_password)),
        base_dn=str(pick_config(cfg, "base_dn", current.base_dn)),
        use_starttls=bool(pick_config(cfg, "use_starttls", current.use_starttls)),
        validate_tls=bool(pick_config(cfg, "validate_tls", current.validate_tls)),
        timeout=int(pick_config(cfg, "timeout", current.timeout)),
    )
