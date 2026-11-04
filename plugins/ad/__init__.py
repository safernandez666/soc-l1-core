"""AD/LDAP plugin: enricher + action (no connector -- see plugin.yaml).

Exposes the module-level ``enricher`` and ``action`` instances that
``plugins.registry.load_registry()`` checks for against this plugin's
``plugin.yaml`` ``type: [enricher, action]`` list.
"""

from __future__ import annotations

from plugins.ad.action import action
from plugins.ad.enricher import enricher

__all__ = ["enricher", "action"]
