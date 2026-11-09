"""Microsoft Entra ID plugin: enricher + action (no connector -- see plugin.yaml).

Exposes the module-level ``enricher`` and ``action`` instances that
``plugins.registry.load_registry()`` checks for against this plugin's
``plugin.yaml`` ``type: [enricher, action]`` list.
"""

from __future__ import annotations

from plugins.entra.action import action
from plugins.entra.enricher import enricher

__all__ = ["enricher", "action"]
