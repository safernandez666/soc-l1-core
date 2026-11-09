"""Generic EDR plugin: enricher (host context) + action (``isolate_host``).

Exposes the module-level ``enricher`` and ``action`` instances that
``plugins.registry.load_registry()`` checks for against this plugin's
``plugin.yaml`` ``type: [enricher, action]`` list. Each capability runs on its
own config (``query_url`` for the enricher, ``isolate_url`` for the action), so
a client can enable one, the other, or both.
"""

from __future__ import annotations

from plugins.edr.action import action
from plugins.edr.enricher import enricher

__all__ = ["enricher", "action"]
