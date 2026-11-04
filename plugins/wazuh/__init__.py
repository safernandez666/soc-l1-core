"""Wazuh plugin: connector + enricher + action.

Exposes the module-level ``connector``, ``enricher``, and ``action``
instances that ``plugins.registry.load_registry()`` checks for against this
plugin's ``plugin.yaml`` ``type: [connector, enricher, action]`` list.
"""

from __future__ import annotations

from plugins.wazuh.action import action
from plugins.wazuh.connector import connector
from plugins.wazuh.enricher import enricher

__all__ = ["connector", "enricher", "action"]
