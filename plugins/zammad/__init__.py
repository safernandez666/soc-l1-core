"""Zammad plugin: action only (``create_ticket``) -- see plugin.yaml.

Exposes the module-level ``action`` instance that
``plugins.registry.load_registry()`` checks for against this plugin's
``plugin.yaml`` ``type: [action]`` list.
"""

from __future__ import annotations

from plugins.zammad.action import action

__all__ = ["action"]
