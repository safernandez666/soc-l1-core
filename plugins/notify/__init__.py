"""Notifications plugin: action (``notify``, ``escalate``) -- see plugin.yaml.

Exposes the module-level ``action`` instance that
``plugins.registry.load_registry()`` checks for against this plugin's
``plugin.yaml`` ``type: [action]`` list.
"""

from __future__ import annotations

from plugins.notify.action import action

__all__ = ["action"]
