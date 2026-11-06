"""Fortinet FortiGate plugin: action (``block_ip``) -- see plugin.yaml.

Exposes the module-level ``action`` instance that
``plugins.registry.load_registry()`` checks for against this plugin's
``plugin.yaml`` ``type: [action]`` list.
"""

from __future__ import annotations

from plugins.fortinet.action import action

__all__ = ["action"]
