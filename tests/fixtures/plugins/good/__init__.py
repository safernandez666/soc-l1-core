"""Fixture plugin used by tests/test_plugin_registry.py.

A minimal, valid plugin: declares ``type: [connector]`` in its manifest and
exposes a ``connector`` attribute satisfying ``plugins.base.ConnectorPlugin``,
so ``load_registry()`` has something real to validate the happy path against.
"""

from __future__ import annotations


class _FixtureConnector:
    async def ingest(self, raw: dict) -> dict:
        return raw


connector = _FixtureConnector()
