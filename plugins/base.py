"""Structural protocols every plugin's connector/enricher/action object implements.

A plugin declares which of these roles it fills via its manifest's ``type``
list (see ``plugins.schema.PluginManifest``) and exposes a correspondingly
named attribute (``connector``, ``enricher``, ``action``) from its
``plugins/<id>/__init__.py``, which ``plugins.registry.load_registry()``
checks for structurally (``hasattr``), not via ``isinstance`` against these
``Protocol`` classes.

Deviation note: ``Alert``, ``Incident``, ``ResponseAction``, and
``ExecutedAction`` are the pipeline's shared data models. No task in the
phase-1 plan defines them yet (Task 2's pre-flight interface scan lists this
task as consuming nothing from Task 1, and none of Tasks 1-2 produce these
models) -- defining them is out of this task's scope. They are used here
only as forward-reference type hints under ``from __future__ import
annotations``, so Python never evaluates them at import time and they do
not need to exist yet. Whichever later task defines them (likely a shared
``models`` module consumed by Tasks 3-6) should be able to import them here
for static type-checking without needing to change these Protocol bodies.
"""

from __future__ import annotations

from typing import Protocol


class ConnectorPlugin(Protocol):
    """A plugin that ingests a raw vendor event and normalizes it to an Alert."""

    async def ingest(self, raw: dict) -> Alert: ...


class EnricherPlugin(Protocol):
    """A plugin that enriches an incident with additional context."""

    async def enrich(self, incident: Incident) -> dict: ...


class ActionPlugin(Protocol):
    """A plugin that executes (or, when ``dry_run``, simulates) a response action."""

    async def execute(self, action: ResponseAction, dry_run: bool) -> ExecutedAction: ...
