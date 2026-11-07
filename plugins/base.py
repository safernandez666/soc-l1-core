"""Structural protocols every plugin's connector/enricher/action object implements.

A plugin declares which of these roles it fills via its manifest's ``type``
list (see ``plugins.schema.PluginManifest``) and exposes a correspondingly
named attribute (``connector``, ``enricher``, ``action``) from its
``plugins/<id>/__init__.py``, which ``plugins.registry.load_registry()``
checks for structurally (``hasattr``), not via ``isinstance`` against these
``Protocol`` classes.

**These signatures describe what plugins ACTUALLY do, not an aspiration**
(final-review finding I1). Both shipped plugins -- and both agents that call
them (``agents/enrichment_agent.py``, ``agents/executor_agent.py``) -- pass
and return plain ``dict``s, duck-typed: the enrichment payload travels
through RabbitMQ as JSON and is handed to ``enrich`` as the decoded dict,
and an action is dispatched as ``{"action_type": ..., "params": {...}}``.
The corresponding ``core.models`` classes (``Alert``, ``Incident``,
``ResponseAction``, ``ExecutedAction``) are the *shapes* those dicts carry
-- they are imported under ``TYPE_CHECKING`` below and named in each
protocol's docstring, so the intended schema is documented without
mis-stating the runtime contract. An earlier revision annotated these
methods with the model classes as bare forward references while no import
existed at all, which ``ruff`` correctly flagged as ``F821``.

``ReconfigurablePlugin`` is the optional hook an agent uses to push an
operator's marketplace-stored configuration into a plugin at runtime, so a
plugin's vendor client is not frozen to whatever ``os.environ`` held at
import time (finding C2).
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

if TYPE_CHECKING:  # pragma: no cover - documentation/type-checking only
    # The dict shapes the protocols below carry, for readers and type
    # checkers. Never imported at runtime: plugins must not depend on
    # core.models to satisfy these protocols.
    from core.models import Alert, ExecutedAction, Incident, ResponseAction  # noqa: F401


class ConnectorPlugin(Protocol):
    """A plugin that ingests a raw vendor event and normalizes it to an alert.

    The returned dict is an :class:`~core.models.Alert`-shaped mapping.
    """

    async def ingest(self, raw: dict) -> dict: ...


class EnricherPlugin(Protocol):
    """A plugin that enriches an incident with additional context.

    ``incident`` is an :class:`~core.models.Incident`-shaped mapping (the
    decoded queue payload). The return value is this plugin's own
    enrichment result, recorded under its plugin id in
    ``Incident.enrichment``; a key whose value is ``None`` means "looked,
    found nothing" and does NOT count as an enrichment source (see
    ``agents/enrichment_agent.py``).
    """

    async def enrich(self, incident: dict) -> dict: ...


class ActionPlugin(Protocol):
    """A plugin that executes (or, when ``dry_run``, simulates) a response action.

    ``action`` is ``{"action_type": "<ActionType value>", "params": {...},
    "incident": {...}}`` -- a flattened :class:`~core.models.ResponseAction`
    plus a bounded read-only summary of the incident it belongs to (id,
    title, priority, narrative, planned actions, how many await approval;
    see ``ExecutorAgent._incident_context``). Containment plugins ignore
    ``incident``; a notification plugin is what it exists for. The returned
    dict is the plugin's native result envelope and MUST carry a
    ``status`` of ``"simulated"`` (dry run), ``"executed"`` or
    ``"failed"``; ``agents/executor_agent.py`` normalizes the rest and maps
    it onto an :class:`~core.models.ExecutedAction` entry.
    """

    async def execute(self, action: dict, dry_run: bool) -> dict: ...


@runtime_checkable
class ReconfigurablePlugin(Protocol):
    """Optional: accepts an operator's effective configuration at runtime.

    A plugin object (``connector``/``enricher``/``action``) that implements
    this is handed the operator's RAW stored config override -- whatever
    the marketplace persisted for it, per ``api/plugin_state.operator_override``,
    with no manifest ``config_schema`` defaults merged in -- before each
    use, so an operator editing the config form takes effect without a
    restart. ``reconfigure`` is expected to resolve each field through
    ``pick_config`` below against its own current (environment-derived)
    value, not against the override alone: an unset field in the override
    must fall through to that current value, never to the manifest's
    placeholder default (see ``pick_config``'s docstring). A plugin that
    does not implement ``reconfigure`` keeps whatever it built at import
    time (and is simply never reconfigured).
    """

    def reconfigure(self, cfg: dict) -> None: ...


def pick_config(cfg: dict | None, key: str, current: Any) -> Any:
    """Return *cfg*'s value for *key*, or *current* when it isn't set.

    Shared by every plugin's ``reconfigure`` so the precedence is identical
    across plugins:

    1. an operator's marketplace override (highest),
    2. otherwise whatever the plugin already holds -- in practice the
       environment-derived value its module-level default instance was
       built from,
    3. otherwise the manifest's own ``config_schema`` default.

    An unset value means ``None`` or ``""``: a manifest default of ``""``
    must not blank out a real value supplied via the environment, which is
    what a plain ``dict.update`` would do. ``False`` and ``0`` are real
    values and are passed through.
    """
    if not cfg:
        return current
    value = cfg.get(key)
    if value is None or value == "":
        return current
    return value
