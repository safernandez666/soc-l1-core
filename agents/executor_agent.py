"""
ExecutorAgent -- Executes (or simulates) response actions by dispatching to
the plugin named by each action's ``provider_id``.

Fresh, generic implementation (NOT a port): the source fork's
``agents/executor/executor_agent.py`` + ``action_handlers.py`` dispatch via
a fixed ``HANDLER_REGISTRY`` keyed by action type, with a ``HandlerContext``
dataclass carrying hardcoded client fields (``wazuh_ar``, ``entra``,
``fortigate``, ...). This agent has no knowledge of any specific vendor --
it builds ``self.plugins`` from ``PLUGIN_REGISTRY`` (every plugin whose
manifest declares the ``action`` type) and dispatches
``self.plugins[provider_id].execute(action, dry_run=self.dry_run)``, exactly
as Task 5's brief specifies. Adding a new action plugin requires zero
changes here.

Calls the Task 3/4 plugin actions with a plain dict (``{"action_type":
..., "params": {...}}``), matching how ``plugins/wazuh/action.py`` and
``plugins/ad/action.py`` actually duck-type their ``action`` argument (see
this task's dispatch) -- not by constructing a ``core.models.ResponseAction``
instance.

Two payload shapes are understood by ``process()`` (cross-task fix round,
see ``.superpowers/sdd/2026-11-04-soc-l1-core-phase1/progress.md``, "Ruling
(post-Task-8"):

1. **Single action** (Task 5's original, still-tested contract):
   ``{"action": {"provider_id": ..., "type"/"action_type": ..., "target":
   ..., "params"/"parameters": {...}}}``. Dispatches that one action and
   returns the plugin's result envelope directly.
2. **Whole incident** (closes finding 2 of Task 8's static review):
   ``api/main.py``'s ``approve_action`` route republishes the *entire*
   incident dict to ``QUEUE_EXECUTION`` after flipping one or more
   ``actions_executed[i]["status"]`` to ``"approved"`` -- it does not send
   a single-action message. This mode is detected by the presence of an
   ``actions_executed`` list (and no ``action`` key) and is the idempotent
   re-queue the approve route's own docstring describes: every entry whose
   status is ``"approved"`` is dispatched and updated to ``"success"``/
   ``"failed"``; entries already ``"success"``/``"failed"`` (or still
   ``"pending_approval"``/``"rejected"``) are left untouched, so re-queuing
   the same incident never re-runs an action that already ran. The updated
   incident is persisted back to Redis and returned.

Both modes share one dispatch helper (``_dispatch_action_spec``) and one
param-merging helper (``_build_params``) so the plugin-lookup-and-execute
logic and the ``target``/``params``/``parameters`` naming reconciliation
(finding 4) are not duplicated between them.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Optional

from core.base_agent import BaseAgent
from core.cache import RedisClient
from core.constants import QUEUE_EXECUTION, TTL_INCIDENT
from core.message_broker import BrokerClient


class ExecutorAgent(BaseAgent):
    """Pipeline stage 4 -- execution, driven entirely by the plugin registry."""

    name = "executor"
    input_queue = QUEUE_EXECUTION
    output_queue = None  # terminal stage

    def __init__(
        self,
        broker: BrokerClient,
        cache: RedisClient,
        registry: dict,
        dry_run: bool = True,
        config: Optional[dict] = None,
    ) -> None:
        super().__init__(broker, cache, config)
        self.registry = registry or {}
        self.dry_run = dry_run
        # Only the plugins that declare an `action` role, keyed by plugin id
        # (== provider_id). Built once here rather than looked up through
        # `self.registry` on every call, mirroring EnrichmentAgent's style
        # while keeping the dispatch itself a single dict lookup.
        self.plugins = {
            plugin_id: loaded.module.action
            for plugin_id, loaded in self.registry.items()
            if "action" in loaded.manifest.type and hasattr(loaded.module, "action")
        }

    async def process(self, payload: dict) -> Optional[dict]:
        """Dispatch the action(s) embedded in *payload* -- see the module
        docstring for the two payload shapes this understands.
        """
        if "action" in payload:
            return await self._process_single_action(payload)
        if isinstance(payload.get("actions_executed"), list):
            return await self._process_whole_incident(payload)

        self.logger.warning("executor_unrecognized_payload_shape", keys=list(payload.keys()))
        return {
            "ok": False,
            "dry_run": self.dry_run,
            "status": "failed",
            "error": "payload has neither an 'action' key nor an 'actions_executed' list",
        }

    # ------------------------------------------------------------------
    # Mode 1: single action (Task 5's original, still-tested contract)
    # ------------------------------------------------------------------

    async def _process_single_action(self, payload: dict) -> dict:
        """Execute the single response action embedded in *payload*.

        Expected shape: ``{"action": {"provider_id": "<plugin id>", "type":
        "<action type>", "target": "...", "params": {...}}}``. ``type`` may
        also be given as ``action_type``; ``params``/``parameters``/
        ``target`` are reconciled by ``_build_params``.
        """
        action_spec = payload.get("action") or {}
        return await self._dispatch_action_spec(action_spec)

    # ------------------------------------------------------------------
    # Mode 2: whole incident, re-queued by api/main.py's approve_action
    # ------------------------------------------------------------------

    async def _process_whole_incident(self, payload: dict) -> dict:
        """Execute every ``"approved"`` entry in ``payload["actions_executed"]``.

        Idempotent by construction: only entries whose ``status`` is exactly
        ``"approved"`` are touched. Entries already ``"success"``/``"failed"``
        (from a previous pass) or still ``"pending_approval"``/``"rejected"``
        are left untouched -- re-queuing the same incident never re-runs an
        action that already ran. The updated incident is persisted back to
        Redis (same key/TTL convention as ``agents/narrator_agent.py``) and
        returned.
        """
        incident = dict(payload)
        actions_executed = [dict(entry) for entry in incident.get("actions_executed", [])]

        for entry in actions_executed:
            if entry.get("status") != "approved":
                continue

            action_spec = entry.get("action") or {}
            result = await self._dispatch_action_spec(action_spec)

            entry["status"] = "success" if result.get("ok") else "failed"
            entry["result_message"] = result.get("message") or result.get("result_message")
            entry["error"] = result.get("error")
            entry["executed_at"] = datetime.now(timezone.utc).isoformat()

        incident["actions_executed"] = actions_executed

        incident_id = incident.get("id")
        if incident_id:
            await self.cache.set_json(f"incident:{incident_id}", incident, ttl=TTL_INCIDENT)

        return incident

    # ------------------------------------------------------------------
    # Shared dispatch logic
    # ------------------------------------------------------------------

    @staticmethod
    def _build_params(action_spec: dict) -> dict:
        """Reconcile the two action-param naming conventions (finding 4).

        Merges, in this order (later overrides earlier): ``action_spec["params"]``,
        then ``action_spec["parameters"]`` (the real ``core.models.ResponseAction``
        field name -- what an incident's JSON ``model_dump`` actually carries),
        then folds ``target`` in under ``params["target"]`` only if ``"target"``
        isn't already a key. This makes both naming conventions work without
        guessing which one a given action used.
        """
        params: dict[str, Any] = {}
        params.update(action_spec.get("params") or {})
        params.update(action_spec.get("parameters") or {})
        if "target" in action_spec and "target" not in params:
            params["target"] = action_spec["target"]
        return params

    async def _dispatch_action_spec(self, action_spec: dict) -> dict:
        """Look up the plugin by ``provider_id`` and execute *action_spec*.

        Shared by both payload modes so the plugin-lookup-and-execute logic
        and the param-naming reconciliation (``_build_params``) are not
        duplicated between them.
        """
        provider_id = action_spec.get("provider_id")

        plugin_action = self.plugins.get(provider_id)
        if plugin_action is None:
            self.logger.warning("executor_unknown_provider", provider_id=provider_id)
            return {
                "ok": False,
                "dry_run": self.dry_run,
                "status": "failed",
                "error": f"no action plugin registered for provider_id {provider_id!r}",
            }

        action_type = action_spec.get("type") or action_spec.get("action_type")
        params = self._build_params(action_spec)
        action_dict = {"action_type": action_type, "params": params}

        try:
            result = await plugin_action.execute(action_dict, dry_run=self.dry_run)
        except Exception as exc:  # noqa: BLE001
            self.logger.error(
                "executor_plugin_failed", provider_id=provider_id, action_type=action_type, error=str(exc)
            )
            return {"ok": False, "dry_run": self.dry_run, "status": "failed", "error": str(exc)}

        result = dict(result)
        # Normalize the envelope: the Task 3/4 plugins' dry-run ("simulated")
        # branch doesn't set "ok"/"dry_run" itself (see plugins/*/action.py).
        result.setdefault("dry_run", self.dry_run if result.get("status") == "simulated" else False)
        if "ok" not in result:
            result["ok"] = result.get("status") in ("simulated", "executed")

        self.logger.info(
            "executor_action_dispatched",
            provider_id=provider_id,
            action_type=action_type,
            ok=result["ok"],
            dry_run=result["dry_run"],
        )

        return result
