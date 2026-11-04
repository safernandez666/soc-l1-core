"""
ExecutorAgent -- Executes (or simulates) a single response action by
dispatching to the plugin named by its ``provider_id``.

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
"""

from __future__ import annotations

from typing import Optional

from core.base_agent import BaseAgent
from core.cache import RedisClient
from core.constants import QUEUE_EXECUTION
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
        """Execute the single response action embedded in *payload*.

        Expected shape: ``{"action": {"provider_id": "<plugin id>", "type":
        "<action type>", "target": "...", "params": {...}}}``. ``type`` may
        also be given as ``action_type``; ``target`` is folded into
        ``params`` if ``params`` doesn't already carry one.
        """
        action_spec = payload.get("action") or {}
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
        params = dict(action_spec.get("params") or {})
        if "target" in action_spec and "target" not in params:
            params["target"] = action_spec["target"]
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
