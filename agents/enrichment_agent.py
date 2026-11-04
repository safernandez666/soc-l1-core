"""
EnrichmentAgent -- Enriches an incident with context from every enabled
plugin that declares itself an ``enricher``.

Fresh, generic implementation (NOT a port): the source fork's
``agents/enrichment/enrichment_agent.py`` hardcodes instantiation of
specific vendor clients (AbuseIPDB, VirusTotal, Entra ID). This agent has no
knowledge of any specific vendor -- it iterates ``PLUGIN_REGISTRY`` (as
produced by Task 2's ``plugins.registry.load_registry()``) and calls
``await plugin.module.enricher.enrich(payload)`` for every plugin whose
manifest declares the ``enricher`` type, exactly as Task 5's brief
specifies. Adding a new enricher plugin requires zero changes here.

Calls the Task 3/4 plugin enrichers with a plain dict (not a
``core.models.Incident`` instance): per this task's dispatch, the existing
plugin code (``plugins/wazuh/enricher.py``, ``plugins/ad/enricher.py``)
duck-types its ``incident`` argument against plain dicts, and constructing
real model instances here would not match how those already-reviewed
Task 3/4 enrichers are actually called.
"""

from __future__ import annotations

from typing import Optional

from core.base_agent import BaseAgent
from core.cache import RedisClient
from core.constants import QUEUE_ENRICHMENT, QUEUE_NARRATION
from core.message_broker import BrokerClient


class EnrichmentAgent(BaseAgent):
    """Pipeline stage 2 -- enrichment, driven entirely by the plugin registry."""

    name = "enrichment"
    input_queue = QUEUE_ENRICHMENT
    output_queue = QUEUE_NARRATION

    def __init__(
        self,
        broker: BrokerClient,
        cache: RedisClient,
        registry: dict,
        config: Optional[dict] = None,
    ) -> None:
        super().__init__(broker, cache, config)
        self.registry = registry or {}

    async def process(self, payload: dict) -> Optional[dict]:
        """Enrich *payload* with every enabled enricher plugin's output.

        Each enricher plugin that fails is logged and skipped (fail-soft):
        one misbehaving plugin must not take down enrichment for every other
        plugin, nor for the incident itself.
        """
        sources: list[str] = []
        enrichment: dict = {}

        for plugin_id, loaded in self.registry.items():
            if "enricher" not in loaded.manifest.type:
                continue
            enricher = getattr(loaded.module, "enricher", None)
            if enricher is None:
                continue
            try:
                result = await enricher.enrich(payload)
            except Exception as exc:  # noqa: BLE001 -- one plugin's failure is not fatal
                self.logger.warning("enrichment_plugin_failed", plugin=plugin_id, error=str(exc))
                continue

            sources.append(plugin_id)
            if isinstance(result, dict):
                enrichment[plugin_id] = result

            self.logger.info("enrichment_plugin_applied", plugin=plugin_id)

        merged = dict(payload)
        merged["enrichment_sources"] = sources
        merged["enrichment"] = enrichment

        incident_id = merged.get("id", "unknown")
        await self.update_stage(incident_id, "narration")

        self.logger.info("enrichment_complete", incident_id=incident_id, sources=sources)

        return merged
