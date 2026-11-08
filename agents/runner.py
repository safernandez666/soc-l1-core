"""
Agent runner -- the process entrypoint missing since Task 8 (documented
there as deferred Finding 5: "no agent-runner entrypoint or Dockerfile
exists anywhere in this repo").

Connects the shared infra (RabbitMQ, Redis, Postgres), loads the plugin
registry, builds the four pipeline agents, and runs them concurrently in
one process until interrupted. This is deliberately simple -- one asyncio
task per agent in one process -- rather than one container per agent; that
split can happen later without changing any agent's code.

Usage:
    python -m agents.runner
"""

from __future__ import annotations

import asyncio
import os
import signal

import structlog

from core.base_agent import BaseAgent
from core.cache import RedisClient
from core.config_service import ConfigService
from core.message_broker import BrokerClient
from plugins.registry import load_registry

from agents.plugin_lookup import apply_config, resolve_enabled_plugins

from agents.enrichment_agent import EnrichmentAgent
from agents.executor_agent import ExecutorAgent
from agents.narrator_agent import NarratorAgent
from agents.triage_agent import TriageAgent

logger = structlog.get_logger(agent="runner")


def _env_config() -> dict:
    """Pull every env var an agent's constructor reads a default from.

    Agents fall back sensibly when a key is absent (see each agent's own
    ``self.config.get(key, default)`` calls), so this only needs to carry
    values that are actually set in the environment -- never invent one.
    """
    keys = (
        "llm_provider",
        "llm_ollama_url",
        "llm_ollama_model",
        "llm_openai_api_key",
        "llm_openai_model",
        "llm_openai_base_url",
        "llm_openrouter_api_key",
        "llm_openrouter_model",
        "llm_anthropic_api_key",
        "llm_anthropic_model",
        "llm_temperature",
        "llm_max_tokens",
        "llm_timeout",
        "soc_notification_email",
        "security_leads_email",
        "dry_run",
    )
    env_names = {
        "llm_provider": "LLM_PROVIDER",
        "llm_ollama_url": "LLM_OLLAMA_URL",
        "llm_ollama_model": "LLM_OLLAMA_MODEL",
        "llm_openai_api_key": "LLM_OPENAI_API_KEY",
        "llm_openai_model": "LLM_OPENAI_MODEL",
        "llm_openai_base_url": "LLM_OPENAI_BASE_URL",
        "llm_openrouter_api_key": "LLM_OPENROUTER_API_KEY",
        "llm_openrouter_model": "LLM_OPENROUTER_MODEL",
        "llm_anthropic_api_key": "LLM_ANTHROPIC_API_KEY",
        "llm_anthropic_model": "LLM_ANTHROPIC_MODEL",
        "llm_temperature": "LLM_TEMPERATURE",
        "llm_max_tokens": "LLM_MAX_TOKENS",
        "llm_timeout": "LLM_TIMEOUT",
        "soc_notification_email": "SOC_NOTIFICATION_EMAIL",
        "security_leads_email": "SECURITY_LEADS_EMAIL",
        "dry_run": "DRY_RUN",
    }
    cfg: dict = {}
    for key in keys:
        value = os.environ.get(env_names[key])
        # docker-compose exports every declared variable, as "" when the
        # operator left it blank: that is "not set", so the agent's own
        # default applies (an empty model name would disable the LLM).
        if value is not None and value.strip() != "":
            cfg[key] = value.strip()
    return cfg


def _dry_run_flag(cfg: dict) -> bool:
    return cfg.get("dry_run", "true").lower() not in ("0", "false", "no")


async def maintenance_loop(
    registry: dict, config_service: ConfigService, dry_run: bool, interval_seconds: int = 900
) -> None:
    """Periodic upkeep for action plugins that need it.

    Duck-typed and generic: every ENABLED action plugin exposing an async
    ``maintain(dry_run)`` is called each interval with its operator config
    applied (e.g. plugins/fortinet lifts firewall blocks whose TTL
    elapsed). A plugin without the hook is simply never called; one that
    raises is logged and retried next interval -- never stops the loop.
    """
    while True:
        await asyncio.sleep(interval_seconds)
        try:
            resolved = await resolve_enabled_plugins(registry, config_service, "action")
        except Exception as exc:  # noqa: BLE001 -- config service hiccup
            logger.warning("plugin_maintenance_resolve_failed", error=str(exc))
            continue
        for item in resolved:
            maintain = getattr(item.obj, "maintain", None)
            if not callable(maintain):
                continue
            apply_config(item.obj, item.config)
            try:
                result = await maintain(dry_run=dry_run)
                logger.info("plugin_maintenance", plugin=item.plugin_id, result=result)
            except Exception as exc:  # noqa: BLE001 -- one plugin's upkeep is not fatal
                logger.warning("plugin_maintenance_failed", plugin=item.plugin_id, error=str(exc))


async def build_agents(
    broker: BrokerClient, cache: RedisClient, config_service: ConfigService
) -> list[BaseAgent]:
    registry = load_registry(__import__("pathlib").Path("plugins"))
    logger.info("registry_loaded", plugin_ids=sorted(registry))

    cfg = _env_config()
    dry_run = _dry_run_flag(cfg)

    return [
        TriageAgent(broker, cache, config=cfg, config_service=config_service),
        EnrichmentAgent(broker, cache, registry=registry, config_service=config_service, config=cfg),
        NarratorAgent(broker, cache, registry=registry, config_service=config_service, config=cfg),
        ExecutorAgent(
            broker,
            cache,
            registry=registry,
            dry_run=dry_run,
            config_service=config_service,
            config=cfg,
        ),
    ]


async def main() -> None:
    rabbitmq_url = os.environ["RABBITMQ_URL"]
    redis_url = os.environ["REDIS_URL"]
    postgres_dsn = os.environ["POSTGRES_DSN"]

    broker = BrokerClient(rabbitmq_url)
    cache = RedisClient(redis_url)
    config_service = ConfigService(postgres_dsn)

    await broker.connect()
    await cache.connect()
    await config_service.connect()
    logger.info("infra_connected")

    agents = await build_agents(broker, cache, config_service)

    loop = asyncio.get_running_loop()
    stop = loop.create_future()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop.set_result, None)

    runners = [asyncio.create_task(agent.run(), name=agent.name) for agent in agents]
    runners.append(
        asyncio.create_task(
            maintenance_loop(
                load_registry(__import__("pathlib").Path("plugins")),
                config_service,
                _dry_run_flag(_env_config()),
            ),
            name="plugin-maintenance",
        )
    )
    logger.info("agents_started", agents=[a.name for a in agents])

    try:
        await stop
    finally:
        logger.info("shutting_down")
        for task in runners:
            task.cancel()
        await asyncio.gather(*runners, return_exceptions=True)
        await broker.close()
        await cache.close()
        await config_service.close()


if __name__ == "__main__":
    asyncio.run(main())
