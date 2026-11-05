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
        "llm_openrouter_api_key",
        "llm_anthropic_api_key",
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
        "llm_openrouter_api_key": "LLM_OPENROUTER_API_KEY",
        "llm_anthropic_api_key": "LLM_ANTHROPIC_API_KEY",
        "soc_notification_email": "SOC_NOTIFICATION_EMAIL",
        "security_leads_email": "SECURITY_LEADS_EMAIL",
        "dry_run": "DRY_RUN",
    }
    cfg: dict = {}
    for key in keys:
        value = os.environ.get(env_names[key])
        if value is not None:
            cfg[key] = value
    return cfg


async def build_agents(
    broker: BrokerClient, cache: RedisClient, config_service: ConfigService
) -> list[BaseAgent]:
    registry = load_registry(__import__("pathlib").Path("plugins"))
    logger.info("registry_loaded", plugin_ids=sorted(registry))

    cfg = _env_config()
    dry_run = cfg.get("dry_run", "true").lower() not in ("0", "false", "no")

    return [
        TriageAgent(broker, cache, config=cfg),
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
