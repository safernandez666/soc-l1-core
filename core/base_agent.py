"""
Abstract base class for all pipeline agents.

Implements the common message-consumption loop, message lifecycle
(ack/nack/reject), structured logging, and stage-tracking utilities.
Subclasses must implement the ``process`` coroutine.
"""

from __future__ import annotations

import json
import time
from abc import ABC, abstractmethod
from typing import Any, Optional

import structlog

from core.cache import RedisClient
from core.constants import TTL_PIPELINE_STAGE
from core.message_broker import BrokerClient


class BaseAgent(ABC):
    """Abstract base class for every pipeline agent.

    Attributes:
        name: Human-readable agent name used in logs / metrics.
        input_queue: RabbitMQ queue this agent consumes from.
        output_queue: RabbitMQ queue to publish results to (``None`` = terminal).
    """

    name: str = "base"
    input_queue: str = ""
    output_queue: Optional[str] = None

    def __init__(
        self,
        broker: BrokerClient,
        cache: RedisClient,
        config: Optional[dict] = None,
    ) -> None:
        self.broker = broker
        self.cache = cache
        self.config = config or {}
        self.logger = structlog.get_logger(agent=self.name)
        # Dead-letter / retry policy (see core.message_broker.ensure_dlx)
        self.dlq_enabled = self.config.get("dlq_enabled", True)
        self.dlq_max_retries = self.config.get("dlq_max_retries", 3)
        self.dlq_retry_backoff_ms = self.config.get("dlq_retry_backoff_ms", 10000)

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    async def run(self) -> None:
        """Start the agent: consume messages from ``input_queue``."""
        self.logger.info(
            "agent_started",
            input_queue=self.input_queue,
            output_queue=self.output_queue,
        )
        if self.dlq_enabled and self.input_queue:
            await self.broker.ensure_dlx(
                self.input_queue, self.dlq_retry_backoff_ms
            )
        await self.broker.consume(self.input_queue, self._handle)

    # ------------------------------------------------------------------
    # Message handling
    # ------------------------------------------------------------------

    async def _handle(self, raw_message: Any) -> None:
        """Internal message handler invoked by the broker for each message.

        Responsibilities:
        1. Decode & parse JSON payload.
        2. Delegate to ``process``.
        3. Publish result to ``output_queue`` when applicable.
        4. Acknowledge on success, reject (no requeue) on failure.
        5. Record processing duration metrics.
        """
        start_time = time.time()
        payload_id = "unknown"

        try:
            payload = json.loads(raw_message.body.decode())
            payload_id = payload.get("id", "unknown")

            self.logger.debug(
                "message_received",
                queue=self.input_queue,
                payload_id=payload_id,
            )

            result = await self.process(payload)

            if result and self.output_queue:
                await self.broker.publish(self.output_queue, result)
                self.logger.debug(
                    "message_forwarded",
                    output_queue=self.output_queue,
                    payload_id=payload_id,
                )

            await self.broker.acknowledge(raw_message)

            duration_ms = (time.time() - start_time) * 1000
            self.logger.info(
                "processed",
                duration_ms=round(duration_ms, 2),
                payload_id=payload_id,
            )

        except Exception as exc:  # noqa: BLE001
            self.logger.error(
                "processing_failed",
                error=str(exc),
                error_type=type(exc).__name__,
                payload_id=payload_id,
            )
            await self._handle_failure(raw_message, payload_id, exc)

    async def _handle_failure(
        self,
        raw_message: Any,
        payload_id: str,
        exc: Exception,
    ) -> None:
        """Route a failed message to retry-with-backoff, then to the DLQ.

        With ``dlq_enabled`` (default): a failed message is republished to the
        ``<queue>.retry`` queue, which holds it for ``dlq_retry_backoff_ms`` and
        dead-letters it back. After ``dlq_max_retries`` attempts it is parked in
        ``<queue>.dlq`` for manual inspection. The original message is always
        acked so it is removed from the work queue exactly once.

        With ``dlq_enabled=False`` it falls back to the legacy behaviour
        (reject without requeue → message discarded).
        """
        if not self.dlq_enabled:
            await self.broker.reject(raw_message, requeue=False)
            return

        headers = dict(getattr(raw_message, "headers", None) or {})
        attempts = int(headers.get("x-retry-count", 0) or 0)

        try:
            body = json.loads(raw_message.body.decode())
        except Exception:  # noqa: BLE001 — body already failed to parse upstream
            body = {"_raw": raw_message.body.decode(errors="replace")}

        try:
            if attempts < self.dlq_max_retries:
                headers["x-retry-count"] = attempts + 1
                headers["x-last-error"] = str(exc)[:500]
                await self.broker.publish(
                    self.broker.retry_queue(self.input_queue),
                    body,
                    headers=headers,
                    declare=False,
                )
                self.logger.warning(
                    "message_scheduled_retry",
                    payload_id=payload_id,
                    attempt=attempts + 1,
                    max_retries=self.dlq_max_retries,
                    backoff_ms=self.dlq_retry_backoff_ms,
                )
            else:
                headers["x-retry-count"] = attempts
                headers["x-last-error"] = str(exc)[:500]
                await self.broker.publish(
                    self.broker.dlq(self.input_queue),
                    body,
                    headers=headers,
                    declare=False,
                )
                self.logger.error(
                    "message_dead_lettered",
                    payload_id=payload_id,
                    attempts=attempts,
                )
            await self.broker.acknowledge(raw_message)
        except Exception as route_exc:  # noqa: BLE001
            # If routing to retry/DLQ fails, requeue so the message is not lost.
            self.logger.error(
                "failure_routing_failed",
                payload_id=payload_id,
                error=str(route_exc),
            )
            await self.broker.reject(raw_message, requeue=True)

    # ------------------------------------------------------------------
    # Abstract hook
    # ------------------------------------------------------------------

    @abstractmethod
    async def process(self, payload: dict) -> Optional[dict]:
        """Process a single message payload.

        Args:
            payload: The deserialized JSON message body.

        Returns:
            A dictionary to forward to ``output_queue``, or ``None`` when
            the message should not be forwarded (e.g. dropped duplicates).
        """
        ...

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    async def publish(self, queue: str, message: dict, priority: int = 5) -> None:
        """Publish *message* to an arbitrary *queue* with the given *priority*."""
        await self.broker.publish(queue, message, priority)

    async def update_stage(self, incident_id: str, stage: str) -> None:
        """Update the current pipeline stage for *incident_id* in Redis.

        The key carries the same TTL as the incident itself, so the pipeline
        marker never outlives (or predeceases) what it describes.
        """
        await self.cache.set(
            f"pipeline:{incident_id}:stage", stage, ttl=TTL_PIPELINE_STAGE
        )
