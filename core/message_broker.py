"""Async RabbitMQ client using aio-pika.

Provides a robust wrapper around aio-pika for publishing and consuming
messages across the pipeline queues.
"""

from __future__ import annotations

import json
from typing import Any, Awaitable, Callable, Optional

import aio_pika
import structlog

logger = structlog.get_logger()

# Type alias for message handlers
MessageHandler = Callable[[aio_pika.abc.AbstractIncomingMessage], Awaitable[Any]]


class BrokerClient:
    """Async RabbitMQ client for the core runtime.

    Manages connection, channel, queue declaration, message publishing,
    and consumption with automatic acknowledgment/rejection support.

    Example:
        >>> broker = BrokerClient("amqp://guest:guest@localhost:5672/")
        >>> await broker.connect()
        >>> await broker.publish("alerts.raw", {"msg": "hello"})
        >>> await broker.consume("alerts.raw", handler)
        >>> await broker.close()
    """

    def __init__(self, amqp_url: str) -> None:
        """Initialize the broker client.

        Args:
            amqp_url: Full AMQP connection URL.
        """
        self.amqp_url = amqp_url
        self.connection: Optional[aio_pika.RobustConnection] = None
        self.channel: Optional[aio_pika.Channel] = None

    async def connect(self) -> None:
        """Establish connection to RabbitMQ and configure the channel.

        Sets QoS prefetch count to 10 for fair dispatch across consumers.
        """
        try:
            self.connection = await aio_pika.connect_robust(self.amqp_url)
            self.channel = await self.connection.channel()
            await self.channel.set_qos(prefetch_count=10)
            logger.info("rabbitmq_connected", url=self.amqp_url)
        except Exception as e:
            logger.error("rabbitmq_connection_failed", url=self.amqp_url, error=str(e))
            raise

    async def _ensure_queue(self, queue_name: str) -> aio_pika.Queue:
        """Declare a durable queue, creating it if necessary.

        Args:
            queue_name: Name of the queue to declare.

        Returns:
            The declared aio-pika Queue instance.

        Raises:
            RuntimeError: If the channel is not connected.
        """
        if self.channel is None:
            raise RuntimeError("Broker channel is not connected. Call connect() first.")
        return await self.channel.declare_queue(queue_name, durable=True)

    @staticmethod
    def retry_queue(queue: str) -> str:
        """Name of the delayed-retry queue for *queue*."""
        return f"{queue}.retry"

    @staticmethod
    def dlq(queue: str) -> str:
        """Name of the dead-letter (parking-lot) queue for *queue*."""
        return f"{queue}.dlq"

    async def ensure_dlx(self, source_queue: str, retry_ttl_ms: int) -> None:
        """Declare the retry + dead-letter queues backing *source_queue*.

        Topology (no changes to the work queue itself, so it never conflicts
        with an already-declared durable queue):

        - ``<queue>.retry`` holds failed messages for ``retry_ttl_ms`` and then
          dead-letters them back to ``<queue>`` via the default exchange.
        - ``<queue>.dlq`` is a durable parking lot for messages that exhausted
          their retries; it has no consumer and is inspected manually.
        """
        if self.channel is None:
            raise RuntimeError("Broker channel is not connected. Call connect() first.")

        await self.channel.declare_queue(
            self.retry_queue(source_queue),
            durable=True,
            arguments={
                "x-message-ttl": int(retry_ttl_ms),
                "x-dead-letter-exchange": "",
                "x-dead-letter-routing-key": source_queue,
            },
        )
        await self.channel.declare_queue(self.dlq(source_queue), durable=True)
        logger.info("dlx_declared", queue=source_queue, retry_ttl_ms=retry_ttl_ms)

    async def publish(
        self,
        queue: str,
        message: dict,
        priority: int = 5,
        headers: Optional[dict] = None,
        declare: bool = True,
    ) -> None:
        """Publish a JSON message to the specified queue.

        Args:
            queue: Target queue name (routing key).
            message: Dictionary payload to serialize and send.
            priority: Message priority (0-10, higher = more urgent).
            headers: Optional AMQP headers (e.g. retry counters).
            declare: Declare the target queue first. Set False when publishing
                to a queue declared elsewhere with specific arguments (retry/DLQ)
                to avoid a redeclare with mismatched arguments.

        Raises:
            RuntimeError: If the channel is not connected.
            Exception: Re-raised on publish failure after logging.
        """
        if self.channel is None:
            raise RuntimeError("Broker channel is not connected. Call connect() first.")

        try:
            if declare:
                await self._ensure_queue(queue)
            body = json.dumps(message, default=str).encode("utf-8")
            msg = aio_pika.Message(
                body=body,
                delivery_mode=aio_pika.DeliveryMode.PERSISTENT,
                priority=priority,
                content_type="application/json",
                headers=headers or {},
            )
            await self.channel.default_exchange.publish(msg, routing_key=queue)
            logger.info("message_published", queue=queue, priority=priority)
        except Exception as e:
            logger.error("message_publish_failed", queue=queue, error=str(e))
            raise

    async def consume(self, queue: str, handler: MessageHandler) -> None:
        """Start consuming messages from a queue.

        Args:
            queue: Queue name to consume from.
            handler: Async callback invoked for each incoming message.

        Raises:
            RuntimeError: If the channel is not connected.
            Exception: Re-raised on consumption setup failure.
        """
        if self.channel is None:
            raise RuntimeError("Broker channel is not connected. Call connect() first.")

        try:
            q = await self._ensure_queue(queue)
            await q.consume(handler)
            logger.info("consumer_started", queue=queue)
        except Exception as e:
            logger.error("consumer_start_failed", queue=queue, error=str(e))
            raise

    async def acknowledge(self, message: aio_pika.abc.AbstractIncomingMessage) -> None:
        """Positively acknowledge a message, removing it from the queue.

        Args:
            message: The incoming message to acknowledge.
        """
        try:
            await message.ack()
            logger.debug("message_acknowledged", delivery_tag=message.delivery_tag)
        except Exception as e:
            logger.error("message_ack_failed", delivery_tag=message.delivery_tag, error=str(e))
            raise

    async def reject(
        self,
        message: aio_pika.abc.AbstractIncomingMessage,
        requeue: bool = False,
    ) -> None:
        """Reject a message, optionally requeueing it.

        Args:
            message: The incoming message to reject.
            requeue: If True, the message will be returned to the queue
                for redelivery.  If False, it is discarded or sent to
                a dead-letter queue.
        """
        try:
            await message.reject(requeue=requeue)
            logger.info(
                "message_rejected",
                delivery_tag=message.delivery_tag,
                requeue=requeue,
            )
        except Exception as e:
            logger.error("message_reject_failed", delivery_tag=message.delivery_tag, error=str(e))
            raise

    async def close(self) -> None:
        """Close the RabbitMQ connection gracefully."""
        if self.connection and not self.connection.is_closed:
            await self.connection.close()
            logger.info("rabbitmq_disconnected")
        self.connection = None
        self.channel = None
