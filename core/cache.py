"""Async Redis client for the core runtime.

Provides a thin wrapper around redis.asyncio for caching, state storage,
and pipeline context management.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

import redis.asyncio as redis
import structlog

logger = structlog.get_logger()


class RedisClient:
    """Async Redis client with JSON serialization support.

    Manages connection lifecycle, key-value operations, and list
    operations used throughout the pipeline.

    Example:
        >>> cache = RedisClient("redis://localhost:6379/0")
        >>> await cache.connect()
        >>> await cache.set_json("incident:123", {"status": "open"}, ttl=3600)
        >>> data = await cache.get_json("incident:123")
        >>> await cache.close()
    """

    def __init__(self, redis_url: str) -> None:
        """Initialize the Redis client.

        Args:
            redis_url: Full Redis connection URL.
        """
        self.redis_url = redis_url
        self.client: Optional[redis.Redis] = None

    async def connect(self) -> None:
        """Establish connection to Redis and verify with PING."""
        try:
            self.client = redis.from_url(self.redis_url, decode_responses=True)
            await self.client.ping()
            logger.info("redis_connected", url=self.redis_url)
        except Exception as e:
            logger.error("redis_connection_failed", url=self.redis_url, error=str(e))
            raise

    async def get(self, key: str) -> Optional[str]:
        """Retrieve a string value by key.

        Args:
            key: The Redis key to look up.

        Returns:
            The stored string value, or None if the key does not exist.
        """
        if self.client is None:
            raise RuntimeError("Redis client is not connected. Call connect() first.")
        try:
            value = await self.client.get(key)
            logger.debug("redis_get", key=key, hit=value is not None)
            return value
        except Exception as e:
            logger.error("redis_get_failed", key=key, error=str(e))
            raise

    async def set(self, key: str, value: str, ttl: int = 3600) -> None:
        """Store a string value with an optional TTL.

        Args:
            key: The Redis key to store under.
            value: The string value to store.
            ttl: Time-to-live in seconds (default: 1 hour).

        Raises:
            Exception: Re-raised on write failure after logging.

        A failed write used to be logged and then swallowed (finding I5),
        which made it silent data loss: the agent's ``process`` returned
        normally, ``BaseAgent._handle`` acked the message, and the incident
        was gone -- while the pipeline reported success. Every other method
        on this class re-raises, and ``BaseAgent._handle_failure`` already
        turns an exception into a retry-with-backoff and then a DLQ park,
        which is exactly the handling a lost write needs.
        """
        if self.client is None:
            raise RuntimeError("Redis client is not connected. Call connect() first.")
        try:
            await self.client.setex(key, ttl, value)
            logger.debug("redis_set", key=key, ttl=ttl)
        except Exception as e:
            logger.error("redis_set_failed", key=key, error=str(e))
            raise

    async def incr(self, key: str, ttl: int = 86_400) -> int:
        """Atomically increment a counter, (re)setting its TTL on first bump.

        Args:
            key: The Redis key to increment.
            ttl: Expiry (seconds) applied when the key is first created.

        Returns:
            The counter's new value.

        Raises:
            Exception: Re-raised on failure after logging.

        This used to return ``0`` on failure (finding I5). Its one caller is
        ``agents/triage_agent.py``'s ``_generate_incident_id``, which formats
        the counter into ``INC-YYYYMMDD-0000`` -- so every incident created
        while Redis was unhealthy got the SAME id and silently overwrote the
        previous one's record. Raising lets ``BaseAgent``'s existing
        retry/DLQ handling hold the alert until the counter works again,
        which is the only outcome that doesn't lose incidents.
        """
        if self.client is None:
            raise RuntimeError("Redis client is not connected. Call connect() first.")
        try:
            value = await self.client.incr(key)
            if value == 1:
                # First increment of a fresh key — attach the rollover TTL.
                await self.client.expire(key, ttl)
            return value
        except Exception as e:
            logger.error("redis_incr_failed", key=key, error=str(e))
            raise

    async def get_json(self, key: str) -> Optional[Dict[str, Any]]:
        """Retrieve and deserialize a JSON value by key.

        Args:
            key: The Redis key to look up.

        Returns:
            The deserialized dictionary, or None if the key does not exist.
        """
        raw = await self.get(key)
        if raw is None:
            return None
        try:
            return json.loads(raw)
        except json.JSONDecodeError as e:
            logger.error("redis_json_decode_failed", key=key, error=str(e))
            raise

    async def scan_keys(self, pattern: str) -> list[str]:
        """Every key matching *pattern*, via cursor-based ``SCAN`` rather than
        ``KEYS`` -- ``KEYS`` walks the whole keyspace in one blocking call,
        which stalls every agent sharing this Redis while a dashboard
        request runs. Same result, non-blocking."""
        if self.client is None:
            raise RuntimeError("Redis client is not connected. Call connect() first.")
        return [key async for key in self.client.scan_iter(match=pattern, count=1000)]

    async def mget_json(self, keys: list[str]) -> list[Dict[str, Any]]:
        """Fetch and deserialize many JSON values in ONE round trip (``MGET``).

        Returns only the values that exist and parse; a key that expired
        between the scan and this call (``None``) or holds garbled JSON is
        skipped and logged rather than failing the whole batch -- callers
        get a best-effort snapshot, same contract ``get_json`` callers had
        when they looped one key at a time.
        """
        if self.client is None:
            raise RuntimeError("Redis client is not connected. Call connect() first.")
        if not keys:
            return []
        values: list[Dict[str, Any]] = []
        for key, raw in zip(keys, await self.client.mget(keys)):
            if raw is None:
                continue
            try:
                values.append(json.loads(raw))
            except json.JSONDecodeError as e:
                logger.error("redis_json_decode_failed", key=key, error=str(e))
        return values

    async def set_json(self, key: str, value: Dict[str, Any], ttl: int = 3600) -> None:
        """Serialize and store a dictionary as JSON with an optional TTL.

        Args:
            key: The Redis key to store under.
            value: The dictionary to serialize and store.
            ttl: Time-to-live in seconds (default: 1 hour).

        Raises:
            Exception: Re-raised on write failure, via ``set`` (finding I5).
        """
        raw = json.dumps(value, default=str)
        await self.set(key, raw, ttl=ttl)

    async def lpush(self, key: str, value: str) -> None:
        """Push a value onto the left side of a list.

        Args:
            key: The Redis list key.
            value: The value to push.
        """
        if self.client is None:
            raise RuntimeError("Redis client is not connected. Call connect() first.")
        try:
            await self.client.lpush(key, value)
            logger.debug("redis_lpush", key=key)
        except Exception as e:
            logger.error("redis_lpush_failed", key=key, error=str(e))
            raise

    async def lrange(self, key: str, start: int, end: int) -> List[str]:
        """Retrieve a range of elements from a list.

        Args:
            key: The Redis list key.
            start: Zero-based start index (inclusive).
            end: Zero-based end index (inclusive). Use -1 for all.

        Returns:
            List of string values in the specified range.
        """
        if self.client is None:
            raise RuntimeError("Redis client is not connected. Call connect() first.")
        try:
            result = await self.client.lrange(key, start, end)
            logger.debug("redis_lrange", key=key, start=start, end=end, count=len(result))
            return result
        except Exception as e:
            logger.error("redis_lrange_failed", key=key, error=str(e))
            raise

    async def delete(self, key: str) -> None:
        """Delete a key from Redis.

        Args:
            key: The Redis key to delete.
        """
        if self.client is None:
            raise RuntimeError("Redis client is not connected. Call connect() first.")
        try:
            await self.client.delete(key)
            logger.debug("redis_delete", key=key)
        except Exception as e:
            logger.error("redis_delete_failed", key=key, error=str(e))
            raise

    async def exists(self, key: str) -> bool:
        """Check if a key exists in Redis.

        Args:
            key: The Redis key to check.

        Returns:
            True if the key exists, False otherwise.
        """
        if self.client is None:
            raise RuntimeError("Redis client is not connected. Call connect() first.")
        try:
            result = await self.client.exists(key)
            return bool(result)
        except Exception as e:
            logger.error("redis_exists_failed", key=key, error=str(e))
            raise

    async def close(self) -> None:
        """Close the Redis connection gracefully."""
        if self.client:
            await self.client.close()
            logger.info("redis_disconnected")
        self.client = None
