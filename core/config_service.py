"""Runtime configuration service — merges defaults with PostgreSQL overrides.

Implements the full read/write interface for runtime-editable configuration
so other core/plugin components can depend on it immediately.
"""
from __future__ import annotations

import json

import asyncpg
from typing import Optional

import structlog

logger = structlog.get_logger()


def _loads(value) -> dict:
    """Decode a jsonb column value into a dict.

    asyncpg's default jsonb codec returns a JSON string, so callers that expect
    a dict must parse it. Already-decoded dicts pass through unchanged.
    """
    if isinstance(value, str):
        try:
            return json.loads(value)
        except (ValueError, TypeError):
            return {}
    return value or {}


class ConfigService:
    """Read/write runtime configuration stored in PostgreSQL."""

    TABLE_SQL = """
        CREATE TABLE IF NOT EXISTS runtime_config (
            key TEXT PRIMARY KEY,
            value JSONB NOT NULL DEFAULT '{}',
            updated_by TEXT,
            updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
        );
    """

    def __init__(self, dsn: str):
        self.dsn = dsn
        self._pool: Optional[asyncpg.Pool] = None

    async def connect(self):
        if self._pool is None:
            self._pool = await asyncpg.create_pool(
                self.dsn, min_size=1, max_size=2
            )
            # Ensure table exists
            try:
                await self._pool.execute(self.TABLE_SQL)
            except Exception as exc:
                logger.warning("runtime_config_table_init_failed", error=str(exc))

    async def close(self):
        if self._pool:
            await self._pool.close()
            self._pool = None

    async def get(self, key: str, default: Optional[dict] = None) -> Optional[dict]:
        """Get a single config value by key."""
        if self._pool is None:
            return default
        row = await self._pool.fetchrow(
            "SELECT value FROM runtime_config WHERE key = $1", key
        )
        if row and row["value"] is not None:
            return _loads(row["value"]) or default
        return default

    async def get_all(self) -> dict[str, dict]:
        """Get all runtime config as a dict of key -> value."""
        if self._pool is None:
            return {}
        rows = await self._pool.fetch("SELECT key, value FROM runtime_config")
        return {r["key"]: _loads(r["value"]) for r in rows}

    async def set(self, key: str, value: dict, updated_by: str = "system") -> None:
        """Set (upsert) a runtime config key."""
        if self._pool is None:
            raise RuntimeError("ConfigService not connected")
        await self._pool.execute(
            """
            INSERT INTO runtime_config (key, value, updated_by, updated_at)
            VALUES ($1, $2, $3, NOW())
            ON CONFLICT (key) DO UPDATE SET
                value = EXCLUDED.value,
                updated_by = EXCLUDED.updated_by,
                updated_at = NOW()
            """,
            key,
            json.dumps(value),  # jsonb column — asyncpg's codec expects a string
            updated_by,
        )
        logger.info("runtime_config_set", key=key, by=updated_by)

    async def delete(self, key: str) -> None:
        """Delete a runtime config key."""
        if self._pool is None:
            return
        await self._pool.execute(
            "DELETE FROM runtime_config WHERE key = $1", key
        )
