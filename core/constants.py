"""Shared constants for the core runtime.

This module defines queue names and TTL values used across the platform.
It intentionally carries only vendor-agnostic constants — pipeline-stage
TTL and queue-name constants — ported from the source fork's
``shared/constants.py``. Client-specific constants (SIEM agent ids, Redis
key patterns tied to specific integrations, risk-scoring weights, incident
ID formats, etc.) were dropped; plugins define their own as needed.
"""

# ---------------------------------------------------------------------------
# RabbitMQ Queue Names
# ---------------------------------------------------------------------------

QUEUE_ALERTS_RAW: str = "alerts.raw"
"""Queue for raw normalized alerts from ingestion."""

QUEUE_ENRICHMENT: str = "incidents.enrichment"
"""Queue for incidents awaiting enrichment."""

QUEUE_NARRATION: str = "incidents.narration"
"""Queue for enriched incidents awaiting narration/analysis."""

QUEUE_EXECUTION: str = "incidents.execution"
"""Queue for incidents with response plans awaiting execution."""

QUEUE_NOTIFICATIONS: str = "notifications"
"""Queue for all notifications."""

QUEUE_DLQ_PREFIX: str = "dlq"
"""Prefix for dead-letter queues."""

# ---------------------------------------------------------------------------
# TTL Values (seconds)
# ---------------------------------------------------------------------------

TTL_PIPELINE_STAGE = 2_592_000  # 30 days
"""TTL for the Redis key tracking an incident's current pipeline stage."""

TTL_ALERT = 2_592_000  # 30 days
"""TTL for a normalized Alert persisted in Redis (``alert:{id}``)."""

TTL_INCIDENT = 2_592_000  # 30 days
"""TTL for an Incident persisted in Redis (``incident:{id}``)."""
