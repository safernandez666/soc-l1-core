"""Shared helper for scanning every alert out of Redis.

Mirrors ``api/incidents_store.py``'s ``fetch_all_incidents`` (same
``SCAN`` + ``MGET`` batch read), for ``alert:*`` keys (written by
``agents/triage_agent.py`` with ``core.constants.TTL_ALERT``, 30 days).
Nothing in this codebase read these back before
``/dashboard/alerts-by-severity`` -- every other dashboard widget reads the
post-triage ``Incident`` record instead.

As of ``agents/triage_agent.py``'s current ``process()``, an ``alert:*``
key and its ``incident:*`` counterpart are always written together, in
the same call, after the duplicate check -- a duplicate alert is dropped
before either is written. So this is NOT a wider event set than
incidents-by-* (it won't surface alerts "filtered out" before triage);
it is the exact same set of events, viewed through the raw pre-triage
``Alert`` fields (e.g. ``rule_level``, the vendor's own 1-15 severity
score) rather than the triage agent's own derived ``Incident.priority``.
"""

from __future__ import annotations

from typing import Any


async def fetch_all_alerts(redis_client: Any) -> list[dict]:
    """Return every alert currently stored in Redis, as plain dicts.

    Same best-effort contract as ``fetch_all_incidents``: an expired or
    garbled key is skipped rather than raised.
    """
    keys = await redis_client.scan_keys("alert:*")
    return await redis_client.mget_json(keys)
