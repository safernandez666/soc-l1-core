"""Shared helper for scanning every alert out of Redis.

Mirrors ``api/incidents_store.py``'s ``fetch_all_incidents``, for
``alert:*`` keys (written by ``agents/triage_agent.py`` with
``core.constants.TTL_ALERT``, 30 days). Nothing in this codebase read
these back before ``/dashboard/alerts-by-severity`` -- every other
dashboard widget reads the post-triage ``Incident`` record instead.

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

    Same best-effort idiom as ``fetch_all_incidents``: a key that comes
    back empty/garbled (e.g. it expired between the ``KEYS`` scan and the
    ``GET``) is silently skipped rather than raised.
    """
    keys = await redis_client.client.keys("alert:*")
    alerts: list[dict] = []
    for key in keys:
        alert = await redis_client.get_json(key)
        if alert:
            alerts.append(alert)
    return alerts
