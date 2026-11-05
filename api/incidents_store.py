"""Shared helper for scanning every incident out of Redis.

Factored out of ``api/dashboard.py``'s ``dashboard_kpis`` (which used to
inline ``await redis_client.client.keys("incident:*")`` followed by a
``get_json`` per key) so ``api/incidents.py``'s ``GET /incidents`` / ``GET
/incidents/{id}`` routes can reuse the exact same scan instead of
duplicating it. This is now the one place in the codebase that knows how
to fetch "all incidents currently in Redis".

Same scope note as before: no caching, no pagination, no secondary
datastore here -- this platform's real volume is ~300 incidents/day with a
30-day TTL (``core.constants.TTL_INCIDENT``), so at most ~9,000 live
``incident:*`` keys. A Redis ``KEYS``/``SCAN`` over that is fast enough for
both call sites (the dashboard KPIs and the incidents queue) to compute
their result live, with no caching layer.
"""

from __future__ import annotations

from typing import Any


async def fetch_all_incidents(redis_client: Any) -> list[dict]:
    """Return every incident currently stored in Redis, as plain dicts.

    Scans ``incident:*`` via ``redis_client.client.keys()`` (the same idiom
    ``tests/integration/test_lab_e2e.py``'s ``poll_until_incident_created``
    already uses against a real connection), then ``get_json``s each key.
    A key that comes back empty/garbled (e.g. it expired between the
    ``KEYS`` scan and the ``GET``) is silently skipped rather than raised --
    callers get a best-effort snapshot, never a crash over one bad key.
    """
    keys = await redis_client.client.keys("incident:*")
    incidents: list[dict] = []
    for key in keys:
        incident = await redis_client.get_json(key)
        if incident:
            incidents.append(incident)
    return incidents
