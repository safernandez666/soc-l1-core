"""Shared helper for scanning every incident out of Redis.

Factored out of ``api/dashboard.py``'s ``dashboard_kpis`` so
``api/incidents.py``'s ``GET /incidents`` / ``GET /incidents/{id}`` routes
can reuse the exact same scan instead of duplicating it. This is the one
place in the codebase that knows how to fetch "all incidents currently in
Redis".

Two round trips, not N+1: a cursor ``SCAN`` for the key names and one
``MGET`` for every value. It used to be ``KEYS`` plus one ``GET`` per key --
at the lab's 435 incidents a single dashboard load (16 endpoints, each
scanning) issued ~7,000 Redis commands; at the ~9,000 live keys this
platform is sized for (~300/day, 30-day TTL) that is ~145,000. No caching,
no pagination, no secondary datastore here: with the batch read the full
scan stays cheap enough to compute every result live.
"""

from __future__ import annotations

from typing import Any


async def fetch_all_incidents(redis_client: Any) -> list[dict]:
    """Return every incident currently stored in Redis, as plain dicts.

    A key that comes back empty/garbled (e.g. it expired between the scan
    and the ``MGET``) is silently skipped rather than raised -- callers get
    a best-effort snapshot, never a crash over one bad key.
    """
    keys = await redis_client.scan_keys("incident:*")
    return await redis_client.mget_json(keys)
