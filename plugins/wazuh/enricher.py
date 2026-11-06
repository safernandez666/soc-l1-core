"""WazuhActivityClient -- pulls a user's recent access history from the
Wazuh indexer (OpenSearch) to give downstream narration/triage a
behavioural baseline.

Ported from the source fork's ``agents/enrichment/wazuh_activity_client.py``
as-is (no behaviour change): the Wazuh *manager* (:55000) administers agents
and rules and does not search historical alerts; events live in the
*indexer* (:9200), index pattern ``wazuh-alerts-*``. This client queries
that store.

Two sources, because a given user can show up in either:

  1. **VPN SSL sessions** -- base event is ``tunnel-up``
     (``data.action: tunnel-up``), one per established session. User is
     ``data.dstuser``, source IP is ``data.remip``.
  2. **AD on-prem** -- successful logon on a domain controller
     (``EventID 4624``), user in ``data.win.eventdata.targetUserName``.

Besides the session count, the originating **country** (``data.srccountry``)
is gathered too: without it there is no way to answer the one question that
matters on an "unusual country" alert -- whether the user already connects
from there.

Off-hours is computed in Python against the same business-hours window and
timezone the risk scorer uses, so "off-hours" means the same thing
everywhere in the pipeline.

Deviation from the source fork: ``UserActivity`` and ``EventContext`` are
defined locally below (as plain dataclasses) instead of imported from
``shared.models`` -- that module doesn't exist in this repo (no shared
pipeline models have landed yet; see ``plugins/base.py``'s deviation note).
Only the import path changed; the query/aggregation logic is unchanged.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, time, timedelta, timezone
from typing import Any, List, Optional
from zoneinfo import ZoneInfo

import httpx
import structlog

from plugins.base import pick_config

logger = structlog.get_logger(__name__)

# Index pattern holding decoded alerts. Wazuh rotates daily into wazuh-alerts-4.x-*.
_INDEX_PATTERN = "wazuh-alerts-*"
# Hard cap on detail rows pulled per lookup. total_sessions stays exact (read
# from the total hit count); only the per-session breakdown is sampled.
_DETAIL_CAP = 1000


@dataclass
class UserActivity:
    """Behavioural baseline for a user, built from Wazuh indexer history."""

    lookback_days: int
    total_sessions: int
    vpn_sessions: int = 0
    ad_logons: int = 0
    distinct_source_ips: List[str] = field(default_factory=list)
    countries: List[str] = field(default_factory=list)
    off_hours_sessions: int = 0
    off_hours_ratio: float = 0.0
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    current_ip_seen_before: Optional[bool] = None
    current_country_seen_before: Optional[bool] = None
    sampled: int = 0
    truncated: bool = False
    failed_vpn_attempts: int = 0
    failed_vpn_distinct_ips: int = 0
    failed_vpn_countries: List[str] = field(default_factory=list)
    failed_vpn_last_seen: Optional[datetime] = None
    privileged_onprem: bool = False
    privileged_hosts: List[str] = field(default_factory=list)
    current_ip_distinct_users: int = 0
    current_ip_other_users: List[str] = field(default_factory=list)


@dataclass
class EventContext:
    """Base rate for a rule + what the user did right after the event."""

    lookback_days: int
    rule_id: Optional[str] = None
    rule_total: int = 0
    rule_for_user: int = 0
    followup_checked: bool = False
    followup_window_seconds: int = 0
    followup_logons: int = 0


class WazuhActivityClient:
    """Read-only client over the Wazuh indexer for per-user activity history."""

    def __init__(
        self,
        base_url: str,
        username: str,
        password: str,
        verify_ssl: bool = False,
        business_hours_start: int = 8,
        business_hours_end: int = 18,
        timezone_name: str = "UTC",
        timeout: float = 10.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self._auth = (username, password)
        self._verify_ssl = verify_ssl
        self._business_start = business_hours_start
        self._business_end = business_hours_end
        self._timeout = timeout
        try:
            self._tz = ZoneInfo(timezone_name)
        except Exception:  # noqa: BLE001 -- bad/missing tzdata -> UTC
            self._tz = timezone.utc

    # ------------------------------------------------------------------

    def _vpn_query(self, user: str, lookback_days: int) -> dict:
        """VPN SSL sessions for *user* (base event: tunnel-up)."""
        return {
            "size": _DETAIL_CAP,
            "track_total_hits": True,
            "sort": [{"timestamp": {"order": "desc"}}],
            "_source": ["timestamp", "data.remip", "data.srccountry"],
            "query": {
                "bool": {
                    "filter": [
                        {"term": {"data.dstuser": user}},
                        {"term": {"data.action": "tunnel-up"}},
                        {"range": {"timestamp": {"gte": f"now-{lookback_days}d"}}},
                    ]
                }
            },
        }

    def _vpn_fail_query(self, user: str, lookback_days: int) -> dict:
        """Failed VPN login attempts against *user* (``ssl-login-fail``).

        The query above answers "where does this user normally log in
        from?"; this one answers "is this account being attacked?". Goes
        via aggregation (``size: 0``): only the total, distinct IPs, and
        countries matter, not the per-event detail.
        """
        return {
            "size": 0,
            "track_total_hits": True,
            "query": {
                "bool": {
                    "filter": [
                        {"term": {"data.dstuser": user}},
                        {"term": {"data.action": "ssl-login-fail"}},
                        {"range": {"timestamp": {"gte": f"now-{lookback_days}d"}}},
                    ]
                }
            },
            "aggs": {
                "countries": {"terms": {"field": "data.srccountry", "size": 15}},
                "ips": {"cardinality": {"field": "data.remip"}},
                "last": {"max": {"field": "timestamp"}},
            },
        }

    def _privileged_query(self, sam: str, lookback_days: int) -> dict:
        """EventID 4672 -- special privileges assigned at logon.

        Signal that the account is administrative ON THAT MACHINE
        (SeBackupPrivilege, SeRestorePrivilege, SeTakeOwnershipPrivilege...).
        Note: 4672 uses ``subjectUserName``, not ``targetUserName`` -- the
        logon event (4624) puts the account in *target*, 4672 puts it in
        *subject* and never carries ``targetUserName``.
        """
        return {
            "size": 0,
            "track_total_hits": True,
            "query": {
                "bool": {
                    "filter": [
                        {"term": {"data.win.eventdata.subjectUserName": sam}},
                        {"term": {"data.win.system.eventID": "4672"}},
                        {"range": {"timestamp": {"gte": f"now-{lookback_days}d"}}},
                    ]
                }
            },
            "aggs": {"hosts": {"terms": {"field": "agent.name", "size": 10}}},
        }

    def _ip_users_query(self, ip: str, lookback_days: int) -> dict:
        """What OTHER users connected from the event's source IP.

        One user behind an IP is consistent with a traveller; many users
        behind the same IP is attack infrastructure.
        """
        return {
            "size": 0,
            "track_total_hits": True,
            "query": {
                "bool": {
                    "filter": [
                        {"term": {"data.remip": ip}},
                        {"range": {"timestamp": {"gte": f"now-{lookback_days}d"}}},
                    ]
                }
            },
            "aggs": {"users": {"terms": {"field": "data.dstuser", "size": 12}}},
        }

    def _ad_query(self, user: str, lookback_days: int) -> dict:
        """Successful on-prem AD logons for *user* (EventID 4624)."""
        return {
            "size": _DETAIL_CAP,
            "track_total_hits": True,
            "sort": [{"timestamp": {"order": "desc"}}],
            "_source": ["timestamp", "data.win.eventdata.ipAddress"],
            "query": {
                "bool": {
                    "filter": [
                        {"term": {"data.win.eventdata.targetUserName": user}},
                        {"term": {"data.win.system.eventID": "4624"}},
                        {"range": {"timestamp": {"gte": f"now-{lookback_days}d"}}},
                    ]
                }
            },
        }

    async def ping(self) -> bool:
        """Lightweight authenticated connectivity probe (indexer root).

        ``True`` on any 2xx response (URL reachable, credentials accepted);
        ``False`` on a non-2xx response or any connection error -- never
        raises.
        """
        try:
            async with httpx.AsyncClient(timeout=self._timeout, verify=self._verify_ssl) as client:
                resp = await client.get(f"{self.base_url}/", auth=self._auth)
        except Exception as exc:  # noqa: BLE001 -- unreachable/TLS/etc., fail-closed
            logger.warning("wazuh_indexer_ping_error", error=str(exc))
            return False
        if not (200 <= resp.status_code < 300):
            logger.warning("wazuh_indexer_ping_failed", status=resp.status_code)
            return False
        return True

    async def _search(
        self, client: "httpx.AsyncClient", query: dict, user: str, source: str
    ) -> Optional[dict]:
        """One ``_search`` against the indexer. ``None`` on failure (fail-soft)."""
        try:
            resp = await client.post(
                f"{self.base_url}/{_INDEX_PATTERN}/_search", json=query, auth=self._auth
            )
        except Exception as exc:  # noqa: BLE001 -- network/JSON/etc., fail-soft
            logger.warning("wazuh_activity_lookup_error", user=user, source=source, error=str(exc))
            return None
        if resp.status_code != 200:
            logger.warning(
                "wazuh_activity_query_failed",
                user=user,
                source=source,
                status=resp.status_code,
                body=resp.text[:300],
            )
            return None
        try:
            return resp.json()
        except ValueError:
            return None

    async def get_user_activity(
        self,
        user: str,
        lookback_days: int = 30,
        current_ip: Optional[str] = None,
        current_country: Optional[str] = None,
    ) -> Optional[UserActivity]:
        """Return a :class:`UserActivity` baseline for *user*, or ``None``.

        Combines VPN and on-prem AD logons. ``None`` only when NEITHER
        query could run -- the baseline is unknown there, and callers
        should say so explicitly. If both queries ran but found nothing,
        returns an empty (but known) baseline.
        """
        if not user:
            return None
        sam = user.split("@", 1)[0]

        async with httpx.AsyncClient(timeout=self._timeout, verify=self._verify_ssl) as client:
            vpn = await self._search(client, self._vpn_query(user, lookback_days), user, "vpn")
            ad = await self._search(client, self._ad_query(sam, lookback_days), sam, "ad")
            # These three run AFTER on purpose: they are context signals and
            # none of them should be able to take down the main baseline
            # (fail-soft).
            fails = await self._search(
                client, self._vpn_fail_query(user, lookback_days), user, "vpn_fail"
            )
            priv = await self._search(client, self._privileged_query(sam, lookback_days), sam, "priv")
            ip_users = None
            if current_ip:
                ip_users = await self._search(
                    client, self._ip_users_query(current_ip, lookback_days), current_ip, "ip_users"
                )

        if vpn is None and ad is None:
            return None

        extra = self._context_signals(fails, priv, ip_users, current_ip)

        vpn_rows, vpn_total = self._rows(vpn)
        ad_rows, ad_total = self._rows(ad)

        distinct_ips: List[str] = []
        countries: List[str] = []
        timestamps: List[datetime] = []
        off_hours = 0
        ip_seen = False
        country_seen = False

        def _add_ip(ip):
            nonlocal ip_seen
            if not ip:
                return
            if ip not in distinct_ips:
                distinct_ips.append(ip)
            if current_ip and ip == current_ip:
                ip_seen = True

        for row in vpn_rows:
            src = row.get("_source", {})
            data = src.get("data") or {}
            _add_ip(data.get("remip"))
            country = data.get("srccountry")
            if country and country not in countries:
                countries.append(country)
            if current_country and country and country.lower() == current_country.lower():
                country_seen = True
            ts = self._parse_ts(src.get("timestamp"))
            if ts is not None:
                timestamps.append(ts)
                if self._is_off_hours(ts):
                    off_hours += 1

        for row in ad_rows:
            src = row.get("_source", {})
            win = ((src.get("data") or {}).get("win") or {}).get("eventdata") or {}
            _add_ip(win.get("ipAddress"))
            ts = self._parse_ts(src.get("timestamp"))
            if ts is not None:
                timestamps.append(ts)

        total_sessions = vpn_total + ad_total
        if not total_sessions:
            # "No successful access" is NOT "nothing to report" -- an
            # account with zero sessions but hundreds of failed attempts is
            # exactly the case that needs attention, so context signals
            # travel through this branch too.
            logger.debug("wazuh_activity_no_history", user=user)
            return UserActivity(
                lookback_days=lookback_days, total_sessions=0, vpn_sessions=0, ad_logons=0, **extra
            )

        sampled = len(vpn_rows) + len(ad_rows)
        # The off-hours ratio is measured only against VPN: an AD logon at
        # 3am is usually a service, not a person.
        ratio = (off_hours / len(vpn_rows)) if vpn_rows else 0.0

        return UserActivity(
            lookback_days=lookback_days,
            total_sessions=total_sessions,
            vpn_sessions=vpn_total,
            ad_logons=ad_total,
            distinct_source_ips=distinct_ips[:25],
            countries=countries[:15],
            off_hours_sessions=off_hours,
            off_hours_ratio=round(ratio, 3),
            first_seen=min(timestamps) if timestamps else None,
            last_seen=max(timestamps) if timestamps else None,
            current_ip_seen_before=ip_seen if current_ip else None,
            current_country_seen_before=country_seen if current_country else None,
            sampled=sampled,
            truncated=total_sessions > sampled,
            **extra,
        )

    # ------------------------------------------------------------------

    def _context_signals(self, fails, priv, ip_users, current_ip: Optional[str]) -> dict:
        """Translate the three context queries into ``UserActivity`` fields.

        Each is independent: if one fails or the indexer returns no
        aggregations, that block stays at its neutral value and the rest
        continues. Never raises -- the main baseline cannot fall over a
        secondary signal.
        """
        out: dict = {}

        aggs = (fails or {}).get("aggregations") or {}
        if aggs:
            total = ((fails or {}).get("hits") or {}).get("total") or {}
            out["failed_vpn_attempts"] = total.get("value", 0) if isinstance(total, dict) else 0
            out["failed_vpn_distinct_ips"] = int((aggs.get("ips") or {}).get("value") or 0)
            out["failed_vpn_countries"] = [
                b["key"] for b in (aggs.get("countries") or {}).get("buckets", []) if b.get("key")
            ]
            last = (aggs.get("last") or {}).get("value_as_string")
            if last:
                out["failed_vpn_last_seen"] = self._parse_ts(last)

        aggs = (priv or {}).get("aggregations") or {}
        if priv is not None:
            total = ((priv or {}).get("hits") or {}).get("total") or {}
            n = total.get("value", 0) if isinstance(total, dict) else 0
            out["privileged_onprem"] = bool(n)
            out["privileged_hosts"] = [
                b["key"] for b in (aggs.get("hosts") or {}).get("buckets", []) if b.get("key")
            ]

        aggs = (ip_users or {}).get("aggregations") or {}
        if aggs:
            users = [b["key"] for b in (aggs.get("users") or {}).get("buckets", []) if b.get("key")]
            out["current_ip_distinct_users"] = len(users)
            out["current_ip_other_users"] = users[:12]

        return out

    async def get_event_context(
        self,
        rule_id: Optional[str],
        user: Optional[str],
        event_time: Optional[datetime],
        lookback_days: int = 30,
        followup_window_seconds: int = 120,
    ) -> Optional[EventContext]:
        """Base rate for the rule + successful logons right after the event.

        Fail-soft: returns whatever it could resolve, ``None`` only if
        neither query could run.
        """
        if not rule_id and not user:
            return None

        ctx = EventContext(lookback_days=lookback_days, rule_id=rule_id)
        got_something = False

        async with httpx.AsyncClient(timeout=self._timeout, verify=self._verify_ssl) as client:
            if rule_id:
                base = await self._search(
                    client, self._rule_rate_query(rule_id, user, lookback_days), user or "-", "rule_rate"
                )
                if base is not None:
                    got_something = True
                    _, ctx.rule_total = self._rows(base)
                    aggs = base.get("aggregations") or {}
                    ctx.rule_for_user = int((aggs.get("for_user") or {}).get("doc_count", 0))

            if user and event_time is not None:
                post = await self._search(
                    client,
                    self._followup_logon_query(user, event_time, followup_window_seconds),
                    user,
                    "followup",
                )
                if post is not None:
                    got_something = True
                    ctx.followup_checked = True
                    ctx.followup_window_seconds = followup_window_seconds
                    _, ctx.followup_logons = self._rows(post)

        if not got_something:
            return None
        logger.info(
            "event_context_enriched",
            user=user,
            rule_id=rule_id,
            rule_total=ctx.rule_total,
            rule_for_user=ctx.rule_for_user,
            followup_logons=ctx.followup_logons,
        )
        return ctx

    def _rule_rate_query(self, rule_id: str, user: Optional[str], lookback_days: int) -> dict:
        """How often the rule fired in the window, and how many hits are this user's."""
        for_user = (
            {
                "filter": {
                    "bool": {
                        "should": [
                            {"term": {"data.win.eventdata.targetUserName": user}},
                            {"term": {"data.dstuser": user}},
                        ],
                        "minimum_should_match": 1,
                    }
                }
            }
            if user
            else {"filter": {"match_none": {}}}
        )
        return {
            "size": 0,
            "track_total_hits": True,
            "query": {
                "bool": {
                    "filter": [
                        {"term": {"rule.id": rule_id}},
                        {"range": {"timestamp": {"gte": f"now-{lookback_days}d"}}},
                    ]
                }
            },
            "aggs": {"for_user": for_user},
        }

    def _followup_logon_query(self, user: str, event_time: datetime, window_seconds: int) -> dict:
        """Successful logons (4624) for *user* within *window_seconds* of the event."""
        if event_time.tzinfo is None:
            event_time = event_time.replace(tzinfo=timezone.utc)
        start = event_time.astimezone(timezone.utc)
        end = start + timedelta(seconds=window_seconds)
        return {
            "size": 0,
            "track_total_hits": True,
            "query": {
                "bool": {
                    "filter": [
                        {"term": {"data.win.eventdata.targetUserName": user}},
                        {"term": {"data.win.system.eventID": "4624"}},
                        {
                            "range": {
                                "timestamp": {"gte": start.isoformat(), "lte": end.isoformat()}
                            }
                        },
                    ]
                }
            },
        }

    @staticmethod
    def _rows(payload: Optional[dict]) -> tuple:
        """(rows, total) from a ``_search`` response; ``([], 0)`` if there was none."""
        if not payload:
            return [], 0
        hits = payload.get("hits", {})
        total = hits.get("total", {})
        total = total.get("value", 0) if isinstance(total, dict) else (total or 0)
        return hits.get("hits", []), total

    # ------------------------------------------------------------------

    def _is_off_hours(self, ts: datetime) -> bool:
        """True when *ts* (local time) falls outside the business-hours window."""
        local = ts.astimezone(self._tz).time()
        start = time(self._business_start, 0)
        end = time(self._business_end, 0)
        return not (start <= local <= end)

    @staticmethod
    def _parse_ts(value: Optional[str]) -> Optional[datetime]:
        """Parse a Wazuh ISO-8601 timestamp into an aware datetime."""
        if not value:
            return None
        try:
            # Wazuh emits e.g. "2026-06-25T12:40:08.123+0000"; normalize the
            # trailing offset so fromisoformat accepts it across versions.
            v = value.replace("Z", "+00:00")
            if len(v) >= 5 and v[-5] in "+-" and v[-3] != ":":
                v = v[:-2] + ":" + v[-2:]
            dt = datetime.fromisoformat(v)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt
        except (ValueError, TypeError):
            return None


class WazuhEnricherPlugin:
    """Adapts ``WazuhActivityClient`` to the ``EnricherPlugin`` shape.

    ``enrich`` duck-types its ``incident`` argument (a plain dict -- see
    ``plugins/base.py``'s ``EnricherPlugin``) for the same reason
    ``WazuhActionPlugin.execute`` does in ``action.py``.

    ``reconfigure`` (finding C2) accepts the operator's marketplace-stored
    configuration so the indexer client is not frozen to whatever
    ``os.environ`` held when this module was imported.
    """

    def __init__(self, client: Optional[WazuhActivityClient] = None) -> None:
        import os

        self._client = client or WazuhActivityClient(
            base_url=os.environ.get("WAZUH_INDEXER_URL", ""),
            username=os.environ.get("WAZUH_INDEXER_USER", ""),
            password=os.environ.get("WAZUH_INDEXER_PASSWORD", ""),
            verify_ssl=os.environ.get("WAZUH_INDEXER_VERIFY_SSL", "false").lower() == "true",
        )

    def reconfigure(self, cfg: dict) -> None:
        """Rebuild the indexer client from *cfg* (see ``plugin.yaml``).

        Reads the manifest's ``indexer_*`` block -- the Wazuh *indexer*
        (:9200) is a different service from the *manager* API (:55000) the
        ``action`` object talks to, so the two have separate config fields.
        A key the operator left unset keeps the current
        (environment-derived) value.
        """
        current = self._client
        self._client = WazuhActivityClient(
            base_url=str(pick_config(cfg, "indexer_url", current.base_url)),
            username=str(pick_config(cfg, "indexer_user", current._auth[0])),
            password=str(pick_config(cfg, "indexer_password", current._auth[1])),
            verify_ssl=bool(pick_config(cfg, "indexer_verify_ssl", current._verify_ssl)),
            business_hours_start=current._business_start,
            business_hours_end=current._business_end,
            timeout=current._timeout,
        )

    async def test_connection(self, cfg: dict) -> dict:
        """Live probe behind the marketplace's "Probar conexión" (see
        ``api/marketplace.py``'s duck-typed hook): authenticates against the
        manager API with the exact routine the ``action`` object uses, and,
        when an indexer URL is configured, against the indexer this enricher
        reads. Lives on the enricher because the marketplace asks the
        plugin's objects in order (connector, enricher, action) and uses the
        first probe it finds -- one probe covering both services beats two
        half-answers. Never raises: every failure becomes a reason in
        ``detail`` the operator can act on.
        """
        from plugins.wazuh.action import WazuhActiveResponse

        checks: dict[str, bool] = {}
        parts: list[str] = []

        url = str(cfg.get("url") or "").rstrip("/")
        manager = WazuhActiveResponse(
            api_url=url,
            username=str(cfg.get("user") or ""),
            password=str(cfg.get("password") or ""),
            verify_ssl=bool(cfg.get("verify_ssl", False)),
        )
        try:
            await manager._get_token()
            checks["manager_api"] = True
            parts.append(f"API del manager ({url}): autenticación ok")
        except httpx.HTTPStatusError as exc:
            checks["manager_api"] = False
            parts.append(f"API del manager ({url}): HTTP {exc.response.status_code} -- credenciales rechazadas")
        except Exception as exc:  # noqa: BLE001 -- unreachable, TLS, timeout
            checks["manager_api"] = False
            parts.append(f"API del manager ({url}): no se pudo conectar ({exc.__class__.__name__}: {exc})")

        indexer_url = str(cfg.get("indexer_url") or "").rstrip("/")
        if indexer_url:
            indexer_auth = (str(cfg.get("indexer_user") or ""), str(cfg.get("indexer_password") or ""))
            try:
                async with httpx.AsyncClient(timeout=5.0, verify=bool(cfg.get("indexer_verify_ssl", False))) as client:
                    resp = await client.get(f"{indexer_url}/", auth=indexer_auth)
                ok = 200 <= resp.status_code < 300
                checks["indexer"] = ok
                parts.append(
                    f"Indexer ({indexer_url}): ok" if ok
                    else f"Indexer ({indexer_url}): HTTP {resp.status_code} -- credenciales rechazadas"
                )
            except Exception as exc:  # noqa: BLE001
                checks["indexer"] = False
                parts.append(f"Indexer ({indexer_url}): no se pudo conectar ({exc.__class__.__name__}: {exc})")
        else:
            parts.append("Indexer: sin configurar (el enriquecimiento de actividad queda deshabilitado)")

        return {"success": all(checks.values()), "tested": True, "detail": "; ".join(parts), "checks": checks}

    async def enrich(self, incident: Any) -> dict:
        user = getattr(incident, "user", None)
        if user is None and isinstance(incident, dict):
            user = incident.get("user")

        if not user:
            return {"user_activity": None}
        # No indexer configured: say "not looked up" rather than spending a
        # connection attempt (and a fail-soft warning) on an empty URL.
        if not self._client.base_url:
            return {"user_activity": None}
        return {"user_activity": await self._client.get_user_activity(user)}


enricher = WazuhEnricherPlugin()
