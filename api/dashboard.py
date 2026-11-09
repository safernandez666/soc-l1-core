"""KPI dashboard API.

``GET /dashboard/kpis`` -- the 7 landing-page KPI numbers the dashboard page
(``api/static/dashboard.html``) renders, computed live on every call: a
Redis ``KEYS incident:*`` scan (via ``api/incidents_store.fetch_all_incidents``
-- the same idiom ``tests/integration/test_lab_e2e.py``'s
``poll_until_incident_created`` already uses against ``RedisClient.client``,
now shared with ``api/incidents.py``'s incidents-queue routes) plus the
live plugin registry.

No caching, no pagination, no secondary datastore here -- this platform's
real volume is ~300 incidents/day with a 30-day TTL (``core.constants.
TTL_INCIDENT``), so at most ~9,000 live ``incident:*`` keys. A Redis
``KEYS``/``SCAN`` over that is fast; this is explicitly out of scope per the
user's own scope decision for this feature (see the dispatch brief).

Response shape (field names are deliberately self-explanatory)::

    {
        "generated_at": "<ISO-8601 UTC timestamp this snapshot was computed at>",
        "period": "day" | "week" | "month",   # see "Period-aware KPIs" below
        "period_days": <int>,                  # 1 / 7 / 30
        "alerts_today": <int>,       # Incident.created_at within the
                                      # selected period's window (default
                                      # "day" = last 24h, inclusive of the
                                      # start, relative to now).
        "incidents_open": <int>,     # Incident.status != "closed" (i.e. still
                                      # open/in_progress/contained/resolved).
                                      # A SNAPSHOT, not period-windowed --
                                      # see "Period-aware KPIs" below.
        "pending_approval": <int>,   # incidents with >=1 actions_executed
                                      # entry whose status == "pending_approval"
                                      # -- counts INCIDENTS, not actions: one
                                      # incident with 2 pending actions still
                                      # counts once. Also a snapshot.
        "actions_today": {
            "total": <int>,          # automated + approved, below -- the two
                                      # are mutually exclusive (see below), so
                                      # this is the real count of distinct
                                      # actions_executed entries executed
                                      # within the selected period's window.
            "approved": <int>,       # actions_executed entries EXECUTED in the
                                      # window with approved_by set (a human
                                      # approved it before it ran). Checked
                                      # FIRST: approved_by is decisive -- "did
                                      # a human have to click approve" -- even
                                      # when the underlying action's manifest
                                      # also marks it automated=True (several
                                      # real plans do, e.g. narrator_planner's
                                      # DISABLE_USER/BLOCK_IP/quarantine
                                      # actions: automated=True paired with
                                      # approval_required=True, which starts
                                      # them as pending_approval regardless).
            "automated": <int>,      # actions_executed entries EXECUTED in the
                                      # window whose nested action.automated
                                      # is True AND whose status is one of
                                      # success/failed/simulated AND that are
                                      # NOT already counted in "approved" above
                                      # (no approved_by set) -- it actually ran
                                      # without a human ever approving it.
        },
        "open_by_priority": {        # breakdown of `incidents_open` above by
                                      # Incident.priority. Also a snapshot.
                                      # critical": <int>, "high": <int>, "medium": <int>, "low": <int>
        },
        "mitre_coverage": {           # api/mitre.py's compute_mitre_coverage(),
                                       # reused verbatim -- see that module.
                                       # Also period-independent.
            "covered_count": <int>,
            "total": <int>,
        },
        "connectors_active": <int>,  # enabled plugins, of any type (connector/
                                      # enricher/action) -- same is_plugin_enabled
                                      # check api/mitre.py uses, no duplicated
                                      # logic. Also period-independent.
        "trends": {                  # % change vs the immediately preceding
                                      # period of the same length -- see
                                      # "Period-aware KPIs" below. Only the
                                      # two FLOW metrics above get a trend;
                                      # the five snapshot metrics don't (see
                                      # below for why).
            "alerts_today": {"previous": <int>, "delta_pct": <float|null>},
            "actions_today": {"previous": <int>, "delta_pct": <float|null>},
        },
    }

Period-aware KPIs
------------------
``?period=day|week|month`` (default ``day``, and any other/garbled value
also falls back to ``day`` rather than erroring -- this endpoint already had
callers with no querystring at all per the "backward compatible" requirement,
and a bad querystring is closer to "no opinion" than to a client error here).
``day``/``week``/``month`` are windows of 1/7/30 days. Omitting the
querystring reproduces the exact pre-existing numbers (window = last 24h),
so this is a strictly additive change -- see ``tests/test_dashboard_api.py``'s
original fixtures, still green unmodified.

Only ``alerts_today`` and ``actions_today`` are genuinely "flow" metrics
(counted by ``created_at``/``executed_at`` falling inside a time window), so
only those two get a real period + trend treatment: the windowed count for
the CURRENT period, plus (under ``trends``) the count for the immediately
preceding period of the same length (e.g. period=week compares the last 7
days against the 7 days before that).

The other five KPIs (``incidents_open``, ``pending_approval``,
``open_by_priority``, ``mitre_coverage``, ``connectors_active``) are
instantaneous SYSTEM STATE, not flows -- "how many incidents are open RIGHT
NOW" has no meaningful "last week's value" without a retained history of
past snapshots, which this platform doesn't keep (Redis holds only the
incident's CURRENT status, not a timeline of its past ones). Rather than
fabricate a number by misusing created_at as a proxy, these five stay exactly
as they were pre-this-feature: live snapshots, unaffected by ``period``, with
no ``trends`` entry. This is a deliberate, documented simplification, not an
oversight.

Caveat for ``period=month``: incidents have a 30-day TTL in Redis
(``core.constants.TTL_INCIDENT``). The "previous period" window for a
30-day period is 60-30 days ago -- by the time any incident is that old it
has already expired out of Redis, so ``trends.alerts_today.previous`` (and
the automated/approved breakdown) will typically read 0 even on a live,
healthy system. This is expected, not a bug: there is no historical store to
compare against. The response never crashes over this -- it just reports
whatever (if anything) is still there.

Other dashboard endpoints (added alongside the above, same router)
--------------------------------------------------------------------
``GET /dashboard/timeseries?days=14``
    Daily counts of two audit-trail-derived series, sourced from the
    Postgres ``audit_events`` table (``migrations/001_init.sql``): alerts
    (``event_type = 'incident_created'``, matching ``agents/triage_agent.py``'s
    own ``self.logger.info("incident_created", ...)`` call site naming) and
    actions executed (``event_type = 'executor_action_dispatched'``,
    matching ``agents/executor_agent.py``'s own log call). See "On
    audit_events" below -- this table is not currently written to by any
    code in this repo, so in a live deployment today both series will read
    all zeros until a future task wires up an actual audit writer. The
    aggregation logic itself is exercised by seeding fake rows in tests.

``GET /dashboard/actions-breakdown?days=7``
    Daily counts of automatic / approved / rejected actions, split into 3
    series for a tabbed bar chart. Unlike the two endpoints above, this one
    is sourced from incidents' own ``actions_executed`` entries (Redis), NOT
    ``audit_events`` -- that data is real, already covered by
    ``dashboard_kpis``'s tests, and (for automatic/approved) carries a
    genuine ``executed_at`` timestamp. "Rejected" entries are the one gap:
    neither ``approve_action``'s checklist-reject path nor
    ``reject_incident`` (``api/main.py``) stamp a per-action rejection
    timestamp, so rejected entries are bucketed by the incident's
    ``updated_at`` (refreshed by ``reject_incident``, not by the
    checklist-reject path) falling back to its ``created_at`` -- a
    documented best-effort approximation, not an exact rejection time.

``GET /dashboard/incidents-by-priority?days=7``
    Daily incident counts by priority (critical/high/medium/low), for a
    stacked bar chart -- same Redis incidents, grouped by ``created_at``
    date and ``priority``, the same idiom ``open_by_priority`` above uses.

``GET /dashboard/recent-activity?limit=10``
    The most recent ``audit_events`` rows (any event_type), for the
    "Actividades recientes" feed. Same "currently unpopulated" caveat as
    ``/dashboard/timeseries`` applies -- see "On audit_events" below.

``GET /dashboard/new-assets?days=14``
    Daily counts of distinct hosts/IPs/accounts ("entities") seen for the
    FIRST TIME in an incident, for the 3rd sparkline card ("Nuevos
    activos/identidades vistas"). Sourced from Redis incidents (the same
    ``fetch_all_incidents`` idiom used by every endpoint above), NOT
    ``audit_events`` -- no identity data lives there anyway. See "On
    new-assets and the 30-day TTL" below for exactly which ``Incident``
    fields count as an "entity" and a big, deliberate caveat that comes
    from sourcing this from Redis specifically.

``GET /dashboard/attacks-by-country?days=30&limit=10``
    Total (not daily) incident counts by ``Incident.source_geo.country``,
    sorted descending and capped at ``limit``, each row carrying
    ``country_code``/``lat``/``lon`` (plus a top-level ``total``), for the
    "Ataques por país" map widget. See "On source_geo" below -- ``source_geo``
    is populated by the reputation enrichers, so this reads back an empty
    list only when no geo-capable enricher is enabled, never an error.

``GET /dashboard/incidents-by-agent?days=7&limit=10``
    Total (not daily) incident counts by ``Incident.agent_name`` (the
    Wazuh agent/host that reported the alert), sorted descending and capped
    at ``limit``, for the "Incidentes por equipo" mini-widget. See "On
    agent_name vs. a connector/channel breakdown" below for why this field
    was chosen over a connector/channel split.

The "Incidentes recientes" table intentionally has NO dedicated endpoint
here: ``GET /incidents`` (``api/incidents.py``) already returns incident
summaries sorted newest-first by ``created_at``, which is exactly what that
widget needs -- the dashboard page just takes the first ~10 of that
response. Adding a near-duplicate route would be pure duplication.

On audit_events
-----------------
``audit_events`` (``migrations/001_init.sql``) is a real Postgres table,
but as of this change NOTHING in this codebase writes to it -- grepping
``agents/`` and ``core/`` for ``audit_events``/``INSERT INTO`` turns up zero
writers. ``api/main.py``'s own module docstring says as much: "Real
authentication and audit logging are deferred to a future task." The
``event_type`` values this module filters on (``incident_created``,
``executor_action_dispatched``) are therefore NOT verified against a real
writer (there isn't one yet) -- they are chosen to match this codebase's
existing ``structlog`` event-name conventions at the two most semantically
equivalent call sites (``agents/triage_agent.py``'s incident-creation log,
``agents/executor_agent.py``'s post-dispatch log), so that the moment a
future task adds a real ``INSERT INTO audit_events`` using those same
names, these widgets light up with zero changes needed here. Until then,
every audit_events-backed route degrades gracefully to empty/zero data --
never a crash, never a guess dressed up as ground truth. See
``tests/test_dashboard_api.py`` for coverage of the aggregation logic
itself, seeded via a fake Postgres pool (``tests/conftest.py``'s
``fake_audit_pool``) since no writer exists to seed real rows from.

On identity/asset fields and the 30-day TTL (``/dashboard/new-assets``)
--------------------------------------------------------------------------
``_IDENTITY_FIELDS`` names which ``Incident`` fields count as an "entity"
for the new-assets sparkline -- verified against real, currently-running
code (grepping ``core/models.py``'s ``Incident`` and the plugins that
populate it), not just a naming-convention guess:

* ``source_ip`` / ``destination_ip`` -- set directly from the ingested
  alert by ``plugins/wazuh/connector.py``.
* ``user`` -- the affected account login. ``plugins/ad/enricher.py``'s own
  docstring says it in so many words: "an incident actually carries (see
  ``core.models.Incident.user``)" IS this codebase's ``sam_account_name``
  equivalent -- ``plugins/ad/ldap_client.py``'s ``_user_filter`` builds an
  LDAP ``sAMAccountName=`` filter straight from it.
* ``actor`` -- WHO performed the action (vs. ``user``, the affected
  party) -- same directory-audit distinction ``Incident``'s own field
  comments draw.
* ``agent_id`` -- the Wazuh agent (monitored host) that generated the
  alert -- also set directly by ``plugins/wazuh/connector.py``.

``agent_name`` (the human-readable hostname) is deliberately left OUT: it
is a 1:1 label for ``agent_id``, so counting both would double-count the
same host as two "new assets". ``source_geo``/``threat_intel``/
``user_context``/``actor_context`` are left out too -- those are
enrichment-stage OPINIONS about an identity already captured above (e.g.
"this IP geolocates to X"), not additional identities.

A value of ``None``, ``""``, or the literal string ``"unknown"``
(case-insensitive, see ``_IGNORED_IDENTITY_VALUES``) is ignored --
``plugins/wazuh/connector.py`` itself fills ``agent_id``/``agent_name``
with the literal string ``"unknown"`` when the source alert has no agent
block, and treating that placeholder as a real, countable identity would
manufacture one fake "new asset" per such alert.

The big caveat: an entity's "first seen" day is the earliest ``created_at``
across every incident Redis CURRENTLY holds, and Redis only retains ~30
days of incidents (``core.constants.TTL_INCIDENT``). An entity that
genuinely existed before that 30-day retention window -- say, a host that
has been alerting for months -- looks "new" the very first time it is
observed within the window, simply because nothing earlier is left to
compare against. Concretely: the earliest days of a long ``?days=`` lookback
(e.g. ``days=30``, right up against the TTL) will show an inflated/
misleading burst of "new" entities that were never actually new. This is a
known, documented limitation of sourcing "first seen" from a 30-day-TTL'd
store with no longer-lived history behind it -- not a bug to fix here (the
same category of gap as ``/dashboard/kpis``'s ``period=month`` trend
caveat above).

On source_geo (``/dashboard/attacks-by-country``)
----------------------------------------------------
``Incident.source_geo`` (``core.models.GeoData``, nested under
``Incident``) is a real, typed field, and it is now POPULATED by the
reputation enrichers: ``agents/enrichment_agent.py``'s ``_apply_geo_result``
reads the source-IP country a reputation source reports (AbuseIPDB /
VirusTotal give an ISO-2 code, OTX a full name, under ``details.country``)
and, via ``core.geo_countries.resolve``, writes ``source_geo`` with a
normalized country name, ISO-2 ``country_code`` and a representative
centroid ``lat``/``lon`` (a country-level marker, never a per-incident
geolocation claim). So on a live system the widget lights up once a
geo-capable reputation enricher is enabled in the marketplace AND real
incidents carry a public source IP that resolves to a known country.

With no such enricher enabled (or only private-IP incidents), the endpoint
still degrades to an empty ``countries: []`` -- never a crash, never a
fabricated country. The aggregation groups by ``source_geo.country`` and
carries ``country_code``/``lat``/``lon`` (first non-null per country) plus a
top-level ``total`` for the frontend map + flags. See
``tests/test_dashboard_api.py`` for coverage of the grouping/sorting/limit
logic, seeded directly into ``fake_cache`` the same way every other
Redis-incidents-sourced endpoint in this module is tested.

On agent_name vs. a connector/channel breakdown (``/dashboard/incidents-by-agent``)
----------------------------------------------------------------------------------------
An earlier idea for this 4th widget was a breakdown by ingestion
connector/channel. That was rejected: this codebase currently ships
exactly ONE connector-type plugin (``plugins/wazuh`` -- ``plugin.yaml``
declares ``type: [connector, enricher, action]``; ``plugins/ad/plugin.yaml``
declares no ``connector`` type at all, by its own docstring, because it
only enriches/acts and never ingests). A connector/channel breakdown on a
single-connector deployment would always read "100% Wazuh" -- a chart with
exactly one bar forever, carrying no real signal for an analyst to act on.

``agent_name`` (``Incident.agent_name``, set directly by
``plugins/wazuh/connector.py`` from the Wazuh agent block) is the genuinely
useful alternative: it identifies WHICH of the user's own monitored
hosts/machines is generating the most incidents, and -- unlike
``source_geo`` above -- this data is real and populated today on every
Wazuh-sourced incident. A future reader should not "fix" this back to a
connector/channel split: with only one connector plugin installed, that
breakdown is meaningless by construction, not merely incomplete.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any, Iterator

import asyncpg
import structlog
from fastapi import APIRouter, Request

from api.alerts_store import fetch_all_alerts
from api.incidents_store import fetch_all_incidents
from api.mitre import compute_mitre_coverage
from api.plugin_state import is_plugin_enabled
from core.mitre_ids import normalize_technique_ids

logger = structlog.get_logger()

router = APIRouter()

_OPEN_PRIORITIES = ("critical", "high", "medium", "low")
_RAN_WITHOUT_APPROVAL_STATUSES = ("success", "failed", "simulated")

# Period name -> window length. See the module docstring's "Period-aware
# KPIs" section. An unrecognized period string (including None/omitted)
# falls back to "day" -- see _resolve_period.
_PERIOD_WINDOWS: dict[str, timedelta] = {
    "day": timedelta(days=1),
    "week": timedelta(days=7),
    "month": timedelta(days=30),
}

# event_type values this module filters audit_events on. See the module
# docstring's "On audit_events" section for why these specific strings and
# why they are a documented assumption, not a verified-against-a-writer fact.
_ALERT_AUDIT_EVENT_TYPES = ("incident_created",)
_ACTION_EXECUTED_AUDIT_EVENT_TYPES = ("executor_action_dispatched",)

_MAX_TIMESERIES_DAYS = 90
_MAX_ACTIVITY_LIMIT = 100

# "Identity/asset" fields on Incident, for /dashboard/new-assets. See the
# module docstring's "On identity/asset fields" section for why these five
# and not e.g. agent_name/source_geo/user_context.
_IDENTITY_FIELDS = ("source_ip", "destination_ip", "user", "actor", "agent_id")
_IGNORED_IDENTITY_VALUES = {"", "unknown"}

# Incident.category values (core.models.IncidentCategory), for
# /dashboard/incidents-by-category. Kept as a plain tuple here (not an
# import of the enum) so this module doesn't need to import core.models
# just for 8 string literals.
_INCIDENT_CATEGORIES = (
    "malware",
    "intrusion",
    "policy_violation",
    "anomaly",
    "unauthorized_access",
    "data_exfiltration",
    "brute_force",
    "suspicious_activity",
)

# core.models.IncidentStatus values, for /dashboard/incidents-by-status.
_INCIDENT_STATUSES = ("open", "in_progress", "contained", "resolved", "closed")

# core.models.ActionType values, for /dashboard/actions-by-type.
_ACTION_TYPES = (
    "isolate_host",
    "block_ip",
    "disable_user",
    "reset_password",
    "notify",
    "quarantine_file",
    "create_ticket",
    "escalate",
)

# Alert.rule_level (core.models.Alert) is a Wazuh 1-15 integer severity
# scale. Kept as plain string keys (not an enum import) for the same
# reason as _INCIDENT_CATEGORIES above.
_RULE_LEVELS = tuple(str(level) for level in range(1, 16))


def _parse_iso(value: Any) -> datetime | None:
    """Best-effort parse of a stored ISO-8601 timestamp; ``None`` if missing/garbled."""
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed


def _incidents_since(incidents: list[dict], since_date: Any) -> Iterator[tuple[dict, datetime]]:
    """Yield ``(incident, created_at)`` for every *incidents* entry whose
    ``created_at`` parses and falls on/after *since_date*.

    Every ``/dashboard/incidents-by-*`` endpoint below repeated this same
    parse-and-filter step before doing its own counting; this is that one
    step, factored out.
    """
    for incident in incidents:
        created_at = _parse_iso(incident.get("created_at"))
        if created_at is None or created_at.date() < since_date:
            continue
        yield incident, created_at


def _resolve_period(period: str | None) -> tuple[str, timedelta]:
    """``period`` query param -> ``(normalized_name, window)``.

    Anything not in ``_PERIOD_WINDOWS`` (``None``, missing, typo'd) silently
    falls back to ``"day"`` -- see the module docstring for why this
    endpoint treats a bad/missing querystring as "no opinion" rather than a
    400, to stay backward compatible with callers that never pass one.
    """
    if period in _PERIOD_WINDOWS:
        return period, _PERIOD_WINDOWS[period]
    return "day", _PERIOD_WINDOWS["day"]


def _snapshot_counts(incidents: list[dict]) -> tuple[int, int, dict[str, int]]:
    """``(incidents_open, pending_approval, open_by_priority)`` -- the three
    period-INDEPENDENT snapshot KPIs. See the module docstring for why these
    don't vary with ``period``."""
    incidents_open = 0
    pending_approval = 0
    open_by_priority = dict.fromkeys(_OPEN_PRIORITIES, 0)

    for incident in incidents:
        is_open = incident.get("status") != "closed"
        if is_open:
            incidents_open += 1
            priority = incident.get("priority")
            if priority in open_by_priority:
                open_by_priority[priority] += 1

        # A handled/closed incident's leftover pending action is moot -- don't
        # count it (keeps the approval bell consistent with the queue, which
        # stopped showing "Pendiente" on resolved/contained rows).
        if incident.get("status") not in ("resolved", "contained", "closed"):
            actions = incident.get("actions_executed") or []
            if any(a.get("status") == "pending_approval" for a in actions):
                pending_approval += 1

    return incidents_open, pending_approval, open_by_priority


def _flow_counts(incidents: list[dict], start: datetime, end: datetime) -> tuple[int, int, int]:
    """``(alerts, actions_automated, actions_approved)`` for incidents/
    actions falling inside ``[start, end)``.

    This is the same classification logic the original (period-less)
    ``dashboard_kpis`` used inline, factored out and parameterized by an
    arbitrary window instead of a hardcoded "last 24h" cutoff, so it can be
    called once for the CURRENT period and once more for the PREVIOUS one
    (see ``_trend``) without duplicating the approved_by-wins-over-automated
    precedence rule in two places.
    """
    alerts = 0
    automated = 0
    approved = 0

    for incident in incidents:
        created_at = _parse_iso(incident.get("created_at"))
        if created_at is not None and start <= created_at < end:
            alerts += 1

        for entry in incident.get("actions_executed") or []:
            executed_at = _parse_iso(entry.get("executed_at"))
            if executed_at is None or not (start <= executed_at < end):
                continue
            # Mutually exclusive buckets: approved_by is checked FIRST and
            # wins even when the nested action is ALSO marked automated=True
            # -- see the module docstring / original regression test for why.
            if entry.get("approved_by"):
                approved += 1
                continue
            nested_action = entry.get("action") or {}
            if nested_action.get("automated") is True and entry.get("status") in (
                _RAN_WITHOUT_APPROVAL_STATUSES
            ):
                automated += 1

    return alerts, automated, approved


def _trend(current: int, previous: int) -> dict[str, Any]:
    """% change of *current* vs the immediately preceding, equal-length
    *previous* window.

    ``delta_pct`` is ``None`` when *previous* is 0 and *current* > 0 -- a
    "from zero" change has no finite percentage; fabricating one (e.g.
    +100000%) would be misleading, so the frontend renders this case as
    "nuevo" instead. 0 vs 0 is a real, well-defined 0% change.
    """
    if previous == 0:
        delta_pct: float | None = 0.0 if current == 0 else None
    else:
        delta_pct = round((current - previous) / previous * 100, 1)
    return {"previous": previous, "delta_pct": delta_pct}


@router.get("/dashboard/kpis")
async def dashboard_kpis(request: Request, period: str | None = None) -> dict:
    """Compute and return the 7 dashboard KPIs (+ period/trend metadata).
    See module docstring for the exact response shape."""
    redis_client = request.app.state.redis_client
    registry = request.app.state.plugin_registry
    config_service = request.app.state.config_service

    effective_period, window = _resolve_period(period)

    now = datetime.now(UTC)
    current_start = now - window
    previous_start = now - (2 * window)

    incidents = await fetch_all_incidents(redis_client)

    incidents_open, pending_approval, open_by_priority = _snapshot_counts(incidents)
    alerts_count, actions_automated, actions_approved = _flow_counts(incidents, current_start, now)
    prev_alerts_count, prev_actions_automated, prev_actions_approved = _flow_counts(
        incidents, previous_start, current_start
    )

    connectors_active = 0
    for plugin_id in registry:
        if await is_plugin_enabled(config_service, plugin_id):
            connectors_active += 1

    coverage = await compute_mitre_coverage(registry, config_service)

    return {
        "generated_at": now.isoformat(),
        "period": effective_period,
        "period_days": window.days,
        "alerts_today": alerts_count,
        "incidents_open": incidents_open,
        "pending_approval": pending_approval,
        "actions_today": {
            "total": actions_automated + actions_approved,
            "automated": actions_automated,
            "approved": actions_approved,
        },
        "open_by_priority": open_by_priority,
        "mitre_coverage": {
            "covered_count": coverage["covered_count"],
            "total": coverage["total"],
        },
        "connectors_active": connectors_active,
        "trends": {
            "alerts_today": _trend(alerts_count, prev_alerts_count),
            "actions_today": _trend(
                actions_automated + actions_approved,
                prev_actions_automated + prev_actions_approved,
            ),
        },
    }


@router.get("/dashboard/operational-kpis")
async def dashboard_operational_kpis(request: Request, days: int = 30) -> dict:
    """Operational indicators the top KPI strip does not cover, over the last
    ``days`` days: how much the AI actually analyzed and how sure it was, what
    happened to the response actions (executed vs simulated vs failed), and how
    often the configurable guardrails fired. All derived from the incidents in
    Redis -- ``confidence`` (``agents/narrator_agent``), ``actions_executed``
    statuses, and ``security_controls`` (``core.models.AppliedControl``).
    Percentages are ``None`` (not ``0``) when there is nothing in the window,
    so the UI shows an honest em dash rather than a fake 0%."""
    days = max(1, min(days, _MAX_TIMESERIES_DAYS))
    redis_client = request.app.state.redis_client
    now = datetime.now(UTC)
    since_date = (now - timedelta(days=days - 1)).date()

    incidents = await fetch_all_incidents(redis_client)
    in_window = [incident for incident, _created in _incidents_since(incidents, since_date)]
    total = len(in_window)

    confidences = [
        incident["confidence"]
        for incident in in_window
        if isinstance(incident.get("confidence"), (int, float))
    ]
    analyzed = len(confidences)

    outcomes = {"executed": 0, "simulated": 0, "failed": 0, "approved": 0, "pending_approval": 0, "rejected": 0}
    for incident in in_window:
        for action in incident.get("actions_executed") or []:
            status = action.get("status")
            if status in outcomes:
                outcomes[status] += 1

    incidents_with_control = sum(1 for incident in in_window if incident.get("security_controls"))
    rules_fired = sum(len(incident.get("security_controls") or []) for incident in in_window)

    # Time to first action (minutes) and the human approve/reject split, both
    # from the execution_log: "action_executed" carries the dispatch time, and
    # "actions_decided" records the approved/rejected lists at approval time.
    time_to_action: list[float] = []
    approved_n = rejected_n = 0
    for incident in in_window:
        created = _parse_iso(incident.get("created_at"))
        logs = incident.get("execution_log") or []
        for entry in logs:
            if entry.get("event") == "actions_decided":
                approved_n += len(entry.get("approved") or [])
                rejected_n += len(entry.get("rejected") or [])
        if created:
            acted = [t for t in (_parse_iso(e.get("at")) for e in logs if e.get("event") == "action_executed") if t]
            if acted:
                delta_min = (min(acted) - created).total_seconds() / 60.0
                if delta_min >= 0:
                    time_to_action.append(delta_min)

    def _pct(part: int) -> float | None:
        return round(part / total * 100, 1) if total else None

    def _median(values: list[float]) -> float | None:
        if not values:
            return None
        ordered = sorted(values)
        mid = len(ordered) // 2
        value = ordered[mid] if len(ordered) % 2 else (ordered[mid - 1] + ordered[mid]) / 2
        return round(value, 1)

    decided = approved_n + rejected_n
    return {
        "days": days,
        "incidents": total,
        "ai": {
            "analyzed": analyzed,
            "coverage_pct": _pct(analyzed),
            "avg_confidence": round(sum(confidences) / analyzed, 1) if analyzed else None,
        },
        "actions": {"total": sum(outcomes.values()), **outcomes},
        "controls": {
            "incidents_with_control": incidents_with_control,
            "rules_fired": rules_fired,
            "pct": _pct(incidents_with_control),
        },
        "response": {"time_to_action_min": _median(time_to_action), "samples": len(time_to_action)},
        "rejection_rate_pct": round(rejected_n / decided * 100, 1) if decided else None,
    }


@router.get("/dashboard/open-incident-aging")
async def dashboard_open_incident_aging(request: Request) -> dict:
    """How long the currently OPEN incidents (status ``open``/``in_progress``)
    have been waiting, bucketed by age since ``created_at`` -- the "¿se nos
    acumula el trabajo?" widget. Not windowed: it looks at the open backlog as
    it stands right now, whatever its age. ``oldest_days`` is the age of the
    oldest open incident, so a growing backlog is obvious at a glance."""
    redis_client = request.app.state.redis_client
    now = datetime.now(UTC)
    incidents = await fetch_all_incidents(redis_client)

    labels = ["< 1 día", "1-3 días", "3-7 días", "> 7 días"]
    counts = {label: 0 for label in labels}
    total = 0
    oldest_days = 0.0
    for incident in incidents:
        if incident.get("status") not in ("open", "in_progress"):
            continue
        created = _parse_iso(incident.get("created_at"))
        if created is None:
            continue
        total += 1
        days = (now - created).total_seconds() / 86400.0
        oldest_days = max(oldest_days, days)
        if days < 1:
            counts["< 1 día"] += 1
        elif days < 3:
            counts["1-3 días"] += 1
        elif days < 7:
            counts["3-7 días"] += 1
        else:
            counts["> 7 días"] += 1

    return {
        "total": total,
        "oldest_days": round(oldest_days, 1),
        "buckets": [{"label": label, "count": counts[label]} for label in labels],
    }


@router.get("/dashboard/incidents-by-source-ip")
async def dashboard_incidents_by_source_ip(request: Request, days: int = 30, limit: int = 8) -> dict:
    """Incident counts by ``Incident.source_ip`` over the last ``days`` days --
    the IPs that originated the most incidents, for the "Top IPs de origen"
    widget. Empty/``unknown`` source IPs are skipped, same convention as
    ``/dashboard/incidents-by-agent``."""
    days = max(1, min(days, _MAX_TIMESERIES_DAYS))
    limit = max(1, min(limit, _MAX_ACTIVITY_LIMIT))
    now = datetime.now(UTC)
    since_date = (now - timedelta(days=days - 1)).date()
    incidents = await fetch_all_incidents(request.app.state.redis_client)

    counts: dict[str, int] = {}
    for incident, _created in _incidents_since(incidents, since_date):
        ip = incident.get("source_ip")
        if not ip or str(ip).lower() == "unknown":
            continue
        counts[ip] = counts.get(ip, 0) + 1

    return {"days": days, "sources": [{"source_ip": ip, "count": c} for ip, c in _ranked_counts(counts, limit)]}


@router.get("/dashboard/incidents-by-actor")
async def dashboard_incidents_by_actor(request: Request, days: int = 30, limit: int = 8) -> dict:
    """Incident counts by the involved user (``Incident.user``) over the last
    ``days`` days -- the accounts in the most incidents, for the "Top usuarios
    afectados" widget. Empty/``unknown`` users are skipped."""
    days = max(1, min(days, _MAX_TIMESERIES_DAYS))
    limit = max(1, min(limit, _MAX_ACTIVITY_LIMIT))
    now = datetime.now(UTC)
    since_date = (now - timedelta(days=days - 1)).date()
    incidents = await fetch_all_incidents(request.app.state.redis_client)

    counts: dict[str, int] = {}
    for incident, _created in _incidents_since(incidents, since_date):
        user = incident.get("user")
        if not user or str(user).lower() == "unknown":
            continue
        counts[user] = counts.get(user, 0) + 1

    return {"days": days, "actors": [{"actor": user, "count": c} for user, c in _ranked_counts(counts, limit)]}


# ---------------------------------------------------------------------------
# audit_events access -- see the module docstring's "On audit_events"
# section for the big caveat (nothing currently writes to this table).
# ---------------------------------------------------------------------------


async def _get_audit_pool(request: Request) -> Any | None:
    """Return a pool-like object exposing an async ``.fetch(query, *args)``
    (the subset of asyncpg's ``Pool`` interface this module needs), or
    ``None`` if none is available.

    Tests inject a fake directly as ``request.app.state.audit_pool`` (see
    ``tests/conftest.py``'s ``fake_audit_pool`` fixture) -- checked FIRST,
    before ever touching ``asyncpg``, so unit tests never need a real
    Postgres connection. Production gets a real ``asyncpg`` pool built
    lazily from ``request.app.state.postgres_dsn`` (the same DSN
    ``ConfigService``/``api/main.py``'s ``/health`` check use) on first
    request, then cached on ``app.state.audit_pool`` and reused -- unlike
    ``/health``'s check, which deliberately opens/closes a throwaway pool
    every call.

    Never raises: a missing DSN or a failed connection attempt both return
    ``None``, exactly like ``/health``'s Postgres check treats either as
    "unhealthy" rather than crashing the whole response.
    """
    existing = getattr(request.app.state, "audit_pool", None)
    if existing is not None:
        return existing

    dsn = getattr(request.app.state, "postgres_dsn", None)
    if not dsn:
        return None

    try:
        pool = await asyncpg.create_pool(dsn, min_size=1, max_size=2)
    except Exception as exc:  # noqa: BLE001 - degrade to "no data", don't crash
        logger.warning("dashboard_audit_pool_connect_failed", error=str(exc))
        return None

    request.app.state.audit_pool = pool
    return pool


async def _fetch_audit_rows(request: Request, since: datetime, limit: int = 2000) -> list[dict]:
    """Rows from ``audit_events`` with ``timestamp >= since``, newest first.

    Deliberately fetches only ``timestamp``/``event_type``/``agent``/
    ``incident_id`` -- everything every caller in this module needs.
    event_type filtering and day-bucketing are done in PYTHON by callers
    (not in SQL) specifically so ``tests/conftest.py``'s fake pool can stay
    dumb (it just returns whatever rows a test seeded, ignoring the SQL
    text) while the real aggregation logic under test lives entirely in
    this module, not split across a query string nobody runs against a
    real Postgres in CI.

    Returns ``[]`` (never raises) when no pool is available or the query
    fails -- see ``_get_audit_pool``.
    """
    pool = await _get_audit_pool(request)
    if pool is None:
        return []

    try:
        rows = await pool.fetch(
            "SELECT timestamp, event_type, agent, incident_id FROM audit_events "
            "WHERE timestamp >= $1 ORDER BY timestamp DESC LIMIT $2",
            since,
            limit,
        )
    except Exception as exc:  # noqa: BLE001 - degrade to "no data", don't crash
        logger.warning("dashboard_audit_query_failed", error=str(exc))
        return []

    out: list[dict] = []
    for row in rows:
        ts = row["timestamp"]
        if isinstance(ts, str):
            ts = _parse_iso(ts)
        elif isinstance(ts, datetime) and ts.tzinfo is None:
            ts = ts.replace(tzinfo=UTC)
        if ts is None or ts < since:
            continue
        out.append(
            {
                "timestamp": ts,
                "event_type": row["event_type"],
                "agent": row["agent"],
                "incident_id": row["incident_id"],
            }
        )
    out.sort(key=lambda r: r["timestamp"], reverse=True)
    return out


def _daily_series(rows: list[dict], event_types: tuple[str, ...], days: int, now: datetime) -> list[dict]:
    """``days`` days of ``{"date": "YYYY-MM-DD", "count": N}``, oldest
    first, counting *rows* whose ``event_type`` is in *event_types*."""
    counts: dict[str, int] = {}
    for row in rows:
        if row["event_type"] not in event_types:
            continue
        key = row["timestamp"].date().isoformat()
        counts[key] = counts.get(key, 0) + 1

    return [
        {
            "date": (now - timedelta(days=offset)).date().isoformat(),
            "count": counts.get((now - timedelta(days=offset)).date().isoformat(), 0),
        }
        for offset in range(days - 1, -1, -1)
    ]


@router.get("/dashboard/timeseries")
async def dashboard_timeseries(request: Request, days: int = 14) -> dict:
    """Daily alert/action-executed counts for the sparkline cards, sourced
    from ``audit_events``. See module docstring's "On audit_events" caveat."""
    days = max(1, min(days, _MAX_TIMESERIES_DAYS))
    now = datetime.now(UTC)
    since = now - timedelta(days=days)

    rows = await _fetch_audit_rows(request, since, limit=max(days * 500, 2000))

    alerts_series = _daily_series(rows, _ALERT_AUDIT_EVENT_TYPES, days, now)
    actions_series = _daily_series(rows, _ACTION_EXECUTED_AUDIT_EVENT_TYPES, days, now)

    return {
        "days": days,
        "alerts": {
            "total": sum(point["count"] for point in alerts_series),
            "series": alerts_series,
        },
        "actions_executed": {
            "total": sum(point["count"] for point in actions_series),
            "series": actions_series,
        },
    }


@router.get("/dashboard/recent-activity")
async def dashboard_recent_activity(request: Request, limit: int = 10) -> dict:
    """The most recent ``audit_events`` rows, for the "Actividades
    recientes" feed. See module docstring's "On audit_events" caveat."""
    limit = max(1, min(limit, _MAX_ACTIVITY_LIMIT))
    now = datetime.now(UTC)
    since = now - timedelta(days=30)

    rows = await _fetch_audit_rows(request, since, limit=max(limit, 200))

    events = [
        {
            "timestamp": row["timestamp"].isoformat(),
            "agent": row["agent"],
            "event_type": row["event_type"],
            "incident_id": row["incident_id"],
        }
        for row in rows[:limit]
    ]
    return {"events": events}


# ---------------------------------------------------------------------------
# Incidents-sourced (Redis) breakdowns -- see module docstring for why these
# two use incidents' actions_executed / created_at rather than audit_events.
# ---------------------------------------------------------------------------


def _action_bucket_date(entry: dict, incident: dict) -> datetime | None:
    """Best-effort day to attribute one ``actions_executed`` entry to.

    success/failed/simulated entries carry their own ``executed_at`` -- use
    that. ``rejected`` entries carry none (neither ``approve_action``'s
    checklist-reject path nor ``reject_incident``'s whole-incident reject,
    both in ``api/main.py``, stamp a per-action rejection timestamp), so
    this falls back to the incident's own ``updated_at`` (refreshed by
    ``reject_incident``, NOT by the checklist-reject path) and, failing
    that, ``created_at``. Documented approximation -- see the module
    docstring.
    """
    executed_at = _parse_iso(entry.get("executed_at"))
    if executed_at is not None:
        return executed_at
    return _parse_iso(incident.get("updated_at")) or _parse_iso(incident.get("created_at"))


def _action_status_buckets(incidents: list[dict], since_date: Any) -> dict[str, dict[str, int]]:
    """``{"automatic": {date_str: count}, "approved": {...}, "rejected": {...}}``
    for ``actions_executed`` entries attributable to a day on/after
    *since_date* (a ``date``). Shared by ``/dashboard/actions-breakdown``
    (its 3 tabs directly) and ``/dashboard/automation-rate`` (which only
    needs "automatic"/"approved", to compute a ratio) -- factored out so
    both read the exact same classification instead of two copies able to
    silently drift apart.
    """
    buckets: dict[str, dict[str, int]] = {"automatic": {}, "approved": {}, "rejected": {}}
    for incident in incidents:
        for entry in incident.get("actions_executed") or []:
            bucket_dt = _action_bucket_date(entry, incident)
            if bucket_dt is None or bucket_dt.date() < since_date:
                continue
            key = bucket_dt.date().isoformat()
            status = entry.get("status")

            if status == "rejected":
                buckets["rejected"][key] = buckets["rejected"].get(key, 0) + 1
                continue
            if status not in _RAN_WITHOUT_APPROVAL_STATUSES:
                continue
            if entry.get("approved_by"):
                buckets["approved"][key] = buckets["approved"].get(key, 0) + 1
                continue
            nested_action = entry.get("action") or {}
            if nested_action.get("automated") is True:
                buckets["automatic"][key] = buckets["automatic"].get(key, 0) + 1
            # else: executed with neither approved_by nor automated=True --
            # shouldn't happen in practice; not counted in any of the 3
            # buckets rather than mis-filed into one.
    return buckets


def _dated_series(bucket: dict[str, int], days: int, now: datetime) -> list[dict]:
    """``days`` days of ``{"date": "YYYY-MM-DD", "count": N}``, oldest
    first, reading counts out of a ``{date_str: count}`` bucket."""
    return [
        {
            "date": (now - timedelta(days=offset)).date().isoformat(),
            "count": bucket.get((now - timedelta(days=offset)).date().isoformat(), 0),
        }
        for offset in range(days - 1, -1, -1)
    ]


@router.get("/dashboard/actions-breakdown")
async def dashboard_actions_breakdown(request: Request, days: int = 7) -> dict:
    """Daily automatic/approved/rejected action counts, for the tabbed
    "Acciones por día" bar chart. Sourced from incidents' own
    ``actions_executed`` (Redis) -- see module docstring for why."""
    days = max(1, min(days, _MAX_TIMESERIES_DAYS))
    redis_client = request.app.state.redis_client
    now = datetime.now(UTC)
    since_date = (now - timedelta(days=days - 1)).date()

    incidents = await fetch_all_incidents(redis_client)
    buckets = _action_status_buckets(incidents, since_date)

    return {
        "days": days,
        "automatic": _dated_series(buckets["automatic"], days, now),
        "approved": _dated_series(buckets["approved"], days, now),
        "rejected": _dated_series(buckets["rejected"], days, now),
    }


def _automation_rate_pct(automated: int, approved: int) -> float | None:
    """% of executed actions that ran automated (no human approval), of
    the ones that either ran automated OR were human-approved (rejected
    actions never ran, so they're excluded from the denominator -- this
    is a rate over EXECUTED actions, not over every action ever proposed).
    ``None`` (never ``0.0``) when both are 0 -- an undefined rate, not a
    real 0% -- see the module docstring.
    """
    total = automated + approved
    if total == 0:
        return None
    return round(automated / total * 100, 1)


@router.get("/dashboard/automation-rate")
async def dashboard_automation_rate(request: Request, days: int = 14) -> dict:
    """Daily automation rate (automated / (automated + approved) executed
    actions, as a %) for the "Tasa de automatización" sparkline, plus
    ``current_rate_pct`` (today's value -- the card's headline number).
    Reuses ``/dashboard/actions-breakdown``'s own classification -- see
    ``_action_status_buckets``."""
    days = max(1, min(days, _MAX_TIMESERIES_DAYS))
    redis_client = request.app.state.redis_client
    now = datetime.now(UTC)
    since_date = (now - timedelta(days=days - 1)).date()

    incidents = await fetch_all_incidents(redis_client)
    buckets = _action_status_buckets(incidents, since_date)

    series = []
    for offset in range(days - 1, -1, -1):
        key = (now - timedelta(days=offset)).date().isoformat()
        automated = buckets["automatic"].get(key, 0)
        approved = buckets["approved"].get(key, 0)
        series.append(
            {
                "date": key,
                "automated": automated,
                "approved": approved,
                "rate_pct": _automation_rate_pct(automated, approved),
            }
        )

    current_rate_pct = series[-1]["rate_pct"] if series else None
    return {"days": days, "current_rate_pct": current_rate_pct, "series": series}


@router.get("/dashboard/incidents-by-priority")
async def dashboard_incidents_by_priority(request: Request, days: int = 7) -> dict:
    """Daily incident counts by priority, for the stacked bar chart.
    Sourced from Redis incidents' ``created_at``/``priority`` -- same idiom
    ``open_by_priority`` (in ``/dashboard/kpis``) already uses."""
    days = max(1, min(days, _MAX_TIMESERIES_DAYS))
    redis_client = request.app.state.redis_client
    now = datetime.now(UTC)
    since_date = (now - timedelta(days=days - 1)).date()

    incidents = await fetch_all_incidents(redis_client)

    buckets: dict[str, dict[str, int]] = {p: {} for p in _OPEN_PRIORITIES}
    for incident, created_at in _incidents_since(incidents, since_date):
        priority = incident.get("priority")
        if priority not in buckets:
            continue
        key = created_at.date().isoformat()
        buckets[priority][key] = buckets[priority].get(key, 0) + 1

    dates = [(now - timedelta(days=offset)).date().isoformat() for offset in range(days - 1, -1, -1)]
    return {
        "days": days,
        "dates": dates,
        "by_priority": {p: [buckets[p].get(d, 0) for d in dates] for p in _OPEN_PRIORITIES},
    }


# ---------------------------------------------------------------------------
# "Nuevos activos/identidades vistas" -- addendum to the original brief.
# ---------------------------------------------------------------------------


def _first_seen_by_identity(incidents: list[dict]) -> dict[tuple[str, str], datetime]:
    """``{(field, value): earliest_created_at}`` across every *incidents*
    given -- one entry per distinct (field, value) pair, e.g.
    ``("source_ip", "10.0.0.5")`` and ``("user", "jdoe")`` are different
    "assets" even if their string values happened to collide.

    Deliberately takes ALL currently-stored incidents, not just the ones
    inside a chart's ``days`` window -- see ``dashboard_new_assets``'s
    docstring for why that matters (an identity's TRUE earliest appearance
    may be outside the chart window but still inside what Redis retains).
    See the module docstring's "On identity/asset fields" section for
    which fields and why, and why ``"unknown"``/empty values are skipped.
    """
    first_seen: dict[tuple[str, str], datetime] = {}
    for incident in incidents:
        created_at = _parse_iso(incident.get("created_at"))
        if created_at is None:
            continue
        for field in _IDENTITY_FIELDS:
            value = incident.get(field)
            if not isinstance(value, str) or value.strip().lower() in _IGNORED_IDENTITY_VALUES:
                continue
            key = (field, value)
            existing = first_seen.get(key)
            if existing is None or created_at < existing:
                first_seen[key] = created_at
    return first_seen


@router.get("/dashboard/new-assets")
async def dashboard_new_assets(request: Request, days: int = 14) -> dict:
    """Daily counts of distinct hosts/IPs/accounts seen for the FIRST TIME
    in an incident, for the "Nuevos activos/identidades vistas" sparkline.
    See module docstring for the exact field list and the TTL caveat."""
    days = max(1, min(days, _MAX_TIMESERIES_DAYS))
    redis_client = request.app.state.redis_client
    now = datetime.now(UTC)
    since_date = (now - timedelta(days=days - 1)).date()

    # Uses every incident Redis currently has (bounded by TTL_INCIDENT =
    # 30 days), NOT just the `days` window, so an identity whose true first
    # appearance is, say, 20 days ago isn't miscounted as "new" just
    # because it also shows up again inside the last 14 days. The
    # unavoidable gap: an identity whose real first appearance predates
    # even the 30-day Redis retention window will still look "new" the
    # first time it resurfaces, because nothing earlier is left to compare
    # against -- same category of caveat as /dashboard/kpis's period=month
    # trend, documented there too.
    incidents = await fetch_all_incidents(redis_client)
    first_seen = _first_seen_by_identity(incidents)

    counts: dict[str, int] = {}
    for first_seen_at in first_seen.values():
        if first_seen_at.date() < since_date:
            continue
        key = first_seen_at.date().isoformat()
        counts[key] = counts.get(key, 0) + 1

    series = _dated_series(counts, days, now)
    return {"days": days, "new_assets": {"total": sum(p["count"] for p in series), "series": series}}


# ---------------------------------------------------------------------------
# "Incidentes por categoría" -- the one EXTRA widget left to this module's
# judgment by the addendum. See module docstring for why this one.
# ---------------------------------------------------------------------------


@router.get("/dashboard/incidents-by-category")
async def dashboard_incidents_by_category(request: Request, days: int = 30) -> dict:
    """Total incident counts by ``Incident.category`` over the window, for
    a horizontal bar chart. Zero-filled over every known category (same
    ``dict.fromkeys`` idiom ``_snapshot_counts`` uses for
    ``open_by_priority``) so the chart always renders a consistent set of
    bars; a category value outside the known enum (e.g. a future addition)
    still gets counted, just appended rather than dropped.
    """
    days = max(1, min(days, _MAX_TIMESERIES_DAYS))
    redis_client = request.app.state.redis_client
    now = datetime.now(UTC)
    since_date = (now - timedelta(days=days - 1)).date()

    incidents = await fetch_all_incidents(redis_client)

    counts: dict[str, int] = dict.fromkeys(_INCIDENT_CATEGORIES, 0)
    for incident, _created_at in _incidents_since(incidents, since_date):
        category = incident.get("category") or "suspicious_activity"
        counts[category] = counts.get(category, 0) + 1

    return {"days": days, "by_category": counts}


# ---------------------------------------------------------------------------
# "Ataques por país" / "Incidentes por equipo" -- see the module docstring's
# "On source_geo" / "On agent_name vs. a connector/channel breakdown"
# sections for the big caveats behind each of these two.
# ---------------------------------------------------------------------------


def _ranked_counts(counts: dict[str, int], limit: int) -> list[tuple[str, int]]:
    """*counts* sorted by value descending, capped at *limit* rows. Ties
    break on the key itself (alphabetical) so the result is deterministic
    across calls/tests instead of depending on dict insertion order."""
    return sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:limit]


@router.get("/dashboard/attacks-by-country")
async def dashboard_attacks_by_country(request: Request, days: int = 30, limit: int = 10) -> dict:
    """Total incident counts by ``Incident.source_geo.country`` over the
    last ``days`` days, sorted descending and capped at ``limit`` rows, for
    the "Ataques por país" mini-widget. See the module docstring's "On
    source_geo" section: nothing currently writes ``source_geo``, so this
    reads back ``countries: []`` on a live system today -- never a crash,
    never a fabricated country."""
    days = max(1, min(days, _MAX_TIMESERIES_DAYS))
    limit = max(1, min(limit, _MAX_ACTIVITY_LIMIT))
    redis_client = request.app.state.redis_client
    now = datetime.now(UTC)
    since_date = (now - timedelta(days=days - 1)).date()

    incidents = await fetch_all_incidents(redis_client)

    counts: dict[str, int] = {}
    # Per country, the first non-null code/lat/lon seen -- so the map can
    # colour the region and drop a marker. The grouping key stays the display
    # ``country`` name (what this widget has always grouped by); the extra
    # geo fields ride alongside for the frontend.
    meta: dict[str, dict] = {}
    for incident, _created_at in _incidents_since(incidents, since_date):
        geo = incident.get("source_geo") or {}
        if not isinstance(geo, dict):
            continue
        country = geo.get("country")
        if not country:
            continue
        counts[country] = counts.get(country, 0) + 1
        slot = meta.setdefault(country, {"country_code": None, "lat": None, "lon": None})
        if slot["country_code"] is None and geo.get("country_code"):
            slot["country_code"] = geo.get("country_code")
        if slot["lat"] is None and geo.get("lat") is not None:
            slot["lat"] = geo.get("lat")
            slot["lon"] = geo.get("lon")

    ranked = _ranked_counts(counts, limit)
    total = sum(counts.values())
    return {
        "days": days,
        "total": total,
        "countries": [
            {
                "country": country,
                "count": count,
                "country_code": meta.get(country, {}).get("country_code"),
                "lat": meta.get(country, {}).get("lat"),
                "lon": meta.get(country, {}).get("lon"),
            }
            for country, count in ranked
        ],
    }


@router.get("/dashboard/incidents-by-agent")
async def dashboard_incidents_by_agent(request: Request, days: int = 7, limit: int = 10) -> dict:
    """Total incident counts by ``Incident.agent_name`` (the Wazuh
    agent/host that reported the alert) over the last ``days`` days, sorted
    descending and capped at ``limit`` rows, for the "Incidentes por
    equipo" mini-widget. See the module docstring's "On agent_name vs. a
    connector/channel breakdown" section for why this field and not a
    connector/channel split -- this codebase has exactly one connector
    plugin (Wazuh), so that split would always read 100% Wazuh. An
    empty/missing ``agent_name``, or the literal placeholder ``"unknown"``
    ``plugins/wazuh/connector.py`` fills in when the source alert has no
    agent block (same convention as ``/dashboard/new-assets``'s
    ``_IGNORED_IDENTITY_VALUES``), is skipped rather than counted as a
    real reporting host."""
    days = max(1, min(days, _MAX_TIMESERIES_DAYS))
    limit = max(1, min(limit, _MAX_ACTIVITY_LIMIT))
    redis_client = request.app.state.redis_client
    now = datetime.now(UTC)
    since_date = (now - timedelta(days=days - 1)).date()

    incidents = await fetch_all_incidents(redis_client)

    counts: dict[str, int] = {}
    for incident, _created_at in _incidents_since(incidents, since_date):
        agent_name = incident.get("agent_name")
        if not agent_name or agent_name.lower() == "unknown":
            continue
        counts[agent_name] = counts.get(agent_name, 0) + 1

    ranked = _ranked_counts(counts, limit)
    return {
        "days": days,
        "agents": [{"agent_name": agent_name, "count": count} for agent_name, count in ranked],
    }


@router.get("/dashboard/incidents-by-agent-daily")
async def dashboard_incidents_by_agent_daily(request: Request, days: int = 14, limit: int = 8) -> dict:
    """Daily incident counts per reporting host (``agent_name``) for the
    "Incidentes por equipo" HEATMAP: the top ``limit`` hosts by total over
    the window, each with a per-day ``counts`` series aligned to ``dates``
    (oldest -> newest). Same ``agent_name`` handling as
    ``/dashboard/incidents-by-agent`` (empty / ``"unknown"`` skipped) --
    this is that widget's daily-matrix form, not a replacement of its
    totals. ``max`` is the single busiest cell, so the frontend can scale
    colour intensity without a second pass."""
    days = max(1, min(days, _MAX_TIMESERIES_DAYS))
    limit = max(1, min(limit, _MAX_ACTIVITY_LIMIT))
    redis_client = request.app.state.redis_client
    now = datetime.now(UTC)
    since_date = (now - timedelta(days=days - 1)).date()
    dates = [(now - timedelta(days=offset)).date().isoformat() for offset in range(days - 1, -1, -1)]

    incidents = await fetch_all_incidents(redis_client)

    totals: dict[str, int] = {}
    per_day: dict[str, dict[str, int]] = {}
    for incident, created_at in _incidents_since(incidents, since_date):
        agent_name = incident.get("agent_name")
        if not agent_name or agent_name.lower() == "unknown":
            continue
        totals[agent_name] = totals.get(agent_name, 0) + 1
        bucket = per_day.setdefault(agent_name, {})
        key = created_at.date().isoformat()
        bucket[key] = bucket.get(key, 0) + 1

    ranked = _ranked_counts(totals, limit)
    agents = []
    max_cell = 0
    for agent_name, total in ranked:
        counts = [per_day.get(agent_name, {}).get(d, 0) for d in dates]
        if counts:
            max_cell = max(max_cell, max(counts))
        agents.append({"agent_name": agent_name, "total": total, "counts": counts})

    return {"days": days, "dates": dates, "agents": agents, "max": max_cell}


# ---------------------------------------------------------------------------
# "Por estado" / "Incidentes por día" / "MTTR" -- inspired by the richer
# dashboard already shipped for the Grupo Albanesi deployment
# (soc-albanesi), ported here using only fields this codebase's own
# Incident model actually has (status/created_at/updated_at) -- no
# resolved_at/closed_at field exists, so "resolved" below is a documented
# proxy, not an exact audit timestamp.
# ---------------------------------------------------------------------------


@router.get("/dashboard/incidents-by-status")
async def dashboard_incidents_by_status(request: Request, days: int = 30) -> dict:
    """Total incident counts by ``Incident.status`` over the window,
    zero-filled over every known status (same ``dict.fromkeys`` idiom as
    ``/dashboard/incidents-by-category``), for the "Por estado" chart.
    Counts incidents CREATED in the window by their CURRENT status -- a
    snapshot of where incidents created in this window sit right now, not
    a historical reconstruction of status at each point in time."""
    days = max(1, min(days, _MAX_TIMESERIES_DAYS))
    redis_client = request.app.state.redis_client
    now = datetime.now(UTC)
    since_date = (now - timedelta(days=days - 1)).date()

    incidents = await fetch_all_incidents(redis_client)

    counts: dict[str, int] = dict.fromkeys(_INCIDENT_STATUSES, 0)
    for incident, _created_at in _incidents_since(incidents, since_date):
        status = incident.get("status") or "open"
        counts[status] = counts.get(status, 0) + 1

    return {"days": days, "by_status": counts}


@router.get("/dashboard/incidents-daily")
async def dashboard_incidents_daily(request: Request, days: int = 14) -> dict:
    """Daily created vs. resolved incident counts for the Statistics area
    chart, with windows up to one year. Incidents are currently retained for
    30 days, so older buckets can legitimately be empty. "Created" buckets
    by ``created_at``, over the full incident history (not just ones created
    in the window -- same reason as ``/dashboard/new-assets``). "Resolved"
    is a documented proxy: this model has no dedicated ``closed_at`` or
    ``resolved_at`` field, so a closed incident is bucketed by ``updated_at``
    -- the day it was LAST touched, not necessarily the day it was first
    closed if something edited it again afterward. Good enough for a trend,
    not an audit-grade resolution timestamp."""
    days = max(1, min(days, 365))
    redis_client = request.app.state.redis_client
    now = datetime.now(UTC)
    since_date = (now - timedelta(days=days - 1)).date()

    incidents = await fetch_all_incidents(redis_client)

    created_bucket: dict[str, int] = {}
    resolved_bucket: dict[str, int] = {}
    for incident in incidents:
        created_at = _parse_iso(incident.get("created_at"))
        if created_at is not None and created_at.date() >= since_date:
            key = created_at.date().isoformat()
            created_bucket[key] = created_bucket.get(key, 0) + 1

        if incident.get("status") == "closed":
            updated_at = _parse_iso(incident.get("updated_at"))
            if updated_at is not None and updated_at.date() >= since_date:
                rkey = updated_at.date().isoformat()
                resolved_bucket[rkey] = resolved_bucket.get(rkey, 0) + 1

    return {
        "days": days,
        "created": _dated_series(created_bucket, days, now),
        "resolved": _dated_series(resolved_bucket, days, now),
    }


@router.get("/dashboard/mttr")
async def dashboard_mttr(request: Request, days: int = 30) -> dict:
    """Mean time to resolve, in minutes, for incidents closed within the
    window (closed-day approximated by ``updated_at`` -- see
    ``/dashboard/incidents-daily``'s docstring for why). Resolution time
    per incident is ``updated_at - created_at``, averaged across every
    closed incident counted. ``mttr_minutes`` is ``None`` (never ``0``)
    when nothing closed in the window -- ``0`` would claim an instant
    resolution that never happened."""
    days = max(1, min(days, _MAX_TIMESERIES_DAYS))
    redis_client = request.app.state.redis_client
    now = datetime.now(UTC)
    since_date = (now - timedelta(days=days - 1)).date()

    incidents = await fetch_all_incidents(redis_client)

    total_minutes = 0.0
    resolved_count = 0
    for incident in incidents:
        if incident.get("status") != "closed":
            continue
        created_at = _parse_iso(incident.get("created_at"))
        updated_at = _parse_iso(incident.get("updated_at"))
        if created_at is None or updated_at is None or updated_at.date() < since_date:
            continue
        total_minutes += (updated_at - created_at).total_seconds() / 60
        resolved_count += 1

    mttr_minutes = round(total_minutes / resolved_count, 1) if resolved_count else None
    return {"days": days, "mttr_minutes": mttr_minutes, "resolved_count": resolved_count}


# ---------------------------------------------------------------------------
# "Técnicas MITRE más vistas" / "Alertas por nivel de regla" / "Acciones
# por tipo" -- the 3 new widgets scoped directly with the user, built on
# real fields nothing currently charts.
# ---------------------------------------------------------------------------


@router.get("/dashboard/mitre-techniques")
async def dashboard_mitre_techniques(request: Request, days: int = 30, limit: int = 10) -> dict:
    """Total incident counts by MITRE ATT&CK technique id
    (``Incident.mitre_techniques``, copied verbatim from the source
    ``Alert`` by ``agents/triage_agent.py``, itself populated by
    ``plugins/wazuh/connector.py``'s own MITRE tagging) over the last
    ``days`` days, ranked descending and capped at ``limit``, for the
    "Técnicas MITRE más vistas" chart. One incident can carry multiple
    technique ids and contributes to every one of them -- unlike
    ``/dashboard/incidents-by-category``, these counts are NOT mutually
    exclusive and will not sum to the window's total incident count."""
    days = max(1, min(days, _MAX_TIMESERIES_DAYS))
    limit = max(1, min(limit, _MAX_ACTIVITY_LIMIT))
    redis_client = request.app.state.redis_client
    now = datetime.now(UTC)
    since_date = (now - timedelta(days=days - 1)).date()

    incidents = await fetch_all_incidents(redis_client)

    counts: dict[str, int] = {}
    for incident, _created_at in _incidents_since(incidents, since_date):
        # Only real technique ids: older incidents were tagged with the
        # whole rule.mitre block (tactic and technique NAMES included).
        for technique_id in normalize_technique_ids(incident.get("mitre_techniques")):
            counts[technique_id] = counts.get(technique_id, 0) + 1

    ranked = _ranked_counts(counts, limit)
    return {
        "days": days,
        "techniques": [{"technique_id": tid, "count": count} for tid, count in ranked],
    }


@router.get("/dashboard/alerts-by-severity")
async def dashboard_alerts_by_severity(request: Request, days: int = 7) -> dict:
    """Total alert counts by ``Alert.rule_level`` (Wazuh's own 1-15
    severity scale, see ``core.models.Alert``) over the last ``days``
    days, zero-filled over every level 1-15, for the "Alertas por nivel
    de regla" chart. Reads raw ``alert:*`` Redis keys
    (``api/alerts_store.py``) instead of the post-triage ``Incident`` --
    see that module's docstring for why this is the vendor's own severity
    score, not a duplicate of ``/dashboard/incidents-by-priority``'s
    triage-agent-derived priority, even though today it covers the exact
    same set of events. No fixed convention in this codebase maps
    rule_level ranges to a named severity band (Low/Medium/High/
    Critical); showing the raw 1-15 value avoids inventing one."""
    days = max(1, min(days, _MAX_TIMESERIES_DAYS))
    redis_client = request.app.state.redis_client
    now = datetime.now(UTC)
    since_date = (now - timedelta(days=days - 1)).date()

    alerts = await fetch_all_alerts(redis_client)

    counts: dict[str, int] = dict.fromkeys(_RULE_LEVELS, 0)
    for alert in alerts:
        timestamp = _parse_iso(alert.get("timestamp"))
        if timestamp is None or timestamp.date() < since_date:
            continue
        level = alert.get("rule_level")
        if level is None:
            continue
        key = str(level)
        counts[key] = counts.get(key, 0) + 1

    return {"days": days, "by_rule_level": counts}


@router.get("/dashboard/actions-by-type")
async def dashboard_actions_by_type(request: Request, days: int = 7) -> dict:
    """Total ``actions_executed`` counts by ``ActionType``
    (``isolate_host``, ``block_ip``, ...) over the last ``days`` days,
    zero-filled over every known type, for the "Acciones por tipo" chart.
    Uses the same per-entry day attribution as
    ``/dashboard/actions-breakdown`` (see ``_action_bucket_date``'s
    docstring for the rejected-entry fallback caveat). Counts every entry
    that has left ``pending_approval`` (success, failed, simulated, or
    rejected) -- a still-pending action has no outcome yet, so it is
    excluded rather than counted against its type."""
    days = max(1, min(days, _MAX_TIMESERIES_DAYS))
    redis_client = request.app.state.redis_client
    now = datetime.now(UTC)
    since_date = (now - timedelta(days=days - 1)).date()

    incidents = await fetch_all_incidents(redis_client)

    counts: dict[str, int] = dict.fromkeys(_ACTION_TYPES, 0)
    for incident in incidents:
        for entry in incident.get("actions_executed") or []:
            if entry.get("status") == "pending_approval":
                continue
            bucket_dt = _action_bucket_date(entry, incident)
            if bucket_dt is None or bucket_dt.date() < since_date:
                continue
            action_type = (entry.get("action") or {}).get("action_type")
            if not action_type:
                continue
            counts[action_type] = counts.get(action_type, 0) + 1

    return {"days": days, "by_action_type": counts}
