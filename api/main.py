"""FastAPI application: health, generic config, plugin marketplace + MITRE
coverage, and the incident approve/reject state machine.

Scope for this phase (Task 6 of the soc-l1-core phase-1 plan) is narrower
than the source fork's ``api/main.py`` in three ways, each backed by a
controller ruling in ``.superpowers/sdd/2026-11-04-soc-l1-core-phase1/
progress.md`` (search "Ruling (pre-Task-6"):

1. ``/config`` is a minimal generic ``GET /config`` / ``POST /config/{key}``
   pair over Task 1's ``ConfigService`` -- NOT the fork's ~1000-line
   ``/config/integrations|suppression|branding|confianza|notifications``
   namespace (superseded by this file's own marketplace API, or an
   explicitly deferred single-fork feature).

2. ``/incidents/{id}/approve`` and ``/incidents/{id}/reject`` port the
   fork's real business-logic state machine (pending/approved/rejected
   transitions on the Redis-stored incident JSON, the three call shapes,
   re-queueing to the executor on approve) AS-IS. What is explicitly NOT
   ported, per a direct user decision: the magic-link/session/Entra ID
   auth layer (``api/auth.py``, ``config/settings.py``,
   ``shared/action_token.py``) and the ``AuditLogger`` dependency
   (``shared/audit_logger.py``) -- none of those four files are used here.

   *** KNOWN, INTENTIONAL GAP (deferred to a future task): these two
   endpoints ship in this phase with NO real authentication and NO audit
   logging. *** ``_authorize_incident_action`` below is a trivial,
   explicitly-documented placeholder: an optional shared-secret header
   (``X-SOC-L1-API-KEY``), enforced only when the ``SOC_L1_API_KEY``
   environment variable is set; if it is unset (the default), every
   request is allowed through unconditionally. This is acceptable ONLY
   because phase 1 is pre-production/lab-scoped (no production migration
   happens in phase 1 per the plan's Global Constraints) and because the
   gap is disclosed here and in task-6-report.md, not silently dropped.

3. ``/health`` is ported as-is from the fork (Redis/RabbitMQ/Postgres
   checks), adapted to call Task 1's ``RedisClient``/``BrokerClient`` and a
   direct ``asyncpg`` check against the same Postgres DSN ``ConfigService``
   uses.

``api/incidents.py`` (the incidents-queue-screen feature, added after the
above) is mounted the same way as ``api/marketplace.py``/``api/mitre.py``
and, like those two, does NOT call ``_check_api_key`` below -- see that
module's docstring for why this matches existing convention rather than
inventing a new one.

``api/guardrails.py`` (the configurable guardrail-rules CRUD API, added
after the above) is mounted the same way and follows the same convention:
no ``_check_api_key`` call, for the same reason documented in
``api/incidents.py``'s docstring.

One guardrail rule is SEEDED on production startup (the privileged-account
hard block -- "No tocar cuentas privilegiadas"), from
``_build_production_app``'s ``_lifespan`` and deliberately NOT from
``create_app``: ``create_app`` also builds the app the test suite drives
(``tests/conftest.py``'s ``api_app``), which must keep starting from an
empty rule list. See ``api/guardrails.ensure_default_guardrails``.
"""

from __future__ import annotations

import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import asyncpg
import structlog
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from api import dashboard, guardrails, incidents, marketplace, mitre
from api.guardrails import ensure_default_guardrails
from api.plugin_state import is_reserved_config_key
from core.cache import RedisClient
from core.config_service import ConfigService
from core.constants import QUEUE_EXECUTION, TTL_INCIDENT
from core.message_broker import BrokerClient
from plugins.registry import load_registry

logger = structlog.get_logger()

PLUGINS_DIR = Path(__file__).resolve().parent.parent / "plugins"

# Task 7's config/marketplace/MITRE Tailwind UI lives here (plain static
# files -- the three pages fetch Task 6's JSON API client-side, there is no
# server-side templating). Task 6 had no static pages to serve yet, so this
# mount is added now, as a minimal, in-scope addition.
STATIC_DIR = Path(__file__).resolve().parent / "static"

# Placeholder-auth header name -- see module docstring, point 2.
API_KEY_HEADER = "X-SOC-L1-API-KEY"


def create_app(
    *,
    redis_client: Any,
    broker_client: Any,
    config_service: Any,
    plugin_registry: dict | None = None,
    postgres_dsn: str | None = None,
    api_key: str | None = None,
) -> FastAPI:
    """Build the FastAPI app wired to the given core clients.

    A factory (rather than a single module-level app built straight from the
    environment) so tests can inject in-memory fakes for
    ``redis_client``/``broker_client``/``config_service`` instead of needing
    a real Redis/RabbitMQ/Postgres. The production entrypoint, ``app`` at
    the bottom of this module, calls this with real clients built from the
    environment.
    """
    app = FastAPI(
        title="SOC L1 Core API",
        description="Vendor-agnostic SOC L1 marketplace + MITRE coverage + incident API",
        version="0.1.0",
    )
    app.state.redis_client = redis_client
    app.state.broker_client = broker_client
    app.state.config_service = config_service
    app.state.plugin_registry = (
        plugin_registry if plugin_registry is not None else load_registry(PLUGINS_DIR)
    )
    app.state.postgres_dsn = postgres_dsn
    app.state.api_key = api_key

    app.include_router(marketplace.router)
    app.include_router(mitre.router)
    app.include_router(dashboard.router)
    app.include_router(incidents.router)
    app.include_router(guardrails.router)

    if STATIC_DIR.is_dir():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/")
    async def root() -> RedirectResponse:
        """The KPI dashboard (``api/static/dashboard.html``) is this
        platform's real landing page now -- redirect the bare root to it."""
        return RedirectResponse(url="/static/dashboard.html")

    def _check_api_key(request: Request) -> None:
        """Shared shared-secret-header check -- see module docstring, point 2.

        Applied to ``/config`` (both methods) as well as approve/reject:
        once finding 1's fix excludes plugin secrets from the generic
        ``/config`` namespace, the remaining exposure is that namespace
        being wide open to anyone who can reach the API at all. Same
        placeholder, same caveat: a no-op unless ``SOC_L1_API_KEY`` is set.
        """
        expected = app.state.api_key
        if expected:
            provided = request.headers.get(API_KEY_HEADER)
            if provided != expected:
                raise HTTPException(status_code=401, detail="Invalid or missing API key")

    # -----------------------------------------------------------------
    # Health
    # -----------------------------------------------------------------

    @app.get("/health")
    async def health_check() -> JSONResponse:
        """Generic liveness/readiness check: Redis, RabbitMQ, Postgres."""
        checks: dict[str, str] = {}

        try:
            redis_conn = getattr(app.state.redis_client, "client", None)
            if redis_conn is None:
                raise RuntimeError("not connected")
            await redis_conn.ping()
            checks["redis"] = "healthy"
        except Exception as exc:  # noqa: BLE001 - report, don't crash the health route
            checks["redis"] = f"unhealthy: {exc}"

        try:
            amqp_conn = getattr(app.state.broker_client, "connection", None)
            if amqp_conn is not None and not amqp_conn.is_closed:
                checks["rabbitmq"] = "healthy"
            else:
                checks["rabbitmq"] = "unhealthy: disconnected"
        except Exception as exc:  # noqa: BLE001
            checks["rabbitmq"] = f"unhealthy: {exc}"

        try:
            dsn = app.state.postgres_dsn
            if not dsn:
                raise RuntimeError("no Postgres DSN configured")
            pool = await asyncpg.create_pool(dsn, min_size=1, max_size=1)
            try:
                await pool.fetchval("SELECT 1")
            finally:
                await pool.close()
            checks["postgres"] = "healthy"
        except Exception as exc:  # noqa: BLE001
            checks["postgres"] = f"unhealthy: {exc}"

        overall = "healthy" if all(v == "healthy" for v in checks.values()) else "degraded"
        return JSONResponse({"status": overall, "checks": checks})

    # -----------------------------------------------------------------
    # Generic config (scoped-down per ruling 2 -- see module docstring)
    # -----------------------------------------------------------------

    @app.get("/config")
    async def get_config() -> dict:
        """The full current runtime config, as persisted in ``runtime_config``.

        Excludes plugin-state keys (``plugin_enabled:*``/``plugin_config:*``)
        entirely -- those are owned by ``api/marketplace.py`` and are never
        exposed through this generic namespace, both because it applies no
        secret redaction and because echoing them back here would be a
        distinction without a difference from exposing them unredacted (see
        ``api/plugin_state.py``'s ``is_reserved_config_key`` docstring).

        INTENTIONALLY UNAUTHENTICATED (read-only): unlike ``POST
        /config/{key}`` below (which still calls ``_check_api_key``), this
        route does NOT check the API key. Reading config here carries no
        secret-bearing risk once plugin-state keys are excluded as above --
        there is nothing left in this namespace that ``_check_api_key``
        would meaningfully protect. ``api/static/config.html`` has no way
        to supply the ``X-SOC-L1-API-KEY`` header, so requiring it here
        would make the config page permanently unusable whenever
        ``SOC_L1_API_KEY`` is set. Do NOT add ``_check_api_key`` back to
        this route -- if you need to lock down reads, the mutation path
        (``POST /config/{key}``) is already covered.
        """
        all_config = await app.state.config_service.get_all()
        return {key: value for key, value in all_config.items() if not is_reserved_config_key(key)}

    @app.post("/config/{key}")
    async def set_config(key: str, request: Request) -> dict:
        """Set one runtime config key's value (a JSON object).

        Rejects any ``plugin_enabled:*``/``plugin_config:*`` key with 403:
        those are owned exclusively by ``api/marketplace.py``'s
        ``enable``/``disable``/``config`` routes, which are the only code
        that knows how to enforce the "last enabled connector" 409 guard and
        secret redaction. Writing to them through this generic route would
        silently bypass both.
        """
        _check_api_key(request)
        if is_reserved_config_key(key):
            raise HTTPException(
                status_code=403,
                detail=(
                    f"'{key}' is a reserved plugin-state key; manage it via "
                    "POST /plugins/{id}/enable|disable|config instead of /config"
                ),
            )
        try:
            value = await request.json()
        except Exception:  # noqa: BLE001 - garbled/empty body
            value = None
        if not isinstance(value, dict):
            raise HTTPException(status_code=400, detail="Config value must be a JSON object")
        await app.state.config_service.set(key, value)
        return {"key": key, "value": value}

    # -----------------------------------------------------------------
    # Incident approve/reject state machine (ruling 1 -- see module docstring)
    # -----------------------------------------------------------------

    async def _authorize_incident_action(request: Request) -> dict:
        """Placeholder authorization for approve/reject.

        *** Real authentication and audit logging are deferred to a future
        task -- this is a known, intentional, user-approved gap for this
        phase, not a silent omission. *** See the module docstring.

        Chosen placeholder: an optional shared-secret header
        (``X-SOC-L1-API-KEY``) checked against the ``SOC_L1_API_KEY``
        env var, only when that env var is set. Unset (the default in dev/
        tests) means no auth check at all.
        """
        _check_api_key(request)
        return {"username": request.headers.get("X-SOC-L1-ACTOR", "operator")}

    @app.post("/incidents/{incident_id}/approve")
    async def approve_action(
        incident_id: str,
        request: Request,
        action_index: int | None = None,
    ) -> dict:
        """Approve pending action(s) on an incident.

        Three call shapes, in order of precedence (ported as-is from the
        fork's ``approve_action``):

        * **Checklist** -- JSON body ``{"selected": [0, 2]}``: the selected
          actions are approved and every *other* pending action is
          REJECTED (an unticked box is a decision, not an omission).
        * **Single** -- ``?action_index=N``: approve just N, leave the rest
          pending.
        * **All** -- neither: approve every pending action.

        Actions already ``success`` are left untouched (not re-executed).
        """
        user = await _authorize_incident_action(request)
        redis_client = app.state.redis_client
        incident = await redis_client.get_json(f"incident:{incident_id}")
        if not incident:
            raise HTTPException(status_code=404, detail="Incident not found")

        actions = incident.get("actions_executed", [])

        body: dict = {}
        if request.headers.get("content-type", "").startswith("application/json"):
            try:
                body = await request.json() or {}
            except Exception:  # noqa: BLE001 - garbled/empty body = "no selection"
                body = {}

        selected = body.get("selected")
        if selected is not None:
            if not isinstance(selected, list) or any(
                not isinstance(i, int) or i < 0 or i >= len(actions) for i in selected
            ):
                raise HTTPException(status_code=400, detail="Invalid selection")
            candidates = list(dict.fromkeys(selected))
        elif action_index is not None:
            if action_index < 0 or action_index >= len(actions):
                raise HTTPException(status_code=400, detail="Invalid action index")
            candidates = [action_index]
        else:
            candidates = list(range(len(actions)))

        all_pending = [i for i, a in enumerate(actions) if a.get("status") == "pending_approval"]
        pending = [i for i in candidates if actions[i].get("status") == "pending_approval"]

        # In checklist mode an empty tick-list is meaningful: "run none of
        # these" -- it rejects the pending actions instead of erroring.
        if not pending and selected is None:
            raise HTTPException(status_code=400, detail="No pending actions to approve")

        approved_actions: list[str] = []
        approved_at = datetime.now(UTC).isoformat()
        for i in pending:
            actions[i]["status"] = "approved"
            actions[i]["approved_by"] = user.get("username", "operator")
            actions[i]["approved_at"] = approved_at
            actions[i]["decided_by"] = user.get("username", "operator")
            approved_actions.append(actions[i].get("action", {}).get("action_type", "unknown"))

        rejected_indices: list[int] = []
        rejected_actions: list[str] = []
        if selected is not None:
            for i in all_pending:
                if i in pending:
                    continue
                actions[i]["status"] = "rejected"
                actions[i]["result_message"] = (
                    f"Discarded by {user.get('username', 'operator')} "
                    "- not selected in the action plan"
                )
                actions[i]["decided_by"] = user.get("username", "operator")
                rejected_indices.append(i)
                rejected_actions.append(actions[i].get("action", {}).get("action_type", "unknown"))

        incident["actions_executed"] = actions
        # ttl=TTL_INCIDENT (30 days), matching every other writer of this
        # key (triage, narrator, executor). Omitting it fell back to
        # RedisClient.set_json's 1-hour default, so approving an action
        # silently shortened the incident's lifetime from 30 days to an
        # hour -- after which the incident the operator just acted on
        # vanished (finding I4).
        await redis_client.set_json(f"incident:{incident_id}", incident, ttl=TTL_INCIDENT)

        # Re-queue the incident so the Executor picks up the now-approved
        # action. The Executor is idempotent: only the freshly "approved"
        # action(s) run; anything already "success" is skipped.
        try:
            await app.state.broker_client.publish(QUEUE_EXECUTION, incident)
        except Exception as exc:
            logger.error("approve_requeue_failed", incident_id=incident_id, error=str(exc))
            raise HTTPException(
                status_code=503, detail="Could not queue approved action for execution"
            ) from exc

        logger.info(
            "action_approved",
            incident_id=incident_id,
            approved_indices=pending,
            approved_actions=approved_actions,
            rejected_indices=rejected_indices,
            rejected_actions=rejected_actions,
            by=user.get("username"),
        )
        return {
            "status": "approved",
            "incident_id": incident_id,
            "approved": approved_actions,
            "count": len(approved_actions),
            "rejected": rejected_actions,
            "rejected_count": len(rejected_actions),
        }

    @app.post("/incidents/{incident_id}/reject")
    async def reject_incident(incident_id: str, request: Request) -> dict:
        """Reject and close an incident; its still-pending actions are
        rejected too (so a closed incident never keeps inflating a
        pending-approval count)."""
        user = await _authorize_incident_action(request)
        redis_client = app.state.redis_client
        incident = await redis_client.get_json(f"incident:{incident_id}")
        if not incident:
            raise HTTPException(status_code=404, detail="Incident not found")

        body: dict = {}
        if request.headers.get("content-type", "").startswith("application/json"):
            try:
                body = await request.json() or {}
            except Exception:  # noqa: BLE001
                body = {}
        reason = body.get("reason", "") if body else ""

        incident["status"] = "closed"
        incident["updated_at"] = datetime.now(UTC).isoformat()
        incident["closure_reason"] = reason or "Manually rejected"
        for action in incident.get("actions_executed", []):
            if action.get("status") == "pending_approval":
                action["status"] = "rejected"
        # ttl=TTL_INCIDENT -- see the note in approve_action (finding I4).
        await redis_client.set_json(f"incident:{incident_id}", incident, ttl=TTL_INCIDENT)

        logger.info("incident_rejected", incident_id=incident_id, reason=reason, by=user.get("username"))
        return {"status": "rejected", "incident_id": incident_id}

    return app


def _build_production_app() -> FastAPI:
    """Entrypoint used by ``uvicorn api.main:app`` -- real clients from env."""
    redis_url = os.environ.get("REDIS_URL", "redis://localhost:6379/0")
    amqp_url = os.environ.get("RABBITMQ_URL", "amqp://guest:guest@localhost:5672/")
    postgres_dsn = os.environ.get("POSTGRES_DSN", "postgresql://soc:soc@localhost:5432/soc_l1")

    @asynccontextmanager
    async def _lifespan(app: FastAPI) -> AsyncIterator[None]:
        await app.state.redis_client.connect()
        await app.state.broker_client.connect()
        await app.state.config_service.connect()
        # Seed the one default guardrail rule (the privileged-account block)
        # HERE rather than in create_app: create_app also builds the test app
        # (tests/conftest.py's api_app fixture), and those tests must keep
        # starting from zero rules. See
        # api/guardrails.ensure_default_guardrails for the idempotency and
        # delete-vs-recreate semantics.
        #
        # A failure here is logged and does NOT abort startup: the floor it
        # restores is "an operator cannot approve their way past a krbtgt
        # reset", while the pre-existing DESTRUCTIVE_ACTIONS floor (always
        # require human approval) is hardcoded and unaffected. Refusing to
        # boot the whole API over a transient config-store read would take
        # the SOC's console down for strictly less safety.
        try:
            seeded = await ensure_default_guardrails(app.state.config_service)
            if seeded is not None:
                logger.info("default_guardrail_seeded", rule_id=seeded.get("id"))
        except Exception as exc:  # noqa: BLE001 -- log, don't block startup
            logger.error("default_guardrail_seed_failed", error=str(exc))
        logger.info("api_startup_complete")
        try:
            yield
        finally:
            await app.state.redis_client.close()
            await app.state.broker_client.close()
            await app.state.config_service.close()
            logger.info("api_shutdown_complete")

    application = create_app(
        redis_client=RedisClient(redis_url),
        broker_client=BrokerClient(amqp_url),
        config_service=ConfigService(postgres_dsn),
        postgres_dsn=postgres_dsn,
        api_key=os.environ.get("SOC_L1_API_KEY"),
    )
    application.router.lifespan_context = _lifespan

    return application


app = _build_production_app()
