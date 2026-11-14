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
   ported, per a direct user decision: the magic-link token layer
   (``shared/action_token.py``) and the ``AuditLogger`` dependency
   (``shared/audit_logger.py``).

   The fork's session/identity-provider auth layer, by contrast, IS ported
   now (``core/auth.py``, generalized from the fork's Entra-specific
   ``api/auth.py``), and ``require_authentication`` below gates every route
   on it -- closing the "no real authentication" gap this docstring used to
   disclose. ``_check_api_key``/``_authorize_incident_action`` remain,
   unchanged, as the narrower shared-secret mechanism for machine callers
   on ``/config`` writes and approve/reject; they are NOT the session auth
   and neither one replaces the other.

   *** STILL A KNOWN GAP (deferred): no audit logging. *** An approved
   action is now attributed to a real authenticated operator in the
   incident JSON, but nothing writes an ``audit_events`` row yet.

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
import secrets
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import asyncpg
import structlog
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.gzip import GZipMiddleware
from starlette.responses import Response

from api import branding, cases, dashboard, detections, entities, guardrails, incidents, lists, marketplace, mitre, mitre_advisor, quick_wins, reports, settings
from api.guardrails import ensure_default_guardrails
from api.plugin_state import is_reserved_config_key
from api.oidc_presets import apply_preset
from api.settings import load_auth_manager, stored_auth_settings
from core.auth import (
    MODE_BASIC,
    MODE_LDAP,
    MODE_OIDC,
    OAUTH_STATE_COOKIE,
    OAUTH_NONCE_COOKIE,
    ROLE_ADMIN,
    ROLE_HELP,
    ROLE_LABELS,
    SESSION_COOKIE,
    AuthManager,
    config_from_env,
    deny_message,
    is_allowed,
    is_browser_request,
    normalize_role,
)
from core.cache import RedisClient
from core.cases import refresh_case_status
from core.config_service import ConfigService
from core.entities import record_incident_verdict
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


class _NoCacheStaticFiles(StaticFiles):
    """StaticFiles with ``Cache-Control: no-cache`` on every response.

    The plain mount sends no cache header at all, so browsers fall back to
    heuristic caching and can keep serving a JS/CSS file from disk well
    after a deploy changes it -- with no build step/content hashing in this
    app, there's no versioned URL to bust that cache with. ``no-cache``
    (not ``no-store``) still lets the browser reuse its cached body after a
    cheap 304 revalidation against the ETag StaticFiles already sends, so
    this doesn't turn every page load into a full re-download.
    """

    def file_response(self, *args: Any, **kwargs: Any) -> Response:
        response = super().file_response(*args, **kwargs)
        response.headers["Cache-Control"] = "no-cache"
        return response

# Shared-secret header for machine callers -- see module docstring, point 2.
# NOT the session auth; `require_authentication` below is.
API_KEY_HEADER = "X-SOC-L1-API-KEY"

# The only static HTML page served without a session: the login page itself.
# Everything else under /static/*.html is gated. CSS/JS/images stay public so
# the login page can render.
PUBLIC_STATIC_PAGES = frozenset({"login.html"})

# Paths that must answer without a session, and why:
# - /auth/*   the login flow itself, which by definition has no session yet.
# - /health   liveness/readiness for docker/compose/monitoring, which have no
#             credentials. It exposes only "healthy"/"degraded" per backing
#             service -- the same choice the source fork makes.
PUBLIC_PATHS = frozenset({"/health"})

HTTP_WRITE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

# Where the browser lands after a successful login (this app's landing page --
# see the `root` route below).
LOGIN_PAGE = "/static/login.html"
HOME_PAGE = "/static/dashboard.html"


def auth_config_from_env() -> dict:
    """``core.auth.AuthManager``'s config dict from the environment -- see
    ``core.auth.config_from_env`` (and ``AUTH_SETTINGS_SCHEMA``), the single
    place that names the auth environment variables. With nothing set the
    manager is NOT enabled: every request is denied with a 503 naming the
    variables, never open access."""
    return apply_preset(config_from_env())


def create_app(
    *,
    redis_client: Any,
    broker_client: Any,
    config_service: Any,
    plugin_registry: dict | None = None,
    postgres_dsn: str | None = None,
    api_key: str | None = None,
    auth_config: dict | None = None,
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
    # Measured on the lab before this: chart.js 205 KB, tailwind.css 33 KB
    # and every JSON list went over the wire uncompressed. Responses under
    # 1 KB are left alone (compressing them costs more than it saves).
    app.add_middleware(GZipMiddleware, minimum_size=1024)
    app.state.redis_client = redis_client
    app.state.broker_client = broker_client
    app.state.config_service = config_service
    app.state.plugin_registry = (
        plugin_registry if plugin_registry is not None else load_registry(PLUGINS_DIR)
    )
    app.state.postgres_dsn = postgres_dsn
    app.state.api_key = api_key
    # Session authentication (core/auth.py). An empty config is NOT open
    # access: an unconfigured manager denies every request with a 503 that
    # names the missing settings. See `require_authentication` below.
    app.state.auth_manager = AuthManager(auth_config or {})
    app.state.auth_settings = {}

    def _auth() -> AuthManager:
        """The CURRENT manager: a settings save (api/settings.py) swaps it on
        app.state without a restart, so nothing here may hold a reference."""
        return app.state.auth_manager

    app.include_router(branding.router)
    app.include_router(marketplace.router)
    app.include_router(mitre.router)
    app.include_router(mitre_advisor.router)
    app.include_router(quick_wins.router)
    app.include_router(dashboard.router)
    app.include_router(incidents.router)
    app.include_router(entities.router)
    app.include_router(cases.router)
    app.include_router(reports.router)
    app.include_router(detections.router)
    app.include_router(guardrails.router)
    app.include_router(lists.router)
    app.include_router(settings.router)

    if STATIC_DIR.is_dir():
        app.mount("/static", _NoCacheStaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/")
    async def root() -> RedirectResponse:
        """The KPI dashboard (``api/static/dashboard.html``) is this
        platform's real landing page now -- redirect the bare root to it."""
        return RedirectResponse(url=HOME_PAGE)

    # -----------------------------------------------------------------
    # Authentication gate (core/auth.py)
    # -----------------------------------------------------------------

    def _is_public(path: str) -> bool:
        """Whether *path* answers without a session.

        Deliberately a tiny allowlist, so a route added anywhere (including a
        router this module does not own) is born gated. See PUBLIC_PATHS /
        PUBLIC_STATIC_PAGES for what is on it and why.
        """
        if path.startswith("/auth/") or path in PUBLIC_PATHS:
            return True
        if path.startswith("/static/"):
            # HTML shells are gated (defense in depth: the JSON they fetch is
            # gated too); assets are not, or the login page cannot render.
            if path.endswith(".html"):
                return path.rsplit("/", 1)[-1] in PUBLIC_STATIC_PAGES
            return True
        return False

    def _auth_failure(request: Request, exc: HTTPException) -> Response:
        """Turn an auth failure into the response that actually helps.

        - 503 (nothing configured): answer with the detail message, which
          names the missing env vars. A blank page or a bare 401 here sends an
          operator looking for a wrong password that does not exist.
        - a browser navigation: redirect to the login page, never open the
          native HTTP Basic prompt.
        - a browser ``fetch()``: a plain 401 JSON, WITHOUT the Basic challenge
          (the page handles it; the challenge would open the native prompt).
        - a machine client: preserve the 401 and the Basic challenge in basic
          mode, for clients that wait for it before sending credentials.
        """
        if exc.status_code == 503:
            return JSONResponse({"detail": exc.detail}, status_code=503)
        wants_html = "text/html" in request.headers.get("accept", "")
        if wants_html:
            return RedirectResponse(url=LOGIN_PAGE, status_code=302)
        headers = dict(exc.headers or {})
        if is_browser_request(request):
            headers.pop("WWW-Authenticate", None)
        elif _auth().mode == MODE_BASIC and exc.status_code == 401:
            headers.setdefault("WWW-Authenticate", "Basic")
        return JSONResponse(
            {"detail": exc.detail or "Authentication required"},
            status_code=exc.status_code,
            headers=headers,
        )

    @app.middleware("http")
    async def require_authentication(request: Request, call_next):
        """Require an authenticated session on every route but the allowlist,
        and keep a read-only profile from mutating anything.

        A middleware rather than a ``Depends`` on each route, for the reason
        the source fork gives: the route list is long and spread across five
        routers (two of which this task must not edit), so a per-route
        dependency only protects what nobody forgot. Gating centrally means a
        new route is protected the moment it exists.

        The write gate is by HTTP METHOD for the same reason. Its exception is
        ``/auth/*``, which the allowlist already covers (the login flow has no
        session yet, so it cannot have a profile either).
        """
        if _is_public(request.url.path):
            return await call_next(request)
        try:
            user = await _auth().authenticate(request)
        except HTTPException as exc:
            return _auth_failure(request, exc)
        request.state.user = user
        role = user.get("role")
        path = request.url.path
        # The profile matrix (core.auth.is_allowed): reads for everyone,
        # incident decisions for analysts, everything else for admins.
        # /settings/* is admin-only even to READ: the SSO configuration
        # (masked secrets included) is not an analyst's business.
        settings_page = path.startswith("/settings")
        if (settings_page and normalize_role(role) != ROLE_ADMIN) or not is_allowed(role, request.method, path):
            logger.warning(
                "access_denied_by_profile",
                user=user.get("username"),
                role=role,
                method=request.method,
                path=path,
            )
            return JSONResponse(status_code=403, content={"detail": deny_message(role)})
        return await call_next(request)

    async def get_current_user(request: Request) -> dict:
        """The authenticated user for this request.

        ``require_authentication`` already ran for every gated route and left
        the user on ``request.state``; this re-authenticates only for the
        ``/auth/*`` routes, which the middleware skips.

        Called directly rather than through ``Depends``: this module has
        ``from __future__ import annotations``, and these routes are defined
        inside ``create_app``, so an ``Annotated[dict, Depends(...)]``
        annotation is a STRING that FastAPI resolves against module globals --
        where this closure does not exist. It silently degrades the parameter
        into a required query parameter (every call then 422s), which is how
        this was found. One line in the body, no footgun.
        """
        user = getattr(request.state, "user", None)
        if user is not None:
            return user
        return await _auth().authenticate(request)

    def _set_session_cookie(response: Response, token: str) -> None:
        response.set_cookie(
            SESSION_COOKIE,
            token,
            max_age=_auth().session_ttl,
            httponly=True,
            samesite="lax",
            secure=_auth().cookie_secure,
        )

    @app.get("/auth/me")
    async def auth_me(request: Request, response: Response) -> dict:
        """The current authenticated user (what ``api/static/sidebar.js``'s
        ``marcarPerfil()`` reads to show who is operating and in what profile).

        In basic mode this also issues/refreshes the signed session cookie:
        the login page authenticates with an ``Authorization`` header, but the
        browser does NOT replay that header on the following navigation to a
        gated page -- the cookie is what carries the session across it.
        """
        user = await get_current_user(request)
        # Always (re)issue the cookie: the local account authenticates with a
        # header the browser will not replay on the next navigation, and a
        # provider session gets its lifetime extended while in use.
        _set_session_cookie(response, _auth().make_user_session_token(user))
        role = normalize_role(user.get("role"))
        return {
            "authenticated": True,
            # The shape sidebar.js's marcarPerfil() reads -- kept as-is.
            "user": {"username": user.get("username"), "name": user.get("name", ""), "role": role},
            # What the UI should show for this profile: the approve/reject
            # controls, and the configuration pages (marketplace, guardrails,
            # authentication settings) -- admin only.
            "profile": {
                "role": role,
                "label": ROLE_LABELS[role],
                "help": ROLE_HELP[role],
                "permissions": {
                    "can_approve": is_allowed(role, "POST", "/incidents/x/approve"),
                    "can_configure": role == ROLE_ADMIN,
                },
            },
        }

    @app.post("/auth/login")
    async def auth_password_login(request: Request, response: Response) -> dict:
        """Username/password login for the login form: the local account in
        any mode, or the directory in ``ldap`` mode. Issues the session cookie."""
        try:
            body = await request.json()
        except Exception:  # noqa: BLE001 - garbled/empty body
            body = None
        if not isinstance(body, dict):
            raise HTTPException(status_code=400, detail="Body must be {username, password}")
        user = await _auth().login_with_password(str(body.get("username") or ""), str(body.get("password") or ""))
        _set_session_cookie(response, _auth().make_user_session_token(user))
        logger.info("password_login_ok", user=user.get("username"), role=user.get("role"), via=user.get("auth"))
        return {"authenticated": True, "user": user}

    @app.get("/auth/config")
    async def auth_config_route() -> dict:
        """The auth mode this deployment runs, so the login page knows what to
        draw. Safe to call unauthenticated -- no secrets, by construction."""
        manager = _auth()
        return {
            "mode": manager.mode,
            "enabled": manager.is_enabled,
            "login_url": "/auth/login",
            "provider": manager.provider if manager.mode == MODE_OIDC else manager.mode,
            # The login page draws a username/password form when the local
            # account or the directory can take one, and an SSO button when
            # a provider is configured -- both at once in oidc mode with a
            # break-glass account.
            "password_login": manager.password_login,
            "sso_login": manager.mode == MODE_OIDC,
            "roles": [{"id": r, "label": ROLE_LABELS[r]} for r in ROLE_LABELS],
        }

    @app.get("/auth/login")
    async def auth_login() -> Response:
        """Start the OIDC flow, or send the user to the login form."""
        if _auth().mode != MODE_OIDC:
            return RedirectResponse(url=LOGIN_PAGE, status_code=302)
        state = secrets.token_urlsafe(24)
        nonce = secrets.token_urlsafe(24)
        resp = RedirectResponse(
            url=_auth().build_authorize_url(state, nonce), status_code=302
        )
        cookie_kw = dict(max_age=600, httponly=True, samesite="lax", secure=_auth().cookie_secure)
        resp.set_cookie(OAUTH_STATE_COOKIE, state, **cookie_kw)
        resp.set_cookie(OAUTH_NONCE_COOKIE, nonce, **cookie_kw)
        return resp

    @app.get("/auth/callback")
    async def auth_callback(
        request: Request,
        code: str | None = None,
        state: str | None = None,
        error: str | None = None,
    ) -> Response:
        """OIDC redirect target: validate state, exchange the code, resolve the
        profile from the group claim, issue the session cookie.

        Every failure goes back to the login page with an ``?error=`` the page
        can explain, instead of a raw traceback or a bare 401.
        """
        if error:
            return RedirectResponse(url=f"{LOGIN_PAGE}?error={error}", status_code=302)
        expected = request.cookies.get(OAUTH_STATE_COOKIE)
        if not code or not state or not expected or not secrets.compare_digest(state, expected):
            return RedirectResponse(url=f"{LOGIN_PAGE}?error=state", status_code=302)
        nonce = request.cookies.get(OAUTH_NONCE_COOKIE)
        try:
            claims = await _auth().exchange_code(code, nonce=nonce)
        except Exception as exc:  # noqa: BLE001 - any provider failure is one error to the user
            logger.error("oidc_callback_failed", error=str(exc))
            return RedirectResponse(url=f"{LOGIN_PAGE}?error=auth", status_code=302)

        # Authenticating is not being authorized: the profile comes from the
        # group claim, and with no matching group NO session is issued.
        # See core.auth.AuthManager.resolve_role.
        upn = _auth().upn_from_claims(claims)
        role, reason = _auth().resolve_role(claims)
        if role is None:
            logger.warning("oidc_login_denied", user=upn, reason=reason)
            return RedirectResponse(url=f"{LOGIN_PAGE}?error={reason}", status_code=302)

        resp = RedirectResponse(url=HOME_PAGE, status_code=302)
        _set_session_cookie(resp, _auth().make_session_token(claims, role))
        resp.delete_cookie(OAUTH_STATE_COOKIE)
        resp.delete_cookie(OAUTH_NONCE_COOKIE)
        logger.info("oidc_login_ok", user=upn, role=role)
        return resp

    @app.get("/auth/logout")
    async def auth_logout() -> Response:
        """Clear the session cookie and return to the login page."""
        resp = RedirectResponse(url=LOGIN_PAGE, status_code=302)
        resp.delete_cookie(SESSION_COOKIE)
        return resp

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
        """The operator approving/rejecting: the authenticated session.

        ``require_authentication`` has already verified the session and that
        its profile may write (a read-only profile never reaches here), so
        the actor is ``request.state.user`` -- the real username, which is
        what ``approved_by``/``decided_by`` must carry. This used to ALSO
        demand the machine shared secret (``X-SOC-L1-API-KEY``) whenever
        ``SOC_L1_API_KEY`` was set, a placeholder from before session auth
        existed: a browser session can't present that key, and a caller
        with only the key can't pass the session middleware, so on these
        routes it protected nothing and broke every approve/reject from the
        UI on a deployment that sets the key (as the lab does). The key is
        still the gate on ``/config`` writes, where it belongs.
        """
        user = getattr(request.state, "user", None) or {}
        return {"username": user.get("username") or "operator", "role": user.get("role")}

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
        incident["updated_at"] = approved_at
        incident["execution_log"] = list(incident.get("execution_log") or []) + [{
            "at": approved_at,
            "event": "actions_decided",
            "by": user.get("username", "operator"),
            "approved": approved_actions,
            "rejected": rejected_actions,
        }]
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

    @app.post("/incidents/{incident_id}/resolve")
    async def resolve_incident(incident_id: str, request: Request) -> dict:
        """Move an incident to a terminal handled state -- ``contained`` or
        ``resolved`` -- so a processed incident stops sitting in
        ``in_progress`` indefinitely (nothing else advances it: the narrator
        leaves every incident at ``in_progress`` and only ``/reject`` closed
        it before this). Unlike ``/reject``, this records that a human judged
        the response sufficient rather than dismissing the incident. Actions
        are left exactly as they are; the transition is appended to the
        ``execution_log`` for the detail timeline."""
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
        target = str((body or {}).get("status") or "").strip().lower()
        if target not in {"contained", "resolved"}:
            raise HTTPException(
                status_code=400, detail="status must be 'contained' or 'resolved'"
            )
        note = str((body or {}).get("note") or "") if body else ""
        verdict = str((body or {}).get("verdict") or "").strip().lower()
        if verdict and verdict not in {"true_positive", "false_positive", "benign"}:
            raise HTTPException(status_code=400, detail="verdict inválido")

        now = datetime.now(UTC).isoformat()
        previous = incident.get("status")
        previous_verdict = incident.get("verdict")
        incident["status"] = target
        incident["updated_at"] = now
        if note:
            incident["closure_reason"] = note
        if verdict:
            incident["verdict"] = verdict
        incident["execution_log"] = list(incident.get("execution_log") or []) + [{
            "at": now,
            "event": "incident_resolved",
            "by": user.get("username", "operator"),
            "from_status": previous,
            "to_status": target,
            "note": note,
        }]
        # ttl=TTL_INCIDENT -- same 30-day lifetime every other writer uses
        # (see the note in approve_action, finding I4).
        await redis_client.set_json(f"incident:{incident_id}", incident, ttl=TTL_INCIDENT)

        # Verdict (TP/FP/benign) folds into the incident's entities so a future
        # incident can show "esta IP se cerró como falso positivo antes". Only
        # on a change, so re-resolving doesn't double-count. Fail-soft.
        if verdict and verdict != previous_verdict:
            try:
                await record_incident_verdict(redis_client, incident, verdict, previous=previous_verdict)
            except Exception as exc:  # noqa: BLE001
                logger.warning("verdict_record_failed", incident_id=incident_id, error=str(exc))

        # If this incident belongs to a Case, recompute the case's status: it
        # auto-closes once all its incidents are terminal. Fail-soft.
        case = None
        try:
            case = await refresh_case_status(redis_client, incident_id)
        except Exception as exc:  # noqa: BLE001
            logger.warning("case_status_refresh_failed", incident_id=incident_id, error=str(exc))

        logger.info(
            "incident_resolved",
            incident_id=incident_id,
            from_status=previous,
            to_status=target,
            by=user.get("username"),
        )
        result = {"status": target, "incident_id": incident_id}
        if case:
            result["case"] = {"id": case.get("id"), "status": case.get("status")}
        return result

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
        # Operator-stored auth settings (api/settings.py) over the environment.
        # A failure keeps the env-built manager: the console stays reachable
        # with whatever the deployment's variables say.
        try:
            app.state.auth_settings = await stored_auth_settings(app.state.config_service)
            app.state.auth_manager = await load_auth_manager(app.state.config_service)
            logger.info("auth_settings_loaded", mode=app.state.auth_manager.mode,
                        stored_keys=sorted(app.state.auth_settings))
        except Exception as exc:  # noqa: BLE001 -- log, keep the env manager
            logger.error("auth_settings_load_failed", error=str(exc))
        # One-time backfill of the entity store from existing incidents, so the
        # "contexto histórico" has data from day one at a client. Guarded by a
        # flag (runs once per deployment) and fail-soft -- a store error here
        # never blocks the console from coming up.
        try:
            from api.incidents_store import fetch_all_incidents
            from core.entities import backfill_entities
            seeded = await backfill_entities(
                app.state.redis_client, await fetch_all_incidents(app.state.redis_client)
            )
            if seeded:
                logger.info("entities_backfilled", incidents=seeded)
            from core.detections import backfill_detections
            seeded_det = await backfill_detections(
                app.state.redis_client, await fetch_all_incidents(app.state.redis_client)
            )
            if seeded_det:
                logger.info("detections_backfilled", incidents=seeded_det)
        except Exception as exc:  # noqa: BLE001 -- log, don't block startup
            logger.error("entities_backfill_failed", error=str(exc))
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
        # Session auth from the environment. Nothing set means nothing is
        # served (503 naming the variables), NOT open access -- see
        # auth_config_from_env.
        auth_config=auth_config_from_env(),
    )
    application.router.lifespan_context = _lifespan

    return application


app = _build_production_app()
