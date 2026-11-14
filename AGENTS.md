# SOC L1 Core — Guide for AI Coding Agents

## Project overview

SOC L1 Core is an alpha, vendor-agnostic SOAR (Security Orchestration, Automation and Response) platform for an internal SOC L1 analyst. It ingests security alerts, scores and enriches them, creates an explainable narrative and response plan, and executes or simulates response actions. Destructive actions always require human approval.

The repository currently ships three plugins:

- **Wazuh**: HMAC-verified webhook ingestion, indexer-based activity enrichment, and active-response actions (`block_ip`, `isolate_host`).
- **Active Directory / LDAP**: user enrichment and identity actions (`disable_user`, `reset_password`, implemented as forcing a password change at next logon).
- **Notify**: incident, approval, and escalation notifications over SMTP email, Telegram, Slack, and Teams, with editable message templates.

The main product principles are: remain vendor-agnostic, never fabricate data or state, explain risk and response decisions, keep dry runs visibly distinct from real execution, and make configurable guardrails additive to the hardcoded safety floor. See `PRODUCT.md` for product constraints. The visual sources of truth are `api/tailwind/input.css` and the current `DESIGN.md`.

## División de trabajo

### Frontend (este agente)

- Sólo edita `api/static/*.html`, `api/static/sidebar.js`, `api/static/sidebar.css`, `api/tailwind/input.css`, `api/static/assets/` y `tests/test_static_pages_served.py`. La excepción documental es `AGENTS.md` y `DESIGN.md`, que debe mantener coherentes con la UI real.
- No edita `api/*.py`, `agents/`, `core/`, `plugins/`, `migrations/` ni otros tests. Backend y despliegue al lab pertenecen a Claude Code.
- Si falta un dato o endpoint, no lo inventa ni lo simula en el frontend: deja un estado vacío honesto y solicita el endpoint al backend. `PRODUCT.md` prohíbe fabricar datos o estados.
- Después de cambiar `api/tailwind/input.css`, recompila y commitea junto con `api/static/tailwind.css`:

  ```bash
  cd api/tailwind
  npx @tailwindcss/cli@4 -i input.css -o ../static/tailwind.css --minify
  ```

- Verifica en el Uvicorn local de `localhost:8000` con el usuario `dev-operator` y ejecuta `.venv/bin/python -m pytest -q` antes de commitear.
- No despliega `192.168.1.57:8100`; solicita al responsable del backend que lo haga.
- Commitea cada tanda terminada con un mensaje que explique el porqué. No deja trabajo propio sin commitear ni incluye directorios temporales de Chrome.

## Technology stack and key configuration

- **Python 3.11+**, with 3.11 and 3.12 classifiers in `pyproject.toml`.
- **FastAPI + Uvicorn** for the main API/dashboard and the standalone Wazuh webhook service.
- **Pydantic v2** for pipeline models, plugin manifests, and API request validation.
- **aio-pika / RabbitMQ** for asynchronous pipeline queues.
- **redis.asyncio / Redis** for alerts, incidents, deduplication, counters, and pipeline-stage state.
- **asyncpg / PostgreSQL** for runtime configuration and the audit-event schema.
- **httpx** for Wazuh and LLM HTTP clients; **ldap3** for AD/LDAP; **structlog** for structured logs; **PyYAML** for plugin manifests.
- **Plain HTML, CSS, and JavaScript** for the dashboard. There is no frontend framework, server-side template layer, or JavaScript application build.
- **Tailwind CSS v4**, compiled ahead of time from `api/tailwind/input.css` to the committed `api/static/tailwind.css`. Chart.js, Inter/JetBrains Mono fonts, and other frontend assets are vendored locally.
- **setuptools** via `pyproject.toml`; there is no `requirements.txt`, Poetry, uv configuration, or Python dependency lockfile.
- `api/tailwind/package.json` and its lockfile exist only for CSS tooling. They do not define a frontend application or npm scripts.

`pyproject.toml` is the central configuration for dependencies, setuptools package discovery, Ruff, and pytest. `migrations/001_init.sql` defines `audit_events` and `runtime_config`. `data/mitre_attack_matrix.json` is the static MITRE reference data used by the coverage and dashboard APIs.

## Runtime architecture

### Processes and message flow

Three application processes run alongside RabbitMQ, Redis, and PostgreSQL:

1. `uvicorn plugins.wazuh.connector:app --port 8001` receives `POST /webhook/wazuh`, verifies `X-Wazuh-Signature` when `WAZUH_WEBHOOK_SECRET` is configured, normalizes the event, and publishes to `alerts.raw`.
2. `python -m agents.runner` connects to all three infrastructure services, loads the plugin registry, and runs the four agents concurrently in one asyncio process.
3. `uvicorn api.main:app --port 8000` serves the JSON API and static dashboard. `/` redirects to `/static/dashboard.html`; `/health` reports Redis, RabbitMQ, and PostgreSQL status.

The pipeline is:

```text
Wazuh webhook
  -> alerts.raw
  -> TriageAgent
  -> incidents.enrichment
  -> EnrichmentAgent
  -> incidents.narration
  -> NarratorAgent
  -> incidents.execution
  -> ExecutorAgent (terminal)
```

- **Triage** deduplicates by source IP + rule ID, computes a mechanical risk score and explanation, classifies the incident, allocates `INC-YYYYMMDD-XXXX`, and stores `alert:{id}` and `incident:{id}` in Redis.
- **Enrichment** calls every enabled enricher with the incident as a plain dictionary. Individual plugin failures are logged and skipped. Raw results are retained under `Incident.enrichment`; only results containing data are listed in `enrichment_sources`.
- **Narrator** uses an LLM when configured (Ollama, OpenAI, OpenRouter, or Anthropic), otherwise the heuristic planner. It resolves action providers from plugin manifests, applies approval/escalation guardrails, persists the incident, and creates `actions_executed` entries.
- **Executor** dispatches only actions whose status is exactly `approved`, except that the initial non-destructive automated actions are already approved by narration. It re-reads whole incidents from Redis before acting, applies blocking guardrails before any plugin call, and records `success`, `failed`, or `simulated` without conflating them. Terminal actions are not re-run on a re-queue.
- The API approve route supports all, one, or checklist-selected actions, persists the decision with the 30-day incident TTL, and re-queues the incident. Reject closes the incident and rejects pending actions.

`BaseAgent` owns JSON decoding, processing, forwarding, acknowledgment, structured logging, and failure handling. By default a failed message receives three delayed retries (10-second backoff), then is parked in `<queue>.dlq`; the original message is acknowledged after successful retry/DLQ routing. Storage and counter failures must propagate so this mechanism can prevent silent loss.

Alerts, incidents, and pipeline-stage markers have a **30-day TTL** (`core/constants.py`). Always pass the corresponding TTL constant when rewriting an existing Redis record; the generic Redis wrapper otherwise defaults to one hour.

### Module map

- `core/models.py`: shared alert, incident, response-plan, executed-action, and supporting Pydantic models; destructive-action and account-resolution constants.
- `core/base_agent.py`: common agent lifecycle and retry/DLQ behavior.
- `core/message_broker.py`: durable RabbitMQ queues, publishing, consumption, retry queues, and DLQs.
- `core/cache.py`: async Redis operations and JSON serialization.
- `core/config_service.py`: PostgreSQL-backed runtime configuration.
- `core/auth.py`: Basic and generic OIDC authentication, signed session cookies, and admin/readonly role resolution.
- `core/llm_client.py`: provider-neutral LLM dispatch and narrator prompt construction.
- `agents/triage_scorer.py`: risk-score breakdown, priority thresholds, and category heuristics.
- `agents/narrator_planner.py`: heuristic response-plan fallback.
- `agents/guardrails.py`: live guardrail loading, matching, and the three effects (`block`, `require_approval`, `escalate_priority`).
- `agents/plugin_lookup.py`: registry-derived action-provider mapping and live enabled/config resolution.
- `agents/runner.py`: production agent-process entrypoint.
- `api/main.py`: app factory, production lifespan, central authentication/write-role middleware, auth routes, health, generic config, and approve/reject.
- `api/incidents.py`: incident queue/detail API; list responses remain bare arrays and use `X-Total-Count` / `X-Has-More` for pagination metadata.
- `api/dashboard.py`: live KPI and chart aggregations from Redis and audit rows.
- `api/settings.py` and `core/llm_settings.py`: runtime authentication settings plus the provider-aware narrator-LLM configuration, redacted secrets, live probes, and stored-over-environment precedence used by `api/static/ai.html`.
- `api/marketplace.py`: plugin listing, enable/disable, redacted configuration, and optional generic connection-probe hook.
- `api/guardrails.py`: guardrail CRUD and the production-only default privileged-account block seed.
- `api/mitre.py`: coverage from enabled plugin manifests and the static MITRE matrix.
- `api/plugin_state.py`: shared plugin enabled/config key scheme, precedence, and secret redaction.
- `plugins/base.py`, `plugins/schema.py`, `plugins/registry.py`: structural plugin protocols, manifest schema, discovery, validation, and import.
- `api/static/`: dashboard HTML, page-specific inline JavaScript/CSS, shared sidebar code, and vendored assets.
- `tests/`: unit and in-memory end-to-end tests; `tests/integration/` contains the separately gated live-lab test.

## Setup, build, and local execution

### Python setup

From the repository root:

```bash
python3.11 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e '.[dev]'
```

Using `python -m pytest` rather than a bare `pytest` also keeps the repository root on `sys.path` when working from an uninstalled checkout.

The setuptools package discovery currently includes `core*`, `plugins*`, and `agents*`, but not `api*`. The verified lab runtime uses a bind-mounted source checkout; do not assume a standalone wheel is a complete deployable API/dashboard artifact without addressing packaging and package data.

### Infrastructure

```bash
docker compose -f docker-compose.dev.yml up -d   # local dev: infra only, ports on localhost
docker compose -f docker-compose.dev.yml ps
```

`docker-compose.dev.yml` starts only RabbitMQ, Redis, and PostgreSQL, with persistent volumes and localhost-bound host ports; the API, agents and connector run from the venv. The root `docker-compose.yml` is the full product stack (see INSTALL.md): it builds the single `soc-l1-core` image from `Dockerfile` and runs it three times (`api`, `agents`, `wazuh-connector`, selected by `docker/entrypoint.sh`) next to the same three infrastructure services, configured entirely through `.env` (`.env.example`). PostgreSQL automatically mounts `migrations/` as initialization scripts; those scripts run when the database volume is initialized, not as a general migration runner on every start.

For the committed local-development credentials, set:

```bash
export RABBITMQ_URL='amqp://soc:soc-password@localhost:5672/soc-vhost'
export REDIS_URL='redis://localhost:6379/0'
export POSTGRES_DSN='postgresql://soc:soc-audit-pass@localhost:5432/soc_audit'
export UI_AUTH_USERNAME='dev-operator'
export UI_AUTH_PASSWORD='replace-with-a-local-password'
export DRY_RUN=true
export LLM_PROVIDER=none
export WAZUH_WEBHOOK_SECRET='replace-with-a-local-webhook-secret'
```

Start each application process in a separate shell with the required environment exported:

```bash
uvicorn api.main:app --reload --port 8000
python -m agents.runner
uvicorn plugins.wazuh.connector:app --reload --port 8001
```

`LLM_PROVIDER=none` selects the deterministic heuristic fallback. Omit it only when the intended LLM provider is actually configured. With a real `ConfigService`, enrichment/action plugins are disabled by default; enable and configure them through the marketplace UI or `/plugins` routes. Keep `DRY_RUN=true` outside an explicitly controlled live-response environment.

Authentication fails closed: without valid Basic or OIDC configuration, non-public API/UI requests return 503 rather than allowing anonymous access. Basic mode is one shared administrator/operator, not a multi-user account system. See `api/main.py:auth_config_from_env` and `core/auth.py` for all Basic, OIDC, group-mapping, session, and public-URL variables. Plugin environment variables and manifest field names are documented in `plugins/wazuh/plugin.yaml`, `plugins/ad/plugin.yaml`, and their adapters.

### Frontend CSS build

Normal HTML/JavaScript edits need no build. After changing Tailwind source tokens/components or utility usage, rebuild the committed CSS:

```bash
cd api/tailwind
npm ci
npx @tailwindcss/cli@4 -i input.css -o ../static/tailwind.css --minify
```

`@source "../static/*.html"` makes Tailwind scan the static pages. The FastAPI static mount sends `Cache-Control: no-cache` so changed unversioned assets are revalidated.

## Plugin development conventions

A plugin lives entirely under `plugins/<id>/` and contains `plugin.yaml` plus `__init__.py` and its implementation modules.

- The manifest `id` must exactly match the directory name and be unique.
- `type` may contain `connector`, `enricher`, and/or `action`. The module must expose an attribute with each declared role name.
- Connector `ingest(raw)` returns an Alert-shaped dictionary. Enricher `enrich(incident)` accepts an Incident-shaped dictionary and returns a plugin-specific dictionary. Action `execute(action, dry_run)` accepts `{"action_type": ..., "params": {...}}` and returns a native result envelope with status `simulated`, `executed`, or `failed`.
- Declare supported action string values in manifest `action_types`. Provider mapping is derived from the live registry; never add a vendor/action mapping to `core/models.py` or an agent.
- Declare MITRE techniques and the JSON-Schema-shaped `config_schema` in the manifest. Mark credentials `secret: true` so marketplace responses mask them.
- Implement synchronous `reconfigure(cfg)` when runtime configuration is supported. Use `plugins.base.pick_config` so the precedence is raw marketplace override, then current/environment-derived value, then manifest default. Empty override values must not erase real environment credentials.
- Agents resolve enabled state and configuration on each use. Registry-loading errors intentionally fail loudly with plugin ID and manifest path; do not silently skip malformed plugins.
- Preserve the vendor-neutral core. Adding a plugin should require no edits outside its own plugin directory unless it introduces a genuinely new cross-cutting contract.

## Code style and project conventions

- Follow existing module structure, naming, async idioms, and dictionary boundaries. Use type hints and `from __future__ import annotations` as in surrounding code.
- Ruff targets Python 3.11 with line length 100 (`E501` itself is ignored) and selects `E`, `F`, `I`, `W`, `N`, `UP`, `B`, `C4`, and `SIM`. Write new/changed code to those rules, but avoid unrelated mass modernization.
- Ruff is configured but is not included in the `dev` dependency extra. Install it separately if needed, then run:

  ```bash
  ruff check path/to/changed_file.py
  ruff check core agents plugins api tests
  ```

  The repository currently has pre-existing Ruff findings, so a full-tree run is not a zero-warning baseline. Do not use a broad autofix merely to make an unrelated change look clean.
- Use Pydantic v2 APIs (`model_dump`, `model_validate`, `ConfigDict`) and `structlog` event-style logging. Preserve explicit UTC offsets in serialized timestamps.
- Source comments and docstrings are predominantly English; analyst-facing UI copy is Spanish, factual, and non-celebratory. Match the language of the surrounding file.
- For UI work, follow the current tokens and rules in `api/tailwind/input.css`: a Gilera-based identity (`#0D0D0D`, `#2A2A2A`, `#EFF0F3`, `#FFFFFE`, black `#000000` light-mode brand accent / white `#FFFFFF` dark-mode brand accent, inverted per theme since black/white can't share one universal value) with coordinated light/dark themes, dark as the default and `soc.theme=light|dark` persisted in localStorage. Gilera's red (`#EC1C24`) is deliberately kept out of interactive controls (`--color-soc-tertiary`, declared but not wired into any button/link) because it nearly matches the existing error/critical red and would blur that semaphore. Controls with a white thumb/checkmark on top (toggle, checkbox) use the non-inverting `--color-brand-800` instead, so the thumb never blends into its own track. The shared moon/sun button sits immediately before the topbar bell. Preserve green success, red critical/error and amber warning semantics, the `Outfit`-then-`Inter` body font stack and JetBrains Mono for technical values, sober operational copy, WCAG AA contrast, and honest empty/disabled states. Never invent metrics to fill a widget or make an unimplemented control look active. `DESIGN.md` describes this same current implementation; keep both reconciled with `api/tailwind/input.css` as the source of truth.
- Static pages are standalone HTML with inline page logic plus shared `sidebar.js`/`sidebar.css`; do not introduce React, a frontend bundler, or a CDN dependency without an explicit architectural change.

## Testing instructions

Run the default suite from the repository root:

```bash
python -m pytest
```

Pytest is configured with `asyncio_mode = "auto"`, function-scoped asyncio fixtures, `testpaths = ["tests"]`, and a custom `lab` marker. Useful focused commands are:

```bash
python -m pytest tests/test_pipeline_end_to_end.py
python -m pytest tests/test_executor_agent.py tests/test_guardrails.py
python -m pytest -k 'auth or marketplace'
python -m pytest --cov=core --cov=agents --cov=plugins --cov=api --cov-report=term-missing
```

The normal suite needs no RabbitMQ, Redis, PostgreSQL, Wazuh, AD, or LLM service:

- `tests/conftest.py` supplies in-memory broker, cache, config, and audit-pool fakes plus an authenticated FastAPI `TestClient`.
- Tests exercise the real authentication middleware with throwaway Basic credentials rather than bypassing it.
- AD tests use `ldap3.MOCK_SYNC` and monkeypatched connection boundaries.
- `tests/test_pipeline_end_to_end.py` runs the real agent sequence and approval flow in memory; it is distinct from the live-lab test.
- Static-page tests verify serving, not browser behavior. Perform manual browser verification for JavaScript, responsive layout, themes, and accessibility changes.

The full default suite is expected to pass with the live-lab test skipped. When changing behavior, add or update tests beside the existing module-specific tests, especially for approval status transitions, retry/DLQ behavior, plugin enable/config precedence, guardrail fail-closed paths, secret redaction, and preserving Redis TTLs.

### Live lab integration test

`tests/integration/test_lab_e2e.py` is skipped unless `RUN_LAB_TESTS=1`. It drives a real webhook → pipeline → approval → AD `disable_user` flow and requires a pre-provisioned disposable lab AD account, real credentials, enabled Wazuh/AD plugins, and agents running with `DRY_RUN=false`.

The full development/lab stack is:

```bash
cp lab/.env.lab.example lab/.env.lab
# Edit lab/.env.lab with lab-only hosts, credentials, URLs, and the test account.
docker compose -f lab/docker-compose.lab.yml --env-file lab/.env.lab up -d
```

Export the same required lab variables to the test process, then run explicitly:

```bash
RUN_LAB_TESTS=1 python -m pytest tests/integration/test_lab_e2e.py -m lab
```

This test can really disable the configured AD account. Never point it at production or a personal account. The lab Compose file uses different ports/volumes/container names from the root infrastructure stack so they can coexist.

## Security and safety considerations

- **Destructive actions never self-approve.** `core.models.DESTRUCTIVE_ACTIONS` is enforced for both LLM and heuristic plans regardless of model output, priority, or plan flags.
- **Guardrails only add restrictions.** `block` is an absolute pre-network veto, even after human approval; its configuration-read errors fail closed. `require_approval` and `escalate_priority` are applied during narration. The default privileged-account block is seeded only by production API startup; disabling/editing it persists, while deleting it causes re-seeding on the next API startup.
- **Dry run is the safe default.** Never relabel `simulated` as `success`, and never change `DRY_RUN` implicitly. Missing action parameters must cause a structured refusal before a vendor call.
- **Wazuh targeting must be explicit.** Empty or wildcard `agents_list` is forbidden because the vendor API otherwise targets every agent. Host isolation is unavailable unless a concrete isolation command is configured.
- **Protect directory operations.** Preserve LDAP filter escaping, StartTLS/certificate validation defaults, and not-found handling. Account resolution currently uses bounded UPN-prefix/sAMAccountName heuristics; do not present them as complete identity verification.
- **Authentication is centralized and fail-closed.** New routes are gated by middleware by default. Only `/health`, `/auth/*`, the login HTML, and static assets are public. Readonly OIDC users cannot issue HTTP writes. Do not widen public allowlists or bypass the write-role check without an explicit security decision.
- Browser navigations to protected HTML redirect to the login page instead of opening the native HTTP Basic prompt. The Basic challenge remains on API responses for machine clients; the form uses `POST /auth/login` and a signed session cookie. The shared `sidebar.js` fetch wrapper also redirects an existing tab to login on any API 401, once and never from the login page itself.
- **`SOC_L1_API_KEY` is an additional, narrower check**, not a replacement for session authentication. It applies to generic config writes and incident approve/reject, not to generic config reads or uniformly to every included router. Basic credentials or OIDC group mappings are still required.
- **Protect plugin secrets.** Generic `/config` must not expose or mutate `plugin_enabled:*`, `plugin_config:*`, or `guardrails`; use the owning APIs so validation and redaction are not bypassed. Never commit `.env`, `lab/.env.lab`, credentials, or real infrastructure details.
- **Always configure the Wazuh webhook secret outside development.** Signature verification is disabled when it is empty. Reject invalid/missing signatures before parsing or publishing.
- OIDC currently relies on the confidential server-side code exchange and decodes the resulting ID token without independent JWKS signature verification; this is a documented hardening gap in `core/auth.py`, not permission to trust browser-supplied tokens.
- Approval actor attribution currently comes from `X-SOC-L1-ACTOR` (default `operator`). No code currently writes `audit_events`, so audit-backed dashboard activity/timeseries remain empty or zero. Do not claim audit logging exists until a real writer is added.

## Deployment status and known limits

- The root `docker-compose.yml` + `Dockerfile` are the product deployment (one image, six services, `.env`-driven; INSTALL.md is the one-page install guide). `docker-compose.dev.yml` is local infrastructure only. `lab/docker-compose.lab.yml` is the older lab mechanism (generic `python:3.12-slim`, bind-mounted repo, `pip install` on start) kept for reference; the lab now runs the product compose.
- There is no CI workflow or image registry yet: images are built on the target host (`docker compose up -d --build`) or shipped as a `docker save` tarball. Compose files can be syntax-checked without starting services (the product file needs its required secrets set):

  ```bash
  RABBITMQ_PASSWORD=x POSTGRES_PASSWORD=x WAZUH_WEBHOOK_SECRET=x docker compose config --quiet
  docker compose -f docker-compose.dev.yml config --quiet
  ```

- The lab stack exposes API port 8100 and Wazuh connector port 8101 on all interfaces for LAN access; the infrastructure ports remain localhost-only. Use appropriate network controls and HTTPS before any non-lab exposure. `API_PUBLIC_URL` controls secure cookies and OIDC redirect derivation.
- There is no long-term incident history beyond the 30-day Redis TTL. Dashboard comparisons beyond retained data and “first seen” asset metrics have documented limits; do not fabricate historical values.
- No current plugin writes `Incident.source_geo`, so country widgets legitimately return empty data. Ticket action types have no shipped backing plugin and may produce explicit no-provider failures.
- Marketplace connection tests verify required configuration and call an optional generic `test_connection` hook. Notify implements it with a real test message per configured channel; Wazuh and AD do not, so their complete configuration is reported as unverified (`tested: false`, `success: null`), not as a successful live connection.
