<p align="center">
  <img src="api/static/assets/soar-shield.png" alt="SOC L1 Core" height="84">
  <!-- Current client's logo -- remove this block when this repo is deployed
       for another client (or swap it for the new client's logo). -->
  &nbsp;&nbsp;&nbsp;
  <img src="https://gilera.com.ar/wp-content/uploads/2025/09/logo_gilera_white_border_ok-1024x1021.png" alt="Gilera" height="64">
</p>

# SOC L1 Core

<!-- README-I18N:START -->

[Español](./README.md) | **English**

<!-- README-I18N:END -->

**SOC L1 Core** is a vendor-agnostic SOAR that automates the work of a tier-1 analyst: it takes alerts from Wazuh, builds an incident, enriches it, analyzes it with AI, proposes a response plan, and executes the approved actions. It is configured entirely from the UI and installs in any company.

## Contents

- [Quick start](#quick-start)
- [What it does](#what-it-does)
- [How it works](#how-it-works)
- [Requirements](#requirements)
- [Connect Wazuh](#connect-wazuh)
- [Configuration from the UI](#configuration-from-the-ui)
- [Daily use](#daily-use)
- [Response actions](#response-actions)
- [Roles and access](#roles-and-access)
- [Operations](#operations)
- [Architecture](#architecture)

## Quick start

To install this for a new client, from scratch:

```bash
git clone https://github.com/safernandez666/soc-l1-core.git && cd soc-l1-core
cp .env.example .env
nano .env                              # see the "Requirements" table below
docker compose up -d --build
docker compose ps                      # all six services "healthy"/"running"
curl http://localhost:8000/health
```

Panel: `http://<host>:8000` (user/password from `.env`). Everything is up
now, but it receives nothing yet: Wazuh does not push alerts on its own.

```bash
./scripts/setup-wazuh.sh               # connects the Wazuh manager over SSH
```

This wizard generates the webhook secret, copies the connector to the
manager, adds the `<integration>` block to its `ossec.conf`, and lets you
pick which rule packs to install — confirming with you before every step
that touches the remote manager or restarts a service. The full detail,
and how to do it by hand instead, is under
[Connect Wazuh](#connect-wazuh) below.

## What it does

- **Ingests** alerts from a Wazuh manager over a webhook and turns them into incidents.
- **Prioritizes** each incident with a risk score, tunable by context rules (lists, off-hours, directory groups).
- **Enriches** the user and IP involved against Active Directory / Entra ID and reputation services.
- **Analyzes with AI**: writes a narrative, estimates its confidence, tags MITRE ATT&CK techniques, and proposes an action plan.
- **Responds** with containment actions, always under guardrails and simulated by default.
- **Is operated from a panel** with a dashboard, an incident queue, approvals, and configuration.

## How it works

The core is a pipeline of four agents over RabbitMQ:

```
Wazuh → Connector → [ Triage → Enrichment → Narrator → Executor ]
```

1. **Triage** creates the incident, scores it, and applies lists and risk adjustments.
2. **Enrichment** resolves the user and IP with the enabled plugins.
3. **Narrator** writes the AI analysis, tags MITRE, and builds the plan; guardrails are evaluated here.
4. **Executor** applies the approved actions (or simulates them with `DRY_RUN`).

Incidents and alerts live in Redis; all configuration (plugins, guardrails, authentication, AI) lives in Postgres and is re-read live, with no restart.

## Requirements

A Linux machine with Docker 24+ and Docker Compose v2 (`docker compose version`). 2 vCPU / 4 GB RAM are enough to start. The platform needs no internet to run; only to build or pull the image.

Minimum to fill in `.env` (everything else has a safe default; see `.env.example`):

| Variable | What for |
|---|---|
| `RABBITMQ_PASSWORD`, `POSTGRES_PASSWORD` | Internal infrastructure (invent long values; they are not used from outside). |
| `UI_AUTH_USERNAME`, `UI_AUTH_PASSWORD` | The local account that signs in to the panel (and the break-glass account when SSO is on). |
| `WAZUH_WEBHOOK_SECRET` | Secret the Wazuh manager uses to sign every alert -- `scripts/setup-wazuh.sh` fills it in for you if left empty. |

## Connect Wazuh

Nothing arrives on its own: the Wazuh manager is the one that pushes each
alert. Until that integration exists, the panel stays at zero even if
every container is healthy. Two ways to do it:

**With the wizard** (recommended, automates the steps below):

```bash
./scripts/setup-wazuh.sh
```

It asks for the manager's host and an SSH account with access to
`/var/ossec`, confirming with you before every step that touches it:
copies the connector, adds the `<integration>` block to `ossec.conf`,
validates, and installs whichever rule packs you pick (full table in
[`integrations/wazuh/README.md`](./integrations/wazuh/README.md)).

**By hand**: on the manager, add a `custom` integration that `POST`s the
alert JSON to `http://<host>:8001/webhook/wazuh` with the
`X-Wazuh-Signature` header (HMAC-SHA256 of the body using
`WAZUH_WEBHOOK_SECRET`). The `<integration>` block in
`/var/ossec/etc/ossec.conf` takes a `<level>` that sets the rule level
from which alerts are forwarded. Full step-by-step, connector scripts,
and a catalog of ready-to-use rule packs (FortiGate, AD, Entra ID,
Linux...) in [`integrations/wazuh/README.md`](./integrations/wazuh/README.md).

For the connector to receive from another host, `CONNECTOR_BIND` must stay `0.0.0.0` (the default).

## Configuration from the UI

Everything is configured from the panel; no file editing is needed beyond the initial `.env`.

- **Marketplace**: enable and configure the plugins (Wazuh, Active Directory, Microsoft Entra ID, IP reputation, Fortinet, EDR, notifications and Zammad ticketing). Each one has a **Test** button before saving. Whatever you do not enable is simply never used: for example, with no ticketer, a ticket is never planned.
- **Authentication**: choose how people sign in to the console — local account, SSO over OpenID Connect (Entra ID, Okta, ADFS), or LDAP against the domain controller — and map groups to roles. In SSO mode the identity provider handles password, reset, and second factor.
- **AI Analysis**: enter the key for the model provider (OpenAI or a compatible gateway) that the narrator uses. Without a key, the narrator runs in heuristic mode.
- **Guardrails**: define the protection rules, the account/IP lists, and the risk adjustments (see below).

## Daily use

- **Dashboard**: platform status, **operational indicators** (AI confidence, executed actions, guardrails applied, time to first action, rejection rate), **backlog aging** (how long open incidents have been waiting), recent incidents, activity by team (heatmap), the most-targeted users and IPs, MITRE coverage, and attack origin. The sidebar collapses to icons only.
- **Quick wins**: its own page with AI-prioritized improvements based on the sources you have connected and today's data. It recomputes itself when you add a source or configure something, and each item links to where to fix it.
- **Incidents**: the work queue. Each incident opens a detail with the score, the narrative, the plan, and the applied controls. From there you can **approve** or **reject** actions, **contain** or **resolve** the incident, or **reject** it.
- **Guardrails**: rules that, above the fixed safety floor, can **block** an action, **require approval**, or **escalate the priority**. Includes:
  - **Protection lists**: groups of accounts or IPs/CIDR, static or synced from a directory group (AD/Entra).
  - **Risk adjustments**: raise or lower the score by context (for example, an admin on VPN off-hours is expected and lowers the score).
  - **Business hours and scoring**: the business-hours window, the **timezone** it is evaluated in, and how much the off-hours surcharge adds to the score. Edited from the UI and applied live, with no restart.
- **MITRE ATT&CK**: the full matrix with what your platform covers highlighted, plus an advisor that prioritizes the gaps.
- **Help**: the usage manual inside the panel (what it is, getting started, configuration, response actions, roles, and FAQ), always reachable from the menu.

## Response actions

Depending on the enabled plugins, the executor can:

- `block_ip` — block an IP (Fortinet or Wazuh).
- `isolate_host` — isolate a machine (Wazuh active-response or an EDR via API).
- `disable_user` / `reset_password` — disable the account or force re-authentication (Active Directory or Entra ID).
- `notify` — notify through the configured channel.
- `create_ticket` — open a ticket.

Two safety rules always hold: a destructive action is **never** auto-approved (a human is required), and with `DRY_RUN=true` (the default) actions are **simulated**: nothing blocks or disables until you change it.

## Roles and access

Three roles decide who can do what:

- **Admin**: operates incidents and changes all configuration.
- **Analyst**: sees the whole panel and approves or rejects actions; does not change configuration.
- **Auditor**: sees the whole panel; executes nothing and changes nothing.

The local account (`UI_AUTH_USERNAME`) always works as a break-glass login, even with SSO on.

## Operations

```bash
docker compose logs -f agents          # pipeline (triage → enrichment → narrator → executor)
docker compose logs -f soar-api        # API / panel
docker compose restart agents          # reiniciar un servicio
```

Update to a new version:

```bash
git pull                                # o descomprimir la versión nueva encima
docker compose up -d --build
```

The image copies the code inside, so **every change requires `up -d --build`**; a restart is not enough.

## Architecture

The interactive architecture diagram is at [`.archify/architecture-soc-l1-core-20261108-1500/soc-l1-core.html`](./.archify/architecture-soc-l1-core-20261108-1500/soc-l1-core.html). The one-page install guide is in [`INSTALL.md`](./INSTALL.md).
