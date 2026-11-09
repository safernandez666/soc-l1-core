"""Smoke tests for the Task 7 static UI (config/marketplace/MITRE pages).

Only verifies each page is served and references the right API endpoints --
no browser automation here (that's covered by the Step 6 manual check against
a running stack; see task-7-report.md).
"""

from __future__ import annotations

from fastapi.testclient import TestClient


def test_marketplace_page_served(api_test_client: TestClient) -> None:
    resp = api_test_client.get("/static/marketplace.html")
    assert resp.status_code == 200
    assert "/plugins" in resp.text


def test_config_notify_tabs_templates_and_channel_results(api_test_client: TestClient) -> None:
    text = api_test_client.get("/static/config.html").text
    for label in ("Correo", "Telegram", "Slack", "Teams", "Mensajes"):
        assert f"label: '{label}'" in text
    assert "name.startsWith('template_')" in text
    assert "spec.format === 'multiline'" in text
    assert "<textarea" in text
    for variable in ("incident_id", "priority_label", "pending_count", "incident_url"):
        assert f"'{variable}'" in text
    assert "function notifyConnectionHtml(data)" in text
    assert "function toggleNotifyEnabled(checkbox)" in text
    assert "/test-connection" in text
    for logo in ("email.svg", "telegram.svg", "slack.svg", "microsoftteams.svg"):
        assert logo in text
    for label in ("Incidente nuevo", "Aprobación pendiente", "Escalamiento", "Cómo armar los mensajes"):
        assert label in text


def test_marketplace_uses_integration_cards_with_local_logos(api_test_client: TestClient) -> None:
    text = api_test_client.get("/static/marketplace.html").text
    assert "const PLUGIN_PRESENTATION" in text
    assert ".filter(p => p.id !== 'notify')" in text
    assert "grid-template-columns:repeat(3" in text
    assert "plugin-card.expanded" in text
    assert "/static/assets/integrations/" in text
    assert "plugin-logo-theme-dark" in text
    assert "plugin-logo-theme-light" in text
    for logo in ("wazuh-light.png", "wazuh-dark.png", "entra-id.png", "fortinet.svg", "email.svg", "telegram.svg", "slack.svg", "microsoftteams.svg"):
        path = f"/static/assets/integrations/{logo}"
        assert api_test_client.get(path).status_code == 200, logo


def test_config_page_served(api_test_client: TestClient) -> None:
    resp = api_test_client.get("/static/config.html")
    assert resp.status_code == 200
    assert "/config" in resp.text


def test_mitre_page_served(api_test_client: TestClient) -> None:
    resp = api_test_client.get("/static/mitre.html")
    assert resp.status_code == 200
    assert "/mitre/coverage" in resp.text


_PAGES = (
    "dashboard.html",
    "incidents.html",
    "guardrails.html",
    "marketplace.html",
    "mitre.html",
    "config.html",
)


def test_every_page_links_to_guardrails_in_its_sidebar(api_test_client: TestClient) -> None:
    """The nav block is inlined per page (there is no shared template), so a
    new page has to be added to all six by hand -- this catches the one that
    gets forgotten."""
    for page in _PAGES:
        resp = api_test_client.get(f"/static/{page}")
        assert resp.status_code == 200, page
        assert "/static/guardrails.html" in resp.text, page
        assert "Guardrails" in resp.text, page


def test_every_page_marks_only_its_own_nav_link_active(api_test_client: TestClient) -> None:
    for page in _PAGES:
        text = api_test_client.get(f"/static/{page}").text
        # Exactly one active nav link per page, and it is this page's own.
        assert text.count('class="active" aria-current="page"') == 1, page
        marker = f'href="/static/{page}" class="active" aria-current="page"'
        assert marker in text, page


def test_tailwind_css_served(api_test_client: TestClient) -> None:
    resp = api_test_client.get("/static/tailwind.css")
    assert resp.status_code == 200


def test_sidebar_assets_served(api_test_client: TestClient) -> None:
    assert api_test_client.get("/static/sidebar.js").status_code == 200
    assert api_test_client.get("/static/sidebar.css").status_code == 200


def test_every_page_restores_the_selected_theme_before_css(api_test_client: TestClient) -> None:
    for page in (*_PAGES, "profile.html", "login.html"):
        text = api_test_client.get(f"/static/{page}").text
        assert "localStorage.getItem('soc.theme')" in text, page
        assert text.index("localStorage.getItem('soc.theme')") < text.index(
            '<link rel="stylesheet" href="/static/tailwind.css">'
        ), page


def test_login_uses_the_in_page_password_flow(unauthenticated_test_client: TestClient) -> None:
    text = unauthenticated_test_client.get("/static/login.html").text
    assert "fetch('/auth/login'" in text
    assert "method: 'POST'" in text
    assert "cfg.password_login" in text
    assert "cfg.sso_login" in text
    assert "Authorization': 'Basic" not in text
    assert 'class="login-brand-side"' in text


def test_sidebar_redirects_api_unauthorized_responses_to_login(api_test_client: TestClient) -> None:
    script = api_test_client.get("/static/sidebar.js").text
    assert "response.status === 401" in script
    assert 'window.location.replace("/static/login.html")' in script
    assert "window.__socAuthRedirecting" in script
    assert "window.__socFetchHandles401" in script
    assert 'window.location.pathname !== "/static/login.html"' in script


def test_shared_topbar_has_theme_toggle_before_bell(api_test_client: TestClient) -> None:
    script = api_test_client.get("/static/sidebar.js").text
    assert 'themeBtn.className = "topbar-theme-btn"' in script
    assert 'localStorage.setItem(THEME_KEY, theme)' in script
    assert 'new CustomEvent("soc:themechange"' in script
    assert script.index("actions.appendChild(themeBtn)") < script.index(
        "actions.appendChild(bell)"
    )


def test_dashboard_statistics_periods(api_test_client: TestClient) -> None:
    text = api_test_client.get("/static/dashboard.html").text
    assert 'aria-label="Período de estadísticas"' in text
    assert 'data-stats-period="month"' in text
    assert 'data-stats-period="quarter"' in text
    assert 'data-stats-period="year"' in text
    assert "month:{days:30" in text
    assert "quarter:{days:90" in text
    assert "year:{days:365" in text


def test_dashboard_keeps_agent_and_new_assets_widgets(api_test_client: TestClient) -> None:
    text = api_test_client.get("/static/dashboard.html").text
    assert "Incidentes por equipo" in text
    # The agent widget is now a per-host daily heatmap (loadAgentHeatmap),
    # not the totals distribution, so it consumes the daily-matrix endpoint.
    assert "/dashboard/incidents-by-agent-daily" in text
    assert "loadAgentHeatmap()" in text
    assert "Activos e identidades nuevos" in text
    assert "/dashboard/new-assets?days=14" in text


def test_dashboard_sales_style_distributions(api_test_client: TestClient) -> None:
    text = api_test_client.get("/static/dashboard.html").text
    assert "function distributionLoader(options)" in text
    assert 'class="distribution-track"' in text
    assert 'class="distribution-list"' in text
    assert "/dashboard/incidents-by-category?days=30" in text
    assert "/dashboard/actions-by-type?days=7" in text


def test_incidents_use_search_and_dropdown_filters_without_native_selects(api_test_client: TestClient) -> None:
    text = api_test_client.get("/static/incidents.html").text
    assert 'type="search" id="incSearch"' in text
    assert 'id="incFilterBtn"' in text
    assert 'id="incFilterMenu"' in text
    assert 'name="incFilterStatus"' in text
    assert 'name="incFilterPriority"' in text
    assert 'id="incFilterPending"' in text
    assert "params.set('status', status)" in text
    assert "params.set('priority', priority)" in text
    assert "params.set('pending_approval', 'true')" in text
    assert "<select" not in text
    assert "divide-y divide-gray-200 dark:divide-gray-800" in text


def test_incident_detail_refreshes_and_shows_execution_events(api_test_client: TestClient) -> None:
    text = api_test_client.get("/static/incidents.html").text
    assert "openDetail(id, { silent: true })" in text
    assert "function renderExecutionLogEntry(entry)" in text
    assert "entry.event === 'actions_decided'" in text
    assert "entry.event !== 'action_executed'" in text
    assert "incident.has_pending_approval !== true" in text
    assert "Simulación: DRY_RUN activo en este despliegue" in text
    assert ".status-tag.contained" in text
    assert "entry.provider_id" in text
    assert "entry.message" in text


def test_ai_settings_page_uses_the_llm_contract(api_test_client: TestClient) -> None:
    text = api_test_client.get("/static/ai.html").text
    for endpoint in ("/settings/llm/test", "/settings/llm"):
        assert endpoint in text
    # API-Keys-style card: a provider row with status, plus the edit modal.
    assert "renderAiRow" in text and "Por reglas (sin IA)" in text
    assert "openAiModal" in text and "closeAiModal" in text
    assert "source[key] === 'env'" in text
    assert "source[key] === 'stored'" in text
    assert "toggleAiSecret" in text
    for key in ("llm_temperature", "llm_max_tokens", "llm_timeout"):
        assert key in text
    assert "localStorage.getItem('soc.theme')" in text


def test_ai_nav_requires_configuration_permission(api_test_client: TestClient) -> None:
    script = api_test_client.get("/static/sidebar.js").text
    assert "function addAiNav(d)" in script
    assert "d.profile.permissions.can_configure === true" in script
    assert 'link.href = "/static/ai.html"' in script
    assert "configLink.nextSibling" in script


def test_large_responses_are_gzipped_when_the_client_accepts_it(api_test_client: TestClient) -> None:
    resp = api_test_client.get("/static/tailwind.css", headers={"Accept-Encoding": "gzip"})
    assert resp.status_code == 200
    assert resp.headers.get("content-encoding") == "gzip"
    # Tiny responses are not worth compressing and must stay as-is.
    small = api_test_client.get("/health", headers={"Accept-Encoding": "gzip"})
    assert small.headers.get("content-encoding") is None
