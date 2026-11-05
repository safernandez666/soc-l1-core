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
