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


def test_tailwind_css_served(api_test_client: TestClient) -> None:
    resp = api_test_client.get("/static/tailwind.css")
    assert resp.status_code == 200


def test_sidebar_assets_served(api_test_client: TestClient) -> None:
    assert api_test_client.get("/static/sidebar.js").status_code == 200
    assert api_test_client.get("/static/sidebar.css").status_code == 200
