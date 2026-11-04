"""Tests for the MITRE ATT&CK coverage API (``api/mitre.py``).

Coverage must be computed only from ENABLED plugins' manifests against the
static ``data/mitre_attack_matrix.json`` reference list -- never hardcoded,
never including a disabled plugin's techniques.
"""

from __future__ import annotations

import json
from pathlib import Path


def test_coverage_only_counts_enabled_plugins(api_test_client, enable_plugin):
    enable_plugin("wazuh")  # ad left disabled
    resp = api_test_client.get("/mitre/coverage")
    assert resp.status_code == 200
    body = resp.json()
    assert "T1110" in body["covered"]
    assert "T1098" not in body["covered"]  # ad's technique, not enabled


def test_coverage_totals_match_the_static_matrix_file():
    matrix_path = Path(__file__).resolve().parent.parent / "data" / "mitre_attack_matrix.json"
    matrix = json.loads(matrix_path.read_text())
    assert matrix["technique_count"] == len(matrix["techniques"])
    # Not a trivial stub of just the two plugins' ~8 techniques.
    assert matrix["technique_count"] > 50


def test_coverage_total_is_the_full_matrix_denominator(api_test_client):
    matrix_path = Path(__file__).resolve().parent.parent / "data" / "mitre_attack_matrix.json"
    matrix = json.loads(matrix_path.read_text())
    resp = api_test_client.get("/mitre/coverage")
    assert resp.json()["total"] == matrix["technique_count"]


def test_coverage_includes_both_enabled_plugins_by_plugin_breakdown(api_test_client, enable_plugin):
    enable_plugin("wazuh")
    enable_plugin("ad")
    resp = api_test_client.get("/mitre/coverage")
    body = resp.json()
    assert set(body["by_plugin"].keys()) == {"wazuh", "ad"}
    assert "T1110" in body["covered"]
    assert "T1098" in body["covered"]
    assert body["covered_count"] == len(body["covered"])
