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


def test_matrix_endpoint_serves_the_static_reference_file_as_is(api_test_client):
    """GET /mitre/matrix -- lets the frontend (mitre.html) look up a
    technique's human-readable name/tactics client-side, without
    hand-duplicating that mapping in JS (see api/mitre.py's docstring)."""
    matrix_path = Path(__file__).resolve().parent.parent / "data" / "mitre_attack_matrix.json"
    matrix = json.loads(matrix_path.read_text())

    resp = api_test_client.get("/mitre/matrix")
    assert resp.status_code == 200
    body = resp.json()
    assert body == matrix

    by_id = {t["id"]: t for t in body["techniques"]}
    assert by_id["T1110"]["name"] == "Brute Force"
    assert by_id["T1110"]["tactics"] == ["credential-access"]


def test_matrix_techniques_carry_a_real_mitre_description(api_test_client):
    """Techniques now carry a short synopsis sourced from MITRE's own public
    STIX data (see data/mitre_attack_matrix.json), used by the Kanban/matrix
    technique detail panel in mitre.html. Not fabricated, not a citation/
    markdown leftover."""
    resp = api_test_client.get("/mitre/matrix")
    body = resp.json()
    techniques = body["techniques"]

    with_description = [t for t in techniques if t.get("description")]
    # All 181 known techniques matched MITRE's dataset at enrichment time.
    assert len(with_description) == len(techniques)

    sample = next(t for t in techniques if t["id"] == "T1110")
    assert "(Citation:" not in sample["description"]
    assert "](http" not in sample["description"]
    assert len(sample["description"]) > 20
