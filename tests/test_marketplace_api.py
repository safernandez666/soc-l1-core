"""Tests for the plugin marketplace API (``api/marketplace.py``).

Exercises ``GET /plugins`` (registry + stored enabled state), the Review
Focus item 5 "disable last connector" 409 guard, and the config/
test-connection routes. Fully generic over the registry: these tests only
reference ``wazuh``/``ad`` as data (this repo's two real plugins), never
assert anything that would require ``api/marketplace.py`` itself to know
their ids.
"""

from __future__ import annotations


def test_list_plugins_reports_enabled_state(api_test_client, enable_plugin):
    enable_plugin("wazuh")
    resp = api_test_client.get("/plugins")
    assert resp.status_code == 200
    wazuh_entry = next(p for p in resp.json() if p["id"] == "wazuh")
    assert wazuh_entry["enabled"] is True
    assert "T1110" in wazuh_entry["mitre_techniques"]


def test_list_plugins_reports_disabled_state_by_default(api_test_client):
    resp = api_test_client.get("/plugins")
    assert resp.status_code == 200
    ad_entry = next(p for p in resp.json() if p["id"] == "ad")
    assert ad_entry["enabled"] is False
    assert ad_entry["type"] == ["enricher", "action"]
    assert "config_schema" in ad_entry


def test_disable_only_connector_plugin_returns_409(api_test_client, enable_plugin):
    enable_plugin("wazuh")  # only connector-type plugin enabled
    resp = api_test_client.post("/plugins/wazuh/disable")
    assert resp.status_code == 409
    assert resp.json()["error"] == "plugin_in_use"


def test_disable_non_connector_plugin_always_allowed(api_test_client, enable_plugin):
    enable_plugin("ad")  # no connector type -> never guarded
    resp = api_test_client.post("/plugins/ad/disable")
    assert resp.status_code == 200
    assert resp.json()["enabled"] is False


def test_enable_unknown_plugin_404(api_test_client):
    resp = api_test_client.post("/plugins/does-not-exist/enable")
    assert resp.status_code == 404


def test_get_plugin_config_merges_manifest_defaults(api_test_client):
    resp = api_test_client.get("/plugins/wazuh/config")
    assert resp.status_code == 200
    body = resp.json()
    # manifest default for ar_block_agents is "000"
    assert body["config"]["ar_block_agents"] == "000"
    # secret fields are never echoed back in the clear
    assert body["config"]["password"] in (None, "", "********")


def test_post_plugin_config_persists_override_and_redacts_secret(api_test_client):
    resp = api_test_client.post(
        "/plugins/wazuh/config",
        json={"url": "https://wazuh.example.local", "password": "s3cr3t"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["config"]["url"] == "https://wazuh.example.local"
    assert body["config"]["password"] == "********"

    # The override round-trips on a fresh GET.
    resp2 = api_test_client.get("/plugins/wazuh/config")
    assert resp2.json()["config"]["url"] == "https://wazuh.example.local"


def test_test_connection_reports_missing_required_fields(api_test_client):
    resp = api_test_client.post("/plugins/wazuh/test-connection")
    assert resp.status_code == 200
    body = resp.json()
    assert body["success"] is False
    assert body["tested"] is False
    assert "url" in body["detail"] or "user" in body["detail"] or "password" in body["detail"]


def test_test_connection_is_honest_about_not_being_a_real_probe(api_test_client):
    """Fix round 1 (reviewer finding 2): a config-completeness pass must
    never be reported as a verified connection. ``success`` is ``None``
    ("unknown"), not ``True``, and ``tested`` says no live probe ran.
    """
    api_test_client.post(
        "/plugins/wazuh/config",
        json={"url": "https://wazuh.example.local", "user": "api", "password": "s3cr3t"},
    )
    resp = api_test_client.post("/plugins/wazuh/test-connection")
    assert resp.status_code == 200
    body = resp.json()
    assert body["tested"] is False
    assert body["success"] is None
    assert "NOT been verified" in body["detail"]


# ---------------------------------------------------------------------------
# Environment layer: a deployment configured purely through .env shows up in
# the marketplace as configured (api/plugin_state.py, `env:` in plugin.yaml)
# ---------------------------------------------------------------------------


def test_env_variables_prefill_plugin_config_until_an_operator_overrides(api_test_client, monkeypatch):
    monkeypatch.setenv("WAZUH_API_URL", "https://wazuh.env.local:55000")
    monkeypatch.setenv("WAZUH_API_USER", "env-user")
    monkeypatch.setenv("WAZUH_API_PASSWORD", "env-secret")
    monkeypatch.setenv("WAZUH_API_VERIFY_SSL", "true")

    body = api_test_client.get("/plugins/wazuh/config").json()
    assert body["config"]["url"] == "https://wazuh.env.local:55000"
    assert body["config"]["user"] == "env-user"
    assert body["config"]["verify_ssl"] is True  # coerced from the string "true"
    assert body["config"]["password"] == "********"  # env-sourced secrets are redacted too

    # Required fields are all satisfied from the environment: the probe no
    # longer reports them missing (and stays honest that nothing was verified).
    probe = api_test_client.post("/plugins/wazuh/test-connection").json()
    assert probe["success"] is None
    assert probe["tested"] is False

    # What an operator saves in the UI wins over the environment.
    api_test_client.post("/plugins/wazuh/config", json={"url": "https://wazuh.ui.local"})
    cfg = api_test_client.get("/plugins/wazuh/config").json()["config"]
    assert cfg["url"] == "https://wazuh.ui.local"
    assert cfg["user"] == "env-user"  # untouched fields keep their env value


def test_empty_env_variable_keeps_the_manifest_default(api_test_client, monkeypatch):
    monkeypatch.setenv("LDAP_PORT", "")
    monkeypatch.setenv("LDAP_TIMEOUT", "30")
    monkeypatch.setenv("LDAP_USE_STARTTLS", "false")

    cfg = api_test_client.get("/plugins/ad/config").json()["config"]
    assert cfg["port"] == 389  # empty string contributes nothing
    assert cfg["timeout"] == 30  # coerced to int
    assert cfg["use_starttls"] is False
