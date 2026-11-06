"""Tests for the plugin marketplace API (``api/marketplace.py``).

Exercises ``GET /plugins`` (registry + stored enabled state), the Review
Focus item 5 "disable last connector" 409 guard, and the config/
test-connection routes. Fully generic over the registry: these tests only
reference ``wazuh``/``ad`` as data (this repo's two real plugins), never
assert anything that would require ``api/marketplace.py`` itself to know
their ids.
"""

from __future__ import annotations

import importlib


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


def test_test_connection_failure_is_reported_as_tested_false_not_unknown(api_test_client, monkeypatch):
    """A probe that ran and failed is a definite False with the reason --
    never a silent "unknown", and never a 500."""
    import httpx
    wazuh_action = importlib.import_module("plugins.wazuh.action")

    async def unreachable(self):
        raise httpx.ConnectError("Connection refused")

    monkeypatch.setattr(wazuh_action.WazuhActiveResponse, "_get_token", unreachable)
    api_test_client.post(
        "/plugins/wazuh/config",
        json={"url": "https://wazuh.example.local", "user": "api", "password": "s3cr3t"},
    )
    resp = api_test_client.post("/plugins/wazuh/test-connection")
    assert resp.status_code == 200
    body = resp.json()
    assert body["success"] is False
    assert body["tested"] is True
    assert "no se pudo conectar" in body["detail"]
    assert body["checks"] == {"manager_api": False}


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

    # Required fields are all satisfied from the environment, so the live
    # probe actually runs -- against the env-provided URL.
    import httpx
    wazuh_action = importlib.import_module("plugins.wazuh.action")
    seen = {}

    async def unreachable(self):
        seen["url"] = self.api_url
        raise httpx.ConnectError("Connection refused")

    monkeypatch.setattr(wazuh_action.WazuhActiveResponse, "_get_token", unreachable)
    probe = api_test_client.post("/plugins/wazuh/test-connection").json()
    assert probe["tested"] is True
    assert probe["success"] is False
    assert seen["url"] == "https://wazuh.env.local:55000"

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


# ---------------------------------------------------------------------------
# Live probes: POST /plugins/{id}/test-connection really talks to the vendor
# (network calls stubbed here) and reports a definite success/failure.
# ---------------------------------------------------------------------------

_WAZUH_CFG = {"url": "https://wazuh.test:55000", "user": "api", "password": "pw",
              "indexer_url": "https://wazuh.test:9200", "indexer_user": "idx", "indexer_password": "pw"}


def test_wazuh_probe_reports_manager_and_indexer_ok(api_test_client, monkeypatch):
    import httpx
    wazuh_action = importlib.import_module("plugins.wazuh.action")

    async def fake_token(self):
        return "jwt"

    class FakeResp:
        status_code = 200

    class FakeClient:
        def __init__(self, *a, **k): pass
        async def __aenter__(self): return self
        async def __aexit__(self, *a): return False
        async def get(self, *a, **k): return FakeResp()

    monkeypatch.setattr(wazuh_action.WazuhActiveResponse, "_get_token", fake_token)
    monkeypatch.setattr(httpx, "AsyncClient", FakeClient)
    api_test_client.post("/plugins/wazuh/config", json=_WAZUH_CFG)

    body = api_test_client.post("/plugins/wazuh/test-connection").json()
    assert body["success"] is True
    assert body["tested"] is True
    assert body["checks"] == {"manager_api": True, "indexer": True}
    assert "autenticación ok" in body["detail"]


def test_wazuh_probe_reports_rejected_credentials_with_the_status_code(api_test_client, monkeypatch):
    import httpx
    wazuh_action = importlib.import_module("plugins.wazuh.action")

    async def fake_token(self):
        req = httpx.Request("POST", "https://wazuh.test:55000/security/user/authenticate")
        raise httpx.HTTPStatusError("401", request=req, response=httpx.Response(401, request=req))

    monkeypatch.setattr(wazuh_action.WazuhActiveResponse, "_get_token", fake_token)
    api_test_client.post("/plugins/wazuh/config", json={k: v for k, v in _WAZUH_CFG.items() if not k.startswith("indexer")})

    body = api_test_client.post("/plugins/wazuh/test-connection").json()
    assert body["success"] is False
    assert body["tested"] is True
    assert "HTTP 401" in body["detail"]
    assert "Indexer: sin configurar" in body["detail"]


def test_ad_probe_reports_bind_result(api_test_client, monkeypatch):
    ad_enricher = importlib.import_module("plugins.ad.enricher")

    seen = {}

    def fake_bind(cfg):
        seen["cfg"] = cfg
        return "Microsoft AD"

    monkeypatch.setattr(ad_enricher, "_bind_probe", fake_bind)
    api_test_client.post("/plugins/ad/config", json={
        "host": "dc01.test", "bind_dn": "CN=svc,DC=test", "bind_password": "pw", "base_dn": "DC=test",
        "port": 636, "use_starttls": False,
    })

    body = api_test_client.post("/plugins/ad/test-connection").json()
    assert body["success"] is True and body["tested"] is True
    assert "bind ok como CN=svc,DC=test" in body["detail"]
    assert seen["cfg"].host == "dc01.test" and seen["cfg"].port == 636 and seen["cfg"].use_starttls is False

    def failing_bind(cfg):
        raise RuntimeError("Bind failed: invalidCredentials")

    monkeypatch.setattr(ad_enricher, "_bind_probe", failing_bind)
    body = api_test_client.post("/plugins/ad/test-connection").json()
    assert body["success"] is False and body["tested"] is True
    assert "invalidCredentials" in body["detail"]


# ---------------------------------------------------------------------------
# Action providers: who executes each action type (GET/POST /plugins/action-providers)
# ---------------------------------------------------------------------------


def test_action_providers_lists_candidates_and_the_live_selection(api_test_client, enable_plugin):
    rows = {r["action_type"]: r for r in api_test_client.get("/plugins/action-providers").json()}
    block = rows["block_ip"]
    assert sorted(c["id"] for c in block["candidates"]) == ["fortinet", "wazuh"]
    assert block["selected"] is None  # nothing enabled -> nobody would execute it
    assert block["preferred"] is None

    enable_plugin("wazuh")
    rows = {r["action_type"]: r for r in api_test_client.get("/plugins/action-providers").json()}
    assert rows["block_ip"]["selected"] == "wazuh"

    resp = api_test_client.post("/plugins/action-providers", json={"action_type": "block_ip", "plugin_id": "fortinet"})
    assert resp.status_code == 200 and resp.json()["preferred"] == "fortinet"
    rows = {r["action_type"]: r for r in api_test_client.get("/plugins/action-providers").json()}
    assert rows["block_ip"]["preferred"] == "fortinet"
    assert rows["block_ip"]["selected"] == "wazuh"  # preference waits until fortinet is enabled

    enable_plugin("fortinet")
    rows = {r["action_type"]: r for r in api_test_client.get("/plugins/action-providers").json()}
    assert rows["block_ip"]["selected"] == "fortinet"

    resp = api_test_client.post("/plugins/action-providers", json={"action_type": "block_ip", "plugin_id": None})
    assert resp.status_code == 200 and resp.json()["preferred"] is None


def test_action_provider_choice_is_validated(api_test_client):
    assert api_test_client.post("/plugins/action-providers", json={"action_type": "block_ip", "plugin_id": "nope"}).status_code == 404
    assert api_test_client.post("/plugins/action-providers", json={"action_type": "disable_user", "plugin_id": "fortinet"}).status_code == 409
    assert api_test_client.post("/plugins/action-providers", json={"plugin_id": "fortinet"}).status_code == 400
    # The preference key is reserved: not readable or writable through the generic /config routes.
    assert "action_providers" not in api_test_client.get("/config").json()
    assert api_test_client.post("/config/action_providers", json={"preferences": {}}).status_code in (400, 403, 409)


def test_plugin_list_exposes_action_types(api_test_client):
    by_id = {p["id"]: p for p in api_test_client.get("/plugins").json()}
    assert by_id["fortinet"]["action_types"] == ["block_ip"]
    assert by_id["wazuh"]["action_types"] == ["block_ip", "isolate_host"]
