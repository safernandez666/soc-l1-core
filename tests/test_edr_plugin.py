"""Generic EDR isolation plugin (``plugins/edr``). HTTP is stubbed with
``httpx.MockTransport`` -- no network. What these pin down:

- the isolate request carries the host (in the body, or substituted into the
  URL) and the configured auth header;
- a non-2xx and a transport error both come back as ``ok=False`` with a reason;
- the action refuses a missing host before any call, and ``test_connection``
  NEVER isolates (it only checks config);
- an unsupported action type raises.
"""

from __future__ import annotations

import asyncio
import json

import httpx
import pytest

from plugins.edr import client as ec
from plugins.edr.action import EdrActionPlugin
from plugins.edr.client import EdrConfig, isolate

CFG = EdrConfig(vendor="TestEDR", isolate_url="https://edr.example/isolate", api_key="k-123")


def _mock(monkeypatch, handler):
    """Route the plugin's httpx.Client through a MockTransport driven by *handler*."""
    transport = httpx.MockTransport(handler)
    real = httpx.Client

    def factory(*args, **kwargs):
        kwargs.pop("timeout", None)
        return real(transport=transport)

    monkeypatch.setattr(ec.httpx, "Client", factory)


def test_isolate_posts_host_in_body_with_auth(monkeypatch):
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["auth"] = request.headers.get("authorization")
        captured["body"] = json.loads(request.content or b"{}")
        return httpx.Response(200, json={"status": "isolated"})
    _mock(monkeypatch, handler)

    res = isolate(CFG, "agent-007")
    assert res["ok"] is True
    assert captured["url"] == "https://edr.example/isolate"
    assert captured["auth"] == "Bearer k-123"
    assert captured["body"] == {"host": "agent-007"}


def test_isolate_substitutes_host_into_the_url(monkeypatch):
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        return httpx.Response(204)
    _mock(monkeypatch, handler)

    cfg = EdrConfig(isolate_url="https://edr.example/hosts/{host}/isolate", api_key="k")
    assert isolate(cfg, "host 1")["ok"] is True
    assert seen["url"] == "https://edr.example/hosts/host%201/isolate"  # URL-encoded


def test_isolate_reports_a_rejection(monkeypatch):
    _mock(monkeypatch, lambda req: httpx.Response(403, json={"error": "forbidden"}))
    res = isolate(CFG, "agent-007")
    assert res["ok"] is False and "403" in res["message"]


def test_isolate_reports_a_transport_error(monkeypatch):
    def handler(request):
        raise httpx.ConnectError("boom")
    _mock(monkeypatch, handler)
    res = isolate(CFG, "agent-007")
    assert res["ok"] is False and "no se pudo contactar" in res["message"]


def test_isolate_without_config_is_a_clean_failure():
    res = isolate(EdrConfig(), "agent-007")
    assert res["ok"] is False and "sin configurar" in res["message"]


# --- Action --------------------------------------------------------------- #
def test_action_dry_run_only_simulates(monkeypatch):
    monkeypatch.setattr(ec.httpx, "Client", lambda *a, **k: (_ for _ in ()).throw(AssertionError("no HTTP under dry_run")))
    out = asyncio.run(EdrActionPlugin(CFG).execute({"action_type": "isolate_host", "params": {"agent_id": "007"}}, dry_run=True))
    assert out["status"] == "simulated"


def test_action_isolates_and_reports_target(monkeypatch):
    _mock(monkeypatch, lambda req: httpx.Response(200))
    out = asyncio.run(EdrActionPlugin(CFG).execute({"action_type": "isolate_host", "params": {"agent_id": "007"}}))
    assert out["status"] == "executed" and out["ok"] is True and out["target_host"] == "007"


def test_action_missing_host_is_refused_before_any_call(monkeypatch):
    monkeypatch.setattr(ec.httpx, "Client", lambda *a, **k: (_ for _ in ()).throw(AssertionError("no HTTP")))
    out = asyncio.run(EdrActionPlugin(CFG).execute({"action_type": "isolate_host", "params": {}}))
    assert out["status"] == "failed" and "agent_id" in out["message"]


def test_action_rejects_unsupported_type():
    with pytest.raises(ValueError):
        asyncio.run(EdrActionPlugin(CFG).execute({"action_type": "block_ip", "params": {"ip": "1.2.3.4"}}))


def test_test_connection_validates_config_but_never_isolates(monkeypatch):
    # No HTTP at all: a "test" must not cut a host off the network.
    monkeypatch.setattr(ec.httpx, "Client", lambda *a, **k: (_ for _ in ()).throw(AssertionError("test_connection must not call the EDR")))
    plug = EdrActionPlugin(EdrConfig())
    missing = asyncio.run(plug.test_connection({}))
    assert missing["success"] is False and "isolate_url" in missing["detail"]
    ok = asyncio.run(plug.test_connection({"isolate_url": "https://edr.example/isolate", "api_key": "k"}))
    assert ok["success"] is True and "configurado" in ok["detail"]
