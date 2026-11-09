"""Zammad ticketing plugin (``plugins/zammad``). HTTP stubbed with
``httpx.MockTransport`` -- no network. What these pin down:

- the ticket carries the incident summary (title + body from the context) and
  the Token auth header, and a 201 returns the ticket number;
- a non-2xx and a transport error both come back as ``ok=False``;
- the action refuses an unsupported type and simulates under dry_run;
- ``test_connection`` only probes ``/users/me`` -- it never creates a ticket.
"""

from __future__ import annotations

import asyncio
import json

import httpx
import pytest

from plugins.zammad import client as zc
from plugins.zammad.action import ZammadActionPlugin
from plugins.zammad.client import ZammadConfig, build_ticket, create_ticket

CFG = ZammadConfig(base_url="https://zammad.example", api_token="tok-123", group="SOC", customer="cliente@x.com")

INCIDENT = {
    "id": "INC-1", "title": "Multiple Logon Failures", "priority": "high", "category": "brute_force",
    "source_ip": "203.0.113.9", "user": "intruso", "agent_name": "DC01", "rule_id": "60204",
    "risk_score": 76, "narrative": "Hubo un ataque de fuerza bruta.", "mitre_techniques": ["T1110"],
    "actions": [{"action_type": "block_ip", "target": "203.0.113.9"}],
}


def _mock(monkeypatch, handler):
    transport = httpx.MockTransport(handler)
    real = httpx.Client

    def factory(*args, **kwargs):
        kwargs.pop("timeout", None)
        return real(transport=transport)

    monkeypatch.setattr(zc.httpx, "Client", factory)


def test_build_ticket_summarizes_the_incident():
    title, body = build_ticket(INCIDENT)
    assert "INC-1" in title and "ALTA" in title and "Multiple Logon Failures" in title
    assert "203.0.113.9" in body and "intruso" in body and "T1110" in body
    assert "Bloquear IP" in body and "fuerza bruta" in body.lower()


def test_create_ticket_posts_with_token_and_returns_number(monkeypatch):
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["auth"] = request.headers.get("authorization")
        seen["body"] = json.loads(request.content)
        return httpx.Response(201, json={"id": 42, "number": "20260"})
    _mock(monkeypatch, handler)

    res = create_ticket(CFG, INCIDENT)
    assert res["ok"] is True and res["ticket_number"] == "20260" and res["ticket_id"] == 42
    assert seen["url"] == "https://zammad.example/api/v1/tickets"
    assert seen["auth"] == "Token token=tok-123"
    assert seen["body"]["group"] == "SOC" and seen["body"]["customer"] == "cliente@x.com"
    assert "article" in seen["body"]


def test_create_ticket_reports_a_rejection(monkeypatch):
    _mock(monkeypatch, lambda req: httpx.Response(422, json={"error": "invalid"}))
    res = create_ticket(CFG, INCIDENT)
    assert res["ok"] is False and "422" in res["message"]


def test_create_ticket_reports_a_transport_error(monkeypatch):
    def boom(request):
        raise httpx.ConnectError("down")
    _mock(monkeypatch, boom)
    res = create_ticket(CFG, INCIDENT)
    assert res["ok"] is False and "no se pudo contactar" in res["message"]


def test_create_ticket_without_config_is_a_clean_failure():
    assert create_ticket(ZammadConfig(), INCIDENT)["ok"] is False


def test_action_simulates_under_dry_run_and_rejects_unsupported(monkeypatch):
    monkeypatch.setattr(zc.httpx, "Client", lambda *a, **k: (_ for _ in ()).throw(AssertionError("no HTTP under dry_run")))
    out = asyncio.run(ZammadActionPlugin(CFG).execute({"action_type": "create_ticket", "incident": INCIDENT}, dry_run=True))
    assert out["status"] == "simulated"
    with pytest.raises(ValueError):
        asyncio.run(ZammadActionPlugin(CFG).execute({"action_type": "block_ip", "params": {}}))


def test_action_creates_the_ticket(monkeypatch):
    _mock(monkeypatch, lambda req: httpx.Response(201, json={"id": 7, "number": "99"}))
    out = asyncio.run(ZammadActionPlugin(CFG).execute({"action_type": "create_ticket", "incident": INCIDENT}))
    assert out["status"] == "executed" and out["ok"] is True and out["ticket_number"] == "99"


def test_test_connection_probes_me_never_creates(monkeypatch):
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        assert request.method == "GET"  # must NOT POST a ticket during a test
        return httpx.Response(200, json={"login": "tkt_soc"})
    _mock(monkeypatch, handler)

    ok = asyncio.run(ZammadActionPlugin(CFG).test_connection({"base_url": "https://zammad.example", "api_token": "tok-123"}))
    assert ok["success"] is True and "tkt_soc" in ok["detail"]
    assert calls and calls[0].endswith("/api/v1/users/me")
    # Missing config fails without any HTTP.
    bad = asyncio.run(ZammadActionPlugin(ZammadConfig()).test_connection({}))
    assert bad["success"] is False and "base_url" in bad["detail"]
