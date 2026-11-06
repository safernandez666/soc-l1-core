"""Tests for ``plugins/fortinet`` (FortiGate ``block_ip`` with TTL).

The firewall is stood in by ``httpx.MockTransport`` injected into the
client, so every test exercises the real request sequence (address object
POST, group GET/PUT, reaper GET/DELETE) without a network.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest

from plugins.fortinet.action import FortiGateClient, FortinetActionPlugin
from plugins.registry import load_registry


class FakeFortiGate:
    """Minimal in-memory FortiGate: address objects + one address group."""

    def __init__(self, group: str = "SOAR_Blocklist", members: list[str] | None = None, token: str = "tok"):
        self.group = group
        self.addresses: dict[str, dict] = {}
        self.members: list[str] = list(members or [])
        self.token = token
        self.requests: list[tuple[str, str]] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append((request.method, request.url.path))
        if request.headers.get("Authorization") != f"Bearer {self.token}":
            return httpx.Response(401, json={"error": "unauthorized"})
        path = request.url.path
        if request.method == "POST" and path == "/api/v2/cmdb/firewall/address":
            body = json.loads(request.content)
            if body["name"] in self.addresses:
                return httpx.Response(500, json={"error": -5})
            self.addresses[body["name"]] = body
            return httpx.Response(200, json={"status": "success"})
        if path.startswith("/api/v2/cmdb/firewall/address/"):
            name = path.rsplit("/", 1)[1]
            if request.method == "GET":
                if name not in self.addresses:
                    return httpx.Response(404)
                return httpx.Response(200, json={"results": [self.addresses[name]]})
            if request.method == "DELETE":
                self.addresses.pop(name, None)
                return httpx.Response(200)
        if path == f"/api/v2/cmdb/firewall/addrgrp/{self.group}":
            if request.method == "GET":
                return httpx.Response(200, json={"results": [{"member": [{"name": m} for m in self.members]}]})
            if request.method == "PUT":
                self.members = [m["name"] for m in json.loads(request.content)["member"]]
                return httpx.Response(200)
        if path.startswith("/api/v2/cmdb/firewall/addrgrp/"):
            return httpx.Response(404)
        return httpx.Response(500, json={"error": f"unexpected {request.method} {path}"})


def _plugin(fw: FakeFortiGate, **overrides) -> FortinetActionPlugin:
    client = FortiGateClient(
        url="https://fw.test", token=fw.token, address_group=fw.group,
        transport=httpx.MockTransport(fw.handler), **overrides,
    )
    return FortinetActionPlugin(client=client)


def test_plugin_is_registered_as_an_action_plugin_for_block_ip():
    registry = load_registry(Path(__file__).resolve().parent.parent / "plugins")
    assert "fortinet" in registry
    manifest = registry["fortinet"].manifest
    assert manifest.type == ["action"]
    assert manifest.action_types == ["block_ip"]
    assert manifest.mitre_techniques == []  # a firewall block adds no detection coverage
    assert hasattr(registry["fortinet"].module, "action")


async def test_dry_run_simulates_without_touching_the_firewall():
    fw = FakeFortiGate()
    result = await _plugin(fw).execute({"action_type": "block_ip", "params": {"ip": "203.0.113.9"}}, dry_run=True)
    assert result["status"] == "simulated"
    assert result["ttl_seconds"] == 86400
    assert fw.requests == []


async def test_block_without_an_ip_is_refused_before_any_network_call():
    fw = FakeFortiGate()
    result = await _plugin(fw).execute({"action_type": "block_ip", "params": {}}, dry_run=False)
    assert result["status"] == "failed" and result["ok"] is False
    assert "ip" in result["error"]
    assert fw.requests == []


async def test_unconfigured_plugin_fails_honestly_instead_of_pretending():
    plugin = FortinetActionPlugin(client=FortiGateClient(url="", token=""))
    result = await plugin.execute({"action_type": "block_ip", "params": {"ip": "203.0.113.9"}}, dry_run=False)
    assert result["status"] == "failed" and result["ok"] is False
    assert "sin configurar" in result["message"]


async def test_block_creates_the_address_object_and_adds_it_to_the_group():
    fw = FakeFortiGate(members=["Existing_Obj"])
    before = datetime.now(UTC)
    result = await _plugin(fw).execute(
        {"action_type": "block_ip", "params": {"ip": "203.0.113.9", "ttl_seconds": 3600}}, dry_run=False
    )
    assert result["status"] == "executed" and result["ok"] is True
    assert "bloqueada" in result["message"] and "1h" in result["message"]
    assert fw.addresses["SOAR_203.0.113.9"]["subnet"] == "203.0.113.9 255.255.255.255"
    assert fw.members == ["Existing_Obj", "SOAR_203.0.113.9"]
    expiry = datetime.fromisoformat(fw.addresses["SOAR_203.0.113.9"]["comment"].split("expires=")[1])
    assert before + timedelta(minutes=59) <= expiry <= before + timedelta(minutes=61)


async def test_blocking_an_already_blocked_ip_is_idempotent():
    fw = FakeFortiGate(members=["SOAR_203.0.113.9"])
    fw.addresses["SOAR_203.0.113.9"] = {"name": "SOAR_203.0.113.9", "comment": "x"}
    result = await _plugin(fw).execute({"action_type": "block_ip", "params": {"ip": "203.0.113.9"}}, dry_run=False)
    assert result["status"] == "executed"
    assert ("PUT", "/api/v2/cmdb/firewall/addrgrp/SOAR_Blocklist") not in fw.requests  # member already there
    assert fw.members == ["SOAR_203.0.113.9"]


async def test_rejected_credentials_surface_as_a_failed_action_not_a_crash():
    fw = FakeFortiGate(token="other")
    plugin = FortinetActionPlugin(client=FortiGateClient(
        url="https://fw.test", token="wrong", transport=httpx.MockTransport(fw.handler)
    ))
    result = await plugin.execute({"action_type": "block_ip", "params": {"ip": "203.0.113.9"}}, dry_run=False)
    assert result["status"] == "failed" and result["ok"] is False
    assert "401" in result["message"]


async def test_maintain_lifts_only_expired_blocks():
    fw = FakeFortiGate(members=["SOAR_198.51.100.1", "SOAR_198.51.100.2", "SOAR_198.51.100.3", "Manual_Obj"])
    past = (datetime.now(UTC) - timedelta(hours=1)).isoformat(timespec="seconds")
    future = (datetime.now(UTC) + timedelta(hours=1)).isoformat(timespec="seconds")
    fw.addresses = {
        "SOAR_198.51.100.1": {"comment": f"auto-block SOC L1; expires={past}"},
        "SOAR_198.51.100.2": {"comment": f"auto-block SOC L1; expires={future}"},
        "SOAR_198.51.100.3": {"comment": "auto-block SOC L1; expires=never"},
    }
    result = await _plugin(fw).maintain(dry_run=False)
    assert result == {"status": "executed", "unblocked": ["198.51.100.1"]}
    assert fw.members == ["SOAR_198.51.100.2", "SOAR_198.51.100.3", "Manual_Obj"]
    assert "SOAR_198.51.100.1" not in fw.addresses


async def test_maintain_is_a_no_op_in_dry_run():
    fw = FakeFortiGate(members=["SOAR_198.51.100.1"])
    assert await _plugin(fw).maintain(dry_run=True) == {"status": "skipped", "reason": "dry_run"}
    assert fw.requests == []


async def test_test_connection_reports_token_and_missing_group():
    fw = FakeFortiGate(members=["SOAR_1.1.1.1", "Other"])
    plugin = _plugin(fw)
    ok = await plugin.test_connection({"url": "https://fw.test", "token": "tok", "address_group": "SOAR_Blocklist"})
    assert ok["success"] is True and ok["tested"] is True and "1 IP(s)" in ok["detail"]
    bad_token = await plugin.test_connection({"url": "https://fw.test", "token": "nope", "address_group": "SOAR_Blocklist"})
    assert bad_token["success"] is False and "token" in bad_token["detail"]
    no_group = await plugin.test_connection({"url": "https://fw.test", "token": "tok", "address_group": "Missing"})
    assert no_group["success"] is False and "no existe" in no_group["detail"]


def test_reconfigure_applies_overrides_and_inherits_unset_fields(monkeypatch):
    monkeypatch.setenv("FORTIGATE_API_URL", "https://env-fw")
    monkeypatch.setenv("FORTIGATE_API_TOKEN", "env-token")
    monkeypatch.setenv("FORTIGATE_BLOCK_TTL_SECONDS", "600")
    plugin = FortinetActionPlugin()
    plugin.reconfigure({"address_group": "Blocklist_B", "url": "", "default_ttl_seconds": 7200})
    assert plugin._client.url == "https://env-fw"  # "" in the override keeps the env value
    assert plugin._client.token == "env-token"
    assert plugin._client.address_group == "Blocklist_B"
    assert plugin._default_ttl == 7200


@pytest.mark.parametrize("raw,expected", [(None, 86400), ("abc", 86400), (0, 86400), (300, 300), (-1, -1)])
def test_ttl_resolution(raw, expected):
    from plugins.fortinet.action import _resolve_ttl
    assert _resolve_ttl(raw, 86400) == expected
