"""Tests for ``plugins/notify`` -- email/Telegram/Slack/Teams notifications.

HTTP channels are stood in by ``httpx.MockTransport``; SMTP by a recording
stand-in for ``smtplib.SMTP`` injected through ``_smtp_factory``.
"""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from plugins.notify.action import (
    NotifyActionPlugin,
    choose_event,
    incident_values,
    render,
    telegram_markdown,
)
from plugins.registry import load_registry

INCIDENT = {
    "id": "INC-20261107-0042",
    "title": "[brute_force] Multiple failed logins",
    "priority": "high",
    "category": "brute_force",
    "status": "in_progress",
    "risk_score": 72,
    "narrative": "Se observaron 40 intentos fallidos {desde} 203.0.113.9 en 2 minutos.",
    "source_ip": "203.0.113.9",
    "user": "jperez",
    "agent_name": "dc01",
    "rule_id": "5712",
    "mitre_techniques": ["T1110"],
    "actions": [
        {"action_type": "notify", "target": "soc@example.com", "automated": True, "approval_required": False},
        {"action_type": "block_ip", "target": "203.0.113.9", "automated": False, "approval_required": True},
    ],
    "pending_approval": 1,
}


class FakeSMTP:
    sent: list[dict] = []
    calls: list[str] = []

    def __init__(self, host, port, timeout=None):
        FakeSMTP.calls.append(f"connect {host}:{port}")

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def starttls(self):
        FakeSMTP.calls.append("starttls")

    def login(self, user, password):
        FakeSMTP.calls.append(f"login {user}")

    def send_message(self, msg):
        FakeSMTP.sent.append({"to": msg["To"], "subject": msg["Subject"], "body": msg.get_body(("plain",)).get_content(),
                              "html": msg.get_body(("html",)).get_content()})


class FakeWebhooks:
    def __init__(self, fail: set[str] | None = None):
        self.posts: list[tuple[str, dict]] = []
        self.fail = fail or set()

    def handler(self, request: httpx.Request) -> httpx.Response:
        host = request.url.host
        body = json.loads(request.content)
        self.posts.append((host, body))
        if host in self.fail:
            return httpx.Response(403, text="forbidden")
        if "telegram" in host:
            return httpx.Response(200, json={"ok": True})
        return httpx.Response(200, text="ok")


def _plugin(fw: FakeWebhooks, **cfg) -> NotifyActionPlugin:
    plugin = NotifyActionPlugin(transport=httpx.MockTransport(fw.handler))
    plugin._smtp_factory = FakeSMTP
    plugin.reconfigure({"panel_url": "https://soc.test", **cfg})
    return plugin


ALL_CHANNELS = {
    "smtp_host": "mail.test", "smtp_from": "soc-l1@test", "smtp_user": "u", "smtp_password": "p",
    "email_to": "a@test, b@test", "email_escalation_to": "lead@test",
    "telegram_bot_token": "123:abc", "telegram_chat_id": "-100",
    "slack_webhook_url": "https://hooks.slack.test/x", "teams_webhook_url": "https://teams.webhook.test/y",
}


@pytest.fixture(autouse=True)
def _reset_smtp():
    FakeSMTP.sent.clear()
    FakeSMTP.calls.clear()


def test_plugin_is_registered_with_defaults_from_its_manifest():
    registry = load_registry(Path(__file__).resolve().parent.parent / "plugins")
    assert registry["notify"].manifest.action_types == ["notify", "escalate"]
    assert registry["notify"].manifest.mitre_techniques == []
    plugin = NotifyActionPlugin()
    assert "{incident_id}" in plugin._cfg["template_incident_subject"]
    assert "{actions}" in plugin._cfg["template_approval_body"]


def test_render_substitutes_known_placeholders_and_keeps_the_rest():
    assert render("Hola {title} {nope} {x", {"title": "T"}) == "Hola T {nope} {x"


def test_event_selection():
    assert choose_event("escalate", INCIDENT) == "escalation"
    assert choose_event("notify", INCIDENT) == "approval"  # 1 pending
    assert choose_event("notify", {**INCIDENT, "pending_approval": 0}) == "incident"
    assert choose_event("notify", None) == "incident"


def test_incident_values_build_the_action_list_and_link():
    v = incident_values(INCIDENT, "https://soc.test/")
    assert v["priority_label"] == "ALTA"
    assert "Bloquear IP → 203.0.113.9 (requiere aprobación)" in v["actions"]
    assert "Notificar → soc@example.com (automática)" in v["actions"]
    assert v["incident_url"] == "https://soc.test/static/incidents.html?incident=INC-20261107-0042"
    assert incident_values(None, "")["incident_url"] == "(configurá panel_url)"


async def test_no_channel_configured_fails_honestly():
    plugin = _plugin(FakeWebhooks())
    result = await plugin.execute({"action_type": "notify", "params": {}, "incident": INCIDENT})
    assert result["status"] == "failed" and result["ok"] is False
    assert "ningún canal" in result["message"].lower()


async def test_approval_event_goes_to_every_configured_channel():
    fw = FakeWebhooks()
    plugin = _plugin(fw, **ALL_CHANNELS)
    result = await plugin.execute({"action_type": "notify", "params": {}, "incident": INCIDENT})
    assert result["status"] == "executed" and result["ok"] is True
    assert result["event"] == "approval"
    assert sorted(result["channels"]) == ["email (2 destinatarios)", "slack", "teams", "telegram"]
    assert result["failed"] == {}

    # Email: both parts rendered from the approval template, HTML wraps the body.
    assert FakeSMTP.calls == ["connect mail.test:587", "starttls", "login u"]
    sent = FakeSMTP.sent[0]
    assert sent["to"] == "a@test, b@test"
    assert "Requiere tu aprobación" in sent["subject"] and "INC-20261107-0042" in sent["subject"]
    assert "1 acción(es) esperando" in sent["body"]
    assert "{desde}" in sent["body"]  # unknown brace left alone
    assert "Ver incidente" in sent["html"] and "incidents.html?incident=INC-20261107-0042" in sent["html"]

    posts = {host: body for host, body in fw.posts}
    assert posts["api.telegram.org"]["chat_id"] == "-100"
    assert posts["api.telegram.org"]["text"].startswith("*")
    assert posts["hooks.slack.test"]["blocks"][0]["type"] == "header"
    assert posts["hooks.slack.test"]["blocks"][-1]["elements"][0]["url"].endswith("INC-20261107-0042")
    card = posts["teams.webhook.test"]["attachments"][0]["content"]
    assert card["type"] == "AdaptiveCard" and card["actions"][0]["type"] == "Action.OpenUrl"


async def test_escalation_uses_its_own_recipients_and_template():
    fw = FakeWebhooks()
    plugin = _plugin(fw, **ALL_CHANNELS)
    result = await plugin.execute({"action_type": "escalate", "params": {}, "incident": INCIDENT})
    assert result["event"] == "escalation"
    assert FakeSMTP.sent[0]["to"] == "lead@test"
    assert "ESCALADO" in FakeSMTP.sent[0]["subject"]


async def test_one_failing_channel_does_not_block_the_others():
    fw = FakeWebhooks(fail={"hooks.slack.test"})
    plugin = _plugin(fw, **ALL_CHANNELS)
    result = await plugin.execute({"action_type": "notify", "params": {}, "incident": INCIDENT})
    assert result["status"] == "executed"
    assert "slack" not in result["channels"] and "slack" in result["failed"]
    assert "HTTP 403" in result["failed"]["slack"]
    assert "falló slack" in result["message"]


async def test_all_channels_failing_is_a_failed_action():
    fw = FakeWebhooks(fail={"hooks.slack.test"})
    plugin = _plugin(fw, slack_webhook_url="https://hooks.slack.test/x")
    result = await plugin.execute({"action_type": "notify", "params": {}, "incident": INCIDENT})
    assert result["status"] == "failed" and result["error"] == "all_channels_failed"


async def test_dry_run_still_sends_with_a_simulation_notice():
    fw = FakeWebhooks()
    plugin = _plugin(fw, slack_webhook_url="https://hooks.slack.test/x")
    result = await plugin.execute({"action_type": "notify", "params": {}, "incident": INCIDENT}, dry_run=True)
    assert result["status"] == "executed" and result["dry_run_notice"] is True
    assert "MODO SIMULACIÓN" in fw.posts[0][1]["blocks"][1]["text"]["text"]


async def test_operator_template_override_wins_over_the_default():
    fw = FakeWebhooks()
    plugin = _plugin(fw, slack_webhook_url="https://hooks.slack.test/x",
                     template_incident_subject="ALERTA {priority_label} {incident_id}")
    await plugin.execute({"action_type": "notify", "params": {}, "incident": {**INCIDENT, "pending_approval": 0}})
    assert fw.posts[0][1]["text"] == "ALERTA ALTA INC-20261107-0042"


async def test_test_connection_sends_a_sample_through_configured_channels():
    fw = FakeWebhooks(fail={"teams.webhook.test"})
    plugin = _plugin(fw)
    nothing = await plugin.test_connection({})
    assert nothing["success"] is False and nothing["tested"] is False
    result = await plugin.test_connection({"slack_webhook_url": "https://hooks.slack.test/x",
                                           "teams_webhook_url": "https://teams.webhook.test/y"})
    assert result["tested"] is True and result["success"] is False
    assert "slack: ok" in result["detail"] and "teams: " in result["detail"]
    assert "Mensaje de prueba" in fw.posts[0][1]["text"]


def test_telegram_markdown_escapes_legacy_markdown_and_caps_length():
    text = telegram_markdown("a_b", "x" * 5000)
    assert text.startswith("*a\\_b*") and len(text) <= 3900


def test_reconfigure_inherits_unset_fields_and_coerces_port(monkeypatch):
    monkeypatch.setenv("SMTP_HOST", "env.mail")
    monkeypatch.setenv("SMTP_PORT", "25")
    plugin = NotifyActionPlugin()
    plugin.reconfigure({"smtp_port": "465", "smtp_host": "", "smtp_security": "ssl"})
    assert plugin._cfg["smtp_host"] == "env.mail"
    assert plugin._cfg["smtp_port"] == 465 and plugin._cfg["smtp_security"] == "ssl"
