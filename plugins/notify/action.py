"""Notifications action plugin -- ``notify`` / ``escalate`` over email,
Telegram, Slack and Microsoft Teams.

Ported from the Grupo Albanesi deployment's ``NotifyHandler`` (email +
Telegram, message bodies hardcoded in Python) onto this product's plugin
contract, with two changes: Slack/Teams via incoming webhooks, and the
message texts as editable templates (``plugin.yaml``'s ``template_*``
fields, the single source of their defaults -- read back from the
manifest here so the marketplace form and the plugin can never disagree).

One event is chosen per dispatch and its template rendered once:

* ``escalation`` -- the action type is ``escalate``;
* ``approval``   -- the incident has actions waiting for a human;
* ``incident``   -- otherwise.

The rendered subject/body then goes to every CONFIGURED channel, each
wrapping it in its own format (HTML layout, Markdown, Block Kit, Adaptive
Card). Channels are independent: one failing never blocks another, and
the result names what was delivered and what failed.

Notifications are informational: they are sent even when the executor
runs in dry run (shadow mode is precisely when the SOC wants to see what
the platform WOULD do), with a notice in the message that containment
actions were not executed. With no channel configured the action FAILS --
"nobody was notified" must never read as success.
"""

from __future__ import annotations

import asyncio
import html
import os
import re
import smtplib
from email.message import EmailMessage
from pathlib import Path
from typing import Any, Optional

import httpx
import structlog
import yaml

from plugins.base import pick_config

logger = structlog.get_logger()

_MANIFEST = Path(__file__).resolve().parent / "plugin.yaml"
_EVENTS = ("incident", "approval", "escalation")
_PRIORITY_LABEL = {"critical": "CRÍTICA", "high": "ALTA", "medium": "MEDIA", "low": "BAJA"}
_ACTION_LABEL = {
    "block_ip": "Bloquear IP",
    "isolate_host": "Aislar equipo",
    "disable_user": "Deshabilitar usuario",
    "reset_password": "Forzar cambio de contraseña",
    "quarantine_file": "Poner archivo en cuarentena",
    "notify": "Notificar",
    "create_ticket": "Crear ticket",
    "escalate": "Escalar",
}
_DRY_RUN_NOTICE = "MODO SIMULACIÓN: las acciones de contención no se ejecutan, solo se registran."
_PLACEHOLDER = re.compile(r"\{([a-z_]+)\}")

#: Every placeholder a template may use -- documented for the marketplace UI.
PLACEHOLDERS = (
    "incident_id", "title", "priority", "priority_label", "category", "status",
    "risk_score", "narrative", "source_ip", "user", "actor", "agent_name", "rule_id",
    "mitre", "actions", "pending_count", "panel_url", "incident_url", "created_at",
)


def _manifest_defaults() -> dict:
    with _MANIFEST.open("rb") as fh:
        props = yaml.safe_load(fh)["config_schema"]["properties"]
    return {name: spec.get("default") for name, spec in props.items()}


def render(template: str, values: dict) -> str:
    """``{placeholder}`` substitution that leaves unknown names (and any
    other brace) untouched -- a narrative containing ``{`` must not break
    rendering, and a typo in a template shows up as the literal name."""
    return _PLACEHOLDER.sub(lambda m: str(values.get(m.group(1), m.group(0))), template or "")


def _split_recipients(raw: str) -> list[str]:
    return [part.strip() for part in re.split(r"[,;\s]+", raw or "") if part.strip()]


def incident_values(incident: dict | None, panel_url: str) -> dict:
    """Template values from the executor's incident context."""
    src = incident or {}
    incident_id = src.get("id") or "—"
    priority = str(src.get("priority") or "").lower()
    actions = src.get("actions") or []
    lines = []
    for a in actions:
        label = _ACTION_LABEL.get(str(a.get("action_type")), str(a.get("action_type") or "acción"))
        gate = "automática" if a.get("automated") and not a.get("approval_required") else "requiere aprobación"
        lines.append(f"- {label} → {a.get('target') or '—'} ({gate})")
    base = (panel_url or "").rstrip("/")
    incident_url = f"{base}/static/incidents.html?incident={incident_id}" if base else "(configurá panel_url)"
    mitre = ", ".join(src.get("mitre_techniques") or []) or "—"
    return {
        "incident_id": incident_id,
        "title": src.get("title") or "(sin título)",
        "priority": priority or "—",
        "priority_label": _PRIORITY_LABEL.get(priority, priority.upper() or "—"),
        "category": src.get("category") or "—",
        "status": src.get("status") or "—",
        "risk_score": src.get("risk_score") if src.get("risk_score") is not None else "—",
        "narrative": src.get("narrative") or "Sin narrativa todavía.",
        "source_ip": src.get("source_ip") or src.get("actor") or "—",
        "user": src.get("user") or "—",
        "actor": src.get("actor") or "—",
        "agent_name": src.get("agent_name") or "—",
        "rule_id": src.get("rule_id") or "—",
        "mitre": mitre,
        "actions": "\n".join(lines) if lines else "- (sin acciones planificadas)",
        "pending_count": int(src.get("pending_approval") or 0),
        "panel_url": base or "",
        "incident_url": incident_url,
        "created_at": src.get("created_at") or "—",
    }


def choose_event(action_type: str, incident: dict | None) -> str:
    if action_type == "escalate":
        return "escalation"
    if int((incident or {}).get("pending_approval") or 0) > 0:
        return "approval"
    return "incident"


# ---------------------------------------------------------------------------
# Channel renderers
# ---------------------------------------------------------------------------


#: Severity -> (top-bar colour, pill background, pill text). Critical shouts in
#: red; the SOC L1 brand purple is the default/fallback.
_SEVERITY_STYLE = {
    "critical": ("#d92d20", "#fdecec", "#d92d20"),
    "high": ("#e8730c", "#ffedd5", "#9a3412"),
    "medium": ("#e0a800", "#fff6e0", "#8a6300"),
    "low": ("#1f9d57", "#e6f6ec", "#1f7a42"),
}


def email_html(subject: str, body: str, values: dict) -> str:
    """Branded, table-based, inline-styled HTML (mail clients strip <style>).
    SOC L1 identity: brand purple #6246ea, a severity-coloured top bar that reads
    before a word is, and a detail "ficha". The client logo/name sits beside the
    SOC L1 mark when ``brand_logo_url``/``org_name`` are configured."""
    e = html.escape
    priority = str(values.get("priority", "")).lower()
    bar, pill_bg, pill_fg = _SEVERITY_STYLE.get(priority, ("#6246ea", "#eceaf6", "#6246ea"))

    # Client brand (right of the header): image if a URL is set, else the name.
    logo_url = str(values.get("brand_logo_url") or "")
    org = str(values.get("org_name") or "")
    if logo_url.startswith("http"):
        client = f'<img src="{e(logo_url)}" alt="{e(org) or "Cliente"}" height="28" style="display:block;max-height:32px;border:0;">'
    elif org:
        client = f'<span style="font-size:13px;font-weight:600;color:#4a4b57;">{e(org)}</span>'
    else:
        client = ""

    paragraphs = "".join(
        f'<p style="margin:0 0 12px;font-size:14px;line-height:1.6;color:#4a4b57;">{e(p).replace(chr(10), "<br>")}</p>'
        for p in body.strip().split("\n\n")
    )

    def _has(v) -> bool:
        return v not in (None, "", "—")

    def _row(label: str, value, strong: bool = False, color: str = "#2b2c34") -> str:
        weight = "font-weight:600;" if strong else ""
        return (f'<tr><td style="padding:6px 0;border-bottom:1px solid #f1f0f7;width:40%;color:#8a8aa0;font-size:13px;">{e(label)}</td>'
                f'<td style="padding:6px 0;border-bottom:1px solid #f1f0f7;color:{color};font-size:13px;{weight}">{e(str(value))}</td></tr>')

    rows = ""
    if _has(values.get("incident_id")):
        rows += _row("Incidente", values["incident_id"], strong=True)
    if _has(values.get("source_ip")):
        rows += _row("Origen", values["source_ip"])
    if _has(values.get("agent_name")):
        rows += _row("Host / agente", values["agent_name"])
    if _has(values.get("rule_id")):
        rows += _row("Regla Wazuh", values["rule_id"])
    if _has(values.get("mitre")):
        rows += _row("MITRE ATT&CK", values["mitre"])
    if _has(values.get("risk_score")):
        rows += _row("Riesgo", f'{values["risk_score"]} / 100', strong=True,
                     color=(pill_fg if priority in ("critical", "high") else "#2b2c34"))
    detail = (f'<tr><td style="padding:4px 24px 0;"><div style="font-size:11px;text-transform:uppercase;letter-spacing:.5px;'
              f'color:#8a8aa0;font-weight:700;margin-bottom:4px;">Detalle del incidente</div>'
              f'<table role="presentation" width="100%" cellspacing="0" cellpadding="0">{rows}</table></td></tr>') if rows else ""

    link = str(values.get("incident_url", ""))
    button = (
        f'<a href="{e(link)}" style="display:inline-block;padding:12px 22px;border-radius:10px;'
        f'background:#6246ea;color:#fffffe;font-weight:700;text-decoration:none;font-size:14px;">Ver incidente en el panel</a>'
        if link.startswith("http") else ""
    )

    return f"""<!DOCTYPE html><html><body style="margin:0;padding:0;background:#f1f0f7;font-family:'Segoe UI',Arial,Helvetica,sans-serif;">
<table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="background:#f1f0f7;"><tr><td align="center" style="padding:24px 12px;">
<table role="presentation" width="640" cellspacing="0" cellpadding="0" style="max-width:640px;background:#ffffff;border-radius:16px;overflow:hidden;border:1px solid #e8e7f2;">
<tr><td style="height:6px;background:{bar};font-size:0;line-height:0;">&nbsp;</td></tr>
<tr><td style="padding:16px 24px;border-bottom:1px solid #f1f0f7;">
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0"><tr>
    <td align="left" valign="middle">
      <table role="presentation" cellspacing="0" cellpadding="0"><tr>
        <td align="center" valign="middle" width="30" height="30" style="width:30px;height:30px;background:#6246ea;border-radius:8px;color:#ffffff;font-size:15px;font-weight:700;">◆</td>
        <td valign="middle" style="padding-left:9px;">
          <span style="display:block;font-size:15px;font-weight:700;color:#2b2c34;line-height:1.1;">SOC L1</span>
          <span style="display:block;font-size:11px;color:#6246ea;font-weight:600;">Centro de Operaciones</span>
        </td>
      </tr></table>
    </td>
    <td align="right" valign="middle">{client}</td>
  </tr></table>
</td></tr>
<tr><td style="padding:24px 24px 4px;">
  <span style="display:inline-block;padding:4px 12px;border-radius:999px;font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:.4px;background:{pill_bg};color:{pill_fg};">● {e(str(values.get("priority_label", "") or "Aviso"))}</span>
  <h1 style="margin:14px 0 6px;font-size:21px;line-height:1.25;color:#2b2c34;">{e(subject)}</h1>
</td></tr>
<tr><td style="padding:8px 24px 0;">{paragraphs}</td></tr>
{detail}
<tr><td style="padding:20px 24px 8px;">{button}</td></tr>
<tr><td style="padding:18px 24px;background:#f6f5fc;border-top:1px solid #f1f0f7;font-size:12px;line-height:1.6;color:#a7a7bd;">
  SOC L1 Core · Centro de Operaciones de Seguridad · Aviso automático, generado a partir de los datos del incidente. Si no esperabas este mensaje, avisanos.
</td></tr>
</table></td></tr></table></body></html>"""


def telegram_markdown(subject: str, body: str) -> str:
    def esc(text: str) -> str:
        for ch in ("_", "*", "`", "["):
            text = text.replace(ch, f"\\{ch}")
        return text
    return f"*{esc(subject)}*\n\n{esc(body)}"[:3900]


def slack_payload(subject: str, body: str, values: dict) -> dict:
    blocks: list[dict] = [
        {"type": "header", "text": {"type": "plain_text", "text": subject[:150]}},
        {"type": "section", "text": {"type": "mrkdwn", "text": body[:2900]}},
    ]
    link = values.get("incident_url", "")
    if link.startswith("http"):
        blocks.append({"type": "actions", "elements": [
            {"type": "button", "text": {"type": "plain_text", "text": "Ver incidente"}, "url": link}
        ]})
    return {"text": subject, "blocks": blocks}


def teams_payload(subject: str, body: str, values: dict) -> dict:
    card_body: list[dict] = [
        {"type": "TextBlock", "text": subject, "weight": "Bolder", "size": "Medium", "wrap": True},
        {"type": "TextBlock", "text": body, "wrap": True},
    ]
    actions: list[dict] = []
    link = values.get("incident_url", "")
    if link.startswith("http"):
        actions.append({"type": "Action.OpenUrl", "title": "Ver incidente", "url": link})
    return {
        "type": "message",
        "attachments": [{
            "contentType": "application/vnd.microsoft.card.adaptive",
            "content": {
                "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                "type": "AdaptiveCard",
                "version": "1.4",
                "body": card_body,
                "actions": actions,
            },
        }],
    }


# ---------------------------------------------------------------------------
# Plugin
# ---------------------------------------------------------------------------


class NotifyActionPlugin:
    """Adapts the four channels to the ``ActionPlugin`` shape."""

    def __init__(self, cfg: Optional[dict] = None, transport: Optional[httpx.AsyncBaseTransport] = None) -> None:
        defaults = _manifest_defaults()
        env = os.environ.get
        base = {
            "panel_url": env("API_PUBLIC_URL", ""),
            "org_name": env("NOTIFY_ORG_NAME", ""),
            "brand_logo_url": env("NOTIFY_BRAND_LOGO_URL", ""),
            "smtp_host": env("SMTP_HOST", ""),
            "smtp_port": int(env("SMTP_PORT", "587") or 587),
            "smtp_security": env("SMTP_SECURITY", "starttls"),
            "smtp_user": env("SMTP_USER", ""),
            "smtp_password": env("SMTP_PASSWORD", ""),
            "smtp_from": env("SMTP_FROM", ""),
            "email_to": env("NOTIFY_EMAIL_TO", ""),
            "email_escalation_to": env("NOTIFY_ESCALATION_EMAIL_TO", ""),
            "telegram_bot_token": env("TELEGRAM_BOT_TOKEN", ""),
            "telegram_chat_id": env("TELEGRAM_CHAT_ID", ""),
            "slack_webhook_url": env("SLACK_WEBHOOK_URL", ""),
            "teams_webhook_url": env("TEAMS_WEBHOOK_URL", ""),
        }
        for event in _EVENTS:
            for part in ("subject", "body"):
                key = f"template_{event}_{part}"
                base[key] = defaults.get(key) or ""
        self._cfg = base
        if cfg:
            self.reconfigure(cfg)
        self._transport = transport  # tests only (httpx.MockTransport)
        self._smtp_factory = None  # tests only

    def reconfigure(self, cfg: dict) -> None:
        """Apply the operator's override field by field; unset keeps current."""
        for key, current in list(self._cfg.items()):
            value = pick_config(cfg, key, current)
            if key == "smtp_port":
                try:
                    value = int(value)
                except (TypeError, ValueError):
                    value = current
            self._cfg[key] = value

    # ---- channel availability ---------------------------------------------

    def channels(self, cfg: dict | None = None) -> list[str]:
        c = cfg or self._cfg
        out = []
        if c.get("smtp_host") and c.get("smtp_from") and _split_recipients(c.get("email_to", "")):
            out.append("email")
        if c.get("telegram_bot_token") and c.get("telegram_chat_id"):
            out.append("telegram")
        if c.get("slack_webhook_url"):
            out.append("slack")
        if c.get("teams_webhook_url"):
            out.append("teams")
        return out

    # ---- senders -------------------------------------------------------------

    def _send_email_sync(self, cfg: dict, to: list[str], subject: str, text: str, html_body: str) -> None:
        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = cfg["smtp_from"]
        msg["To"] = ", ".join(to)
        msg.set_content(text)
        msg.add_alternative(html_body, subtype="html")
        security = str(cfg.get("smtp_security") or "starttls").lower()
        port = int(cfg.get("smtp_port") or 587)
        factory = self._smtp_factory or (smtplib.SMTP_SSL if security == "ssl" else smtplib.SMTP)
        with factory(cfg["smtp_host"], port, timeout=15) as smtp:
            if security == "starttls":
                smtp.starttls()
            if cfg.get("smtp_user"):
                smtp.login(cfg["smtp_user"], cfg.get("smtp_password") or "")
            smtp.send_message(msg)

    async def _send_email(self, cfg: dict, event: str, subject: str, body: str, values: dict) -> str:
        to = _split_recipients(cfg.get("email_escalation_to", "")) if event == "escalation" else []
        to = to or _split_recipients(cfg.get("email_to", ""))
        branded = {**values, "org_name": cfg.get("org_name", ""), "brand_logo_url": cfg.get("brand_logo_url", "")}
        await asyncio.to_thread(self._send_email_sync, cfg, to, subject, body, email_html(subject, body, branded))
        return f"email ({len(to)} destinatario{'s' if len(to) != 1 else ''})"

    async def _post(self, url: str, payload: dict) -> httpx.Response:
        async with httpx.AsyncClient(timeout=15.0, transport=self._transport) as client:
            return await client.post(url, json=payload)

    async def _send_telegram(self, cfg: dict, subject: str, body: str) -> str:
        resp = await self._post(
            f"https://api.telegram.org/bot{cfg['telegram_bot_token']}/sendMessage",
            {"chat_id": cfg["telegram_chat_id"], "text": telegram_markdown(subject, body),
             "parse_mode": "Markdown", "disable_web_page_preview": True},
        )
        if resp.status_code != 200 or not resp.json().get("ok", False):
            raise RuntimeError(f"HTTP {resp.status_code}: {resp.text[:160]}")
        return "telegram"

    async def _send_slack(self, cfg: dict, subject: str, body: str, values: dict) -> str:
        resp = await self._post(cfg["slack_webhook_url"], slack_payload(subject, body, values))
        if resp.status_code >= 300:
            raise RuntimeError(f"HTTP {resp.status_code}: {resp.text[:160]}")
        return "slack"

    async def _send_teams(self, cfg: dict, subject: str, body: str, values: dict) -> str:
        resp = await self._post(cfg["teams_webhook_url"], teams_payload(subject, body, values))
        if resp.status_code >= 300:
            raise RuntimeError(f"HTTP {resp.status_code}: {resp.text[:160]}")
        return "teams"

    async def _deliver(self, cfg: dict, event: str, subject: str, body: str, values: dict) -> tuple[list[str], dict[str, str]]:
        senders = {
            "email": lambda: self._send_email(cfg, event, subject, body, values),
            "telegram": lambda: self._send_telegram(cfg, subject, body),
            "slack": lambda: self._send_slack(cfg, subject, body, values),
            "teams": lambda: self._send_teams(cfg, subject, body, values),
        }
        names = self.channels(cfg)
        results = await asyncio.gather(*(senders[n]() for n in names), return_exceptions=True)
        delivered: list[str] = []
        failed: dict[str, str] = {}
        for name, result in zip(names, results):
            if isinstance(result, Exception):
                failed[name] = f"{result.__class__.__name__}: {result}"
                logger.error("notify_channel_failed", channel=name, error=str(result))
            else:
                delivered.append(str(result))
        return delivered, failed

    # ---- ActionPlugin ----------------------------------------------------------

    async def execute(self, action: Any, dry_run: bool = False) -> dict:
        action_type = getattr(action, "action_type", None)
        if action_type is None and isinstance(action, dict):
            action_type = action.get("action_type")
        incident = action.get("incident") if isinstance(action, dict) else getattr(action, "incident", None)
        if action_type not in ("notify", "escalate"):
            raise ValueError(f"unsupported action_type for notify plugin: {action_type!r}")

        cfg = self._cfg
        if not self.channels(cfg):
            return {
                "status": "failed",
                "ok": False,
                "error": "no_channel_configured",
                "message": "Nadie fue notificado: no hay ningún canal configurado (correo, Telegram, Slack o Teams).",
            }

        event = choose_event(str(action_type), incident)
        values = incident_values(incident, cfg.get("panel_url", ""))
        subject = render(cfg.get(f"template_{event}_subject", ""), values).strip()
        body = render(cfg.get(f"template_{event}_body", ""), values).strip()
        if dry_run:
            body = f"{_DRY_RUN_NOTICE}\n\n{body}"

        delivered, failed = await self._deliver(cfg, event, subject, body, values)
        detail = ", ".join(delivered)
        if failed:
            detail += ("; " if detail else "") + "falló " + ", ".join(f"{k} ({v})" for k, v in failed.items())
        if delivered:
            return {
                "status": "executed",
                "ok": True,
                "event": event,
                "channels": delivered,
                "failed": failed,
                "dry_run_notice": bool(dry_run),
                "message": f"Notificación '{event}' enviada por {detail}",
            }
        return {
            "status": "failed",
            "ok": False,
            "event": event,
            "failed": failed,
            "error": "all_channels_failed",
            "message": f"Ningún canal pudo entregar la notificación: {detail}",
        }

    async def test_connection(self, cfg: dict) -> dict:
        """Marketplace probe: a real test message through every configured
        channel, reporting each one. Built from *cfg* (what the operator
        just typed), not from this instance."""
        merged = dict(self._cfg)
        probe = NotifyActionPlugin(transport=self._transport)
        probe._smtp_factory = self._smtp_factory
        probe._cfg = merged
        probe.reconfigure(cfg)
        channels = probe.channels()
        if not channels:
            return {
                "success": False,
                "tested": False,
                "detail": "Ningún canal configurado: cargá al menos SMTP (host, remitente y destinatarios), Telegram, Slack o Teams.",
            }
        sample = {
            "id": "INC-PRUEBA-0001", "title": "Mensaje de prueba de SOC L1", "priority": "low",
            "category": "suspicious_activity", "status": "open", "risk_score": 10,
            "narrative": "Este es un mensaje de prueba enviado desde el marketplace para verificar el canal.",
            "source_ip": "203.0.113.10", "user": "operador.prueba", "agent_name": "host-prueba",
            "rule_id": "0000", "mitre_techniques": [], "actions": [], "pending_approval": 0,
        }
        values = incident_values(sample, probe._cfg.get("panel_url", ""))
        subject = render(probe._cfg.get("template_incident_subject", ""), values).strip()
        body = render(probe._cfg.get("template_incident_body", ""), values).strip()
        delivered, failed = await probe._deliver(probe._cfg, "incident", subject, body, values)
        parts = [f"{d}: ok" for d in delivered] + [f"{k}: {v}" for k, v in failed.items()]
        return {"success": not failed, "tested": True, "detail": "; ".join(parts), "channels": channels}


action = NotifyActionPlugin()
