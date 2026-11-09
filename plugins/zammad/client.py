"""Zammad ticketing client -- opens a ticket for an incident via the Zammad
REST API. The ``create_ticket`` action the narrator planner already emits has
no provider until this plugin is enabled; this fills that gap.

Configurable per client (base URL, API token, group, customer), so it points
at whatever Zammad the client runs -- no vendor code beyond the documented
REST shape. Synchronous (``httpx.Client``); the action calls it from a worker
thread (``asyncio.to_thread``), like ``plugins/entra`` and ``plugins/edr``.
"""

from __future__ import annotations

import httpx
from pydantic import BaseModel, ConfigDict, Field

_PRIORITY_LABEL = {"critical": "CRÍTICA", "high": "ALTA", "medium": "MEDIA", "low": "BAJA"}
_ACTION_LABEL = {
    "block_ip": "Bloquear IP", "isolate_host": "Aislar equipo", "disable_user": "Deshabilitar usuario",
    "reset_password": "Forzar cambio de contraseña", "quarantine_file": "Cuarentena de archivo",
    "notify": "Notificar", "create_ticket": "Crear ticket", "escalate": "Escalar",
}


class ZammadConfig(BaseModel):
    """Connection settings for a Zammad instance."""

    model_config = ConfigDict(extra="forbid")

    base_url: str = Field(default="")
    api_token: str = Field(default="")
    group: str = Field(default="Users")
    customer: str = Field(default="")
    timeout: int = Field(default=15)


def configured(cfg: ZammadConfig) -> bool:
    return bool(cfg.base_url and cfg.api_token)


def _priority_label(priority: object) -> str:
    return _PRIORITY_LABEL.get(str(priority or "").lower(), str(priority or "—"))


def build_ticket(incident: dict) -> tuple[str, str]:
    """A ``(title, body)`` for *incident* (the executor's bounded context).
    Deterministic plain text -- the SOC's own summary, not the LLM re-run."""
    inc = incident or {}
    iid = inc.get("id") or "incidente"
    title = f"[SOC L1] {_priority_label(inc.get('priority'))}: {inc.get('title') or iid} ({iid})"
    actions = inc.get("actions") or []
    plan = "\n".join(
        f"- {_ACTION_LABEL.get(a.get('action_type'), a.get('action_type'))}"
        + (f" → {a.get('target')}" if a.get("target") else "")
        for a in actions
    ) or "Sin plan de respuesta."
    mitre = ", ".join(inc.get("mitre_techniques") or []) or "—"
    risk = inc.get("risk_score")
    body = (
        f"Incidente {iid} — prioridad {_priority_label(inc.get('priority'))} ({inc.get('category') or '—'}).\n"
        f"Origen: {inc.get('source_ip') or '—'} · Usuario: {inc.get('user') or '—'} · "
        f"Equipo: {inc.get('agent_name') or '—'} · Regla: {inc.get('rule_id') or '—'}\n"
        f"Riesgo: {risk if risk is not None else '—'}/100 · MITRE: {mitre}\n\n"
        f"{inc.get('narrative') or 'Sin narrativa.'}\n\n"
        f"Plan de respuesta:\n{plan}\n"
    )
    return title, body


def create_ticket(cfg: ZammadConfig, incident: dict) -> dict:
    """Create a Zammad ticket for *incident*. Never raises -- a transport error
    or a non-2xx comes back as ``{ok: False, message}``. ``{ok, ticket_number,
    ticket_id, message}`` on success."""
    if not configured(cfg):
        return {"ok": False, "message": "Zammad sin configurar (faltan base_url o api_token)"}
    title, body = build_ticket(incident)
    payload: dict = {
        "title": title,
        "group": cfg.group or "Users",
        "article": {"subject": title, "body": body, "type": "note", "internal": False, "content_type": "text/plain"},
    }
    if cfg.customer:
        payload["customer"] = cfg.customer
    url = f"{cfg.base_url.rstrip('/')}/api/v1/tickets"
    try:
        with httpx.Client(timeout=cfg.timeout) as client:
            resp = client.post(
                url,
                headers={"Authorization": f"Token token={cfg.api_token}", "Content-Type": "application/json"},
                json=payload,
            )
    except Exception as exc:  # noqa: BLE001 -- transport/timeout -> clean failure
        return {"ok": False, "message": f"no se pudo contactar a Zammad: {exc.__class__.__name__}: {exc}"}
    if resp.status_code in (200, 201):
        data = {}
        try:
            data = resp.json()
        except Exception:  # noqa: BLE001
            pass
        return {"ok": True, "ticket_number": data.get("number"), "ticket_id": data.get("id"), "message": None}
    return {"ok": False, "message": f"Zammad rechazó el ticket (HTTP {resp.status_code})"}


def probe(cfg: ZammadConfig) -> str:
    """A read-only auth check (``GET /api/v1/users/me``) for the marketplace's
    "Probar" -- confirms the token without creating a ticket. Returns the
    token user's login/email."""
    url = f"{cfg.base_url.rstrip('/')}/api/v1/users/me"
    with httpx.Client(timeout=cfg.timeout) as client:
        resp = client.get(url, headers={"Authorization": f"Token token={cfg.api_token}"})
        resp.raise_for_status()
        data = resp.json()
    return str(data.get("login") or data.get("email") or "ok")
