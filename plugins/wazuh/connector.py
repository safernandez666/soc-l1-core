"""Wazuh connector: HMAC-verified webhook receiver + alert normalizer.

Ported from the source fork's ``ingestion/wazuh_webhook.py``. Receives raw
Wazuh alert payloads via ``POST /webhook/wazuh``, verifies the optional HMAC
signature, normalizes the payload to a plain ``dict`` (this repo has no
shared ``Alert`` model yet -- see ``plugins/base.py``'s deviation note), and
publishes the result to the ``alerts.raw`` queue via ``app.state.broker``.

**Review Focus item 2 (binding):** a webhook carrying an invalid or missing
HMAC signature must be rejected with HTTP 401 and must never reach the
broker/publish step. The signature check below runs before anything else in
the handler and raises before ``_normalize_alert`` or ``broker.publish`` are
ever called.

Deviations from the source fork (see task-3-report.md for the full list):
- No ``Alert``/``AlertStatus``/``Priority`` pydantic models (none exist yet
  in ``core``) -- ``_normalize_alert`` returns a plain ``dict`` with the same
  field names the fork's ``Alert`` model carried.
- No alert-suppression lookup (depended on the fork's Postgres-backed
  ``shared.suppression`` module and a company-specific runtime config key);
  out of this task's scope per the brief's Produces section, which only
  calls for HMAC verification + normalize + publish.
- Startup reads its broker URL and webhook secret from plain environment
  variables (``RABBITMQ_URL``, ``WAZUH_WEBHOOK_SECRET``) instead of a
  pydantic-settings ``Settings`` object, since no such class exists in
  ``core`` yet.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import uuid
from contextlib import asynccontextmanager
from datetime import datetime
from typing import Any, AsyncIterator, Dict, List, Optional

import structlog
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse

from core.constants import QUEUE_ALERTS_RAW
from core.message_broker import BrokerClient
from core.mitre_ids import normalize_technique_ids

logger = structlog.get_logger()


@asynccontextmanager
async def _lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Connect the message broker and load the webhook secret on startup.

    The ``/webhook/wazuh`` handler publishes to RabbitMQ via
    ``app.state.broker``; without this wiring the endpoint cannot ingest.
    """
    broker = BrokerClient(os.environ.get("RABBITMQ_URL", "amqp://guest:guest@localhost/"))
    await broker.connect()
    app.state.broker = broker
    app.state.webhook_secret = os.environ.get("WAZUH_WEBHOOK_SECRET", "")

    logger.info(
        "wazuh_connector_startup",
        signature="required" if app.state.webhook_secret else "disabled",
    )
    try:
        yield
    finally:
        broker = getattr(app.state, "broker", None)
        if broker is not None:
            await broker.close()
        logger.info("wazuh_connector_shutdown")


app = FastAPI(
    title="Wazuh Ingestion",
    description="Webhook receiver for Wazuh security alerts",
    version="0.1.0",
    lifespan=_lifespan,
)


@app.post("/webhook/wazuh", status_code=202)
async def receive_wazuh_alert(
    request: Request,
    x_wazuh_signature: Optional[str] = Header(None),
) -> JSONResponse:
    """Receive and process a Wazuh alert webhook.

    Verifies the HMAC signature (when a secret is configured), normalizes
    the payload, and publishes it to the ``alerts.raw`` queue.

    Raises:
        HTTPException: 401 on a missing/invalid signature, 400 on invalid
            JSON, 422 if normalization fails, 503 if the broker publish
            fails.
    """
    body = await request.body()

    # HMAC signature validation -- Review Focus item 2. When a secret is
    # configured the signature is REQUIRED: an attacker cannot bypass
    # verification simply by omitting the header. This check happens before
    # any JSON parsing, normalization, or publish -- an invalid signature
    # never reaches the broker.
    webhook_secret = getattr(request.app.state, "webhook_secret", None)
    if webhook_secret:
        if not x_wazuh_signature:
            logger.warning("missing_wazuh_signature")
            raise HTTPException(status_code=401, detail="Missing signature")
        expected = hmac.new(webhook_secret.encode(), body, hashlib.sha256).hexdigest()
        # Compare on bytes: a non-ASCII signature header would make the str
        # comparison raise TypeError (a 500 instead of a clean 401).
        if not secrets.compare_digest(expected.encode(), x_wazuh_signature.encode("utf-8", "ignore")):
            logger.warning("invalid_wazuh_signature")
            raise HTTPException(status_code=401, detail="Invalid signature")

    try:
        payload: Dict[str, Any] = json.loads(body)
    except json.JSONDecodeError as exc:
        logger.error("invalid_json_payload", error=str(exc))
        raise HTTPException(status_code=400, detail="Invalid JSON payload") from exc

    try:
        alert = _normalize_alert(payload)
    except Exception as exc:  # noqa: BLE001
        logger.error("alert_normalization_failed", error=str(exc))
        raise HTTPException(status_code=422, detail=f"Alert normalization failed: {exc}") from exc

    try:
        broker: BrokerClient = request.app.state.broker
        await broker.publish(
            QUEUE_ALERTS_RAW,
            alert,
            priority=min(alert["rule_level"], 10),
        )
    except Exception as exc:  # noqa: BLE001
        logger.error("alert_publish_failed", alert_id=alert["id"], error=str(exc))
        raise HTTPException(status_code=503, detail="Message broker unavailable") from exc

    logger.info(
        "alert_ingested",
        alert_id=alert["id"],
        rule_id=alert["rule_id"],
        level=alert["rule_level"],
        source_ip=alert["source_ip"],
    )
    return JSONResponse(content={"status": "received", "alert_id": alert["id"]}, status_code=202)


@app.get("/health")
async def health_check(request: Request) -> Dict[str, str]:
    """Health check endpoint for the ingestion service."""
    broker_status = "ok"
    try:
        broker: BrokerClient = request.app.state.broker
        if broker.connection is None or broker.connection.is_closed:
            broker_status = "disconnected"
    except Exception:  # noqa: BLE001
        broker_status = "error"

    return {
        "service": "wazuh-connector",
        "status": "ok" if broker_status == "ok" else "degraded",
        "broker": broker_status,
    }


# ---------------------------------------------------------------------------
# Normalization (ported from ingestion/wazuh_webhook.py's _normalize_alert
# and its helpers)
# ---------------------------------------------------------------------------


def _normalize_alert(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Normalize a raw Wazuh alert payload to a plain ``dict``.

    Field names mirror the source fork's ``Alert`` model (``id``,
    ``timestamp``, ``agent_id``, ``agent_name``, ``rule_id``,
    ``rule_description``, ``rule_level``, ``source_ip``, ``destination_ip``,
    ``user``, ``actor``, ``full_log``, ``decoder``, ``location``,
    ``mitre_techniques``, ``original_payload``, ``status``, ``priority``) so
    a future shared ``Alert`` model can adopt this dict's shape directly.
    """
    agent_data = payload.get("agent", {}) if isinstance(payload.get("agent"), dict) else {}
    rule_data = payload.get("rule", {}) if isinstance(payload.get("rule"), dict) else {}
    decoder_data = payload.get("decoder", {})

    decoder_name: Optional[str] = None
    if isinstance(decoder_data, dict):
        decoder_name = decoder_data.get("name")
    elif isinstance(decoder_data, str):
        decoder_name = decoder_data

    timestamp = _azure_event_time(payload) or _fallback_event_time(payload)

    return {
        "id": str(uuid.uuid4()),
        "timestamp": timestamp.isoformat() if timestamp else None,
        "agent_id": _safe_str(agent_data.get("id"), "unknown"),
        "agent_name": _safe_str(agent_data.get("name"), "unknown"),
        "rule_id": _safe_str(rule_data.get("id"), "0"),
        "rule_description": rule_data.get("description", ""),
        "rule_level": _safe_int(rule_data.get("level"), 3),
        "source_ip": _extract_source_ip(payload),
        "destination_ip": _extract_dest_ip(payload),
        "user": _extract_user(payload),
        "actor": _extract_actor(payload),
        "full_log": payload.get("full_log", "") or _win_message(payload),
        "decoder": decoder_name,
        "location": payload.get("location", ""),
        "mitre_techniques": _extract_mitre(payload),
        "original_payload": payload,
        "status": "new",
        "priority": "medium",
    }


def _safe_str(value: Any, default: str = "") -> str:
    if value is None:
        return default
    return str(value)


def _safe_int(value: Any, default: int = 0) -> int:
    if value is None:
        return default
    try:
        return int(value)
    except (ValueError, TypeError):
        return default


def _win_sections(payload: Dict[str, Any]) -> tuple[Dict[str, Any], Dict[str, Any]]:
    """Return the Windows EventChannel ``eventdata`` and ``system`` dicts.

    Wazuh's ``windows_eventchannel`` decoder nests all fields under
    ``data.win`` instead of the flat ``data.<field>`` layout used by syslog
    and SSH decoders. Returns ``({}, {})`` when the payload is not a Windows
    event.
    """
    data = payload.get("data", {})
    if not isinstance(data, dict):
        return {}, {}
    win = data.get("win", {})
    if not isinstance(win, dict):
        return {}, {}
    eventdata = win.get("eventdata", {})
    system = win.get("system", {})
    return (
        eventdata if isinstance(eventdata, dict) else {},
        system if isinstance(system, dict) else {},
    )


def _win_message(payload: Dict[str, Any]) -> str:
    """Rendered Windows event text, for alerts whose ``full_log`` comes empty.

    The ``windows_eventchannel`` decoder does NOT fill ``full_log``: the
    readable event text lives in ``data.win.system.message``. The value
    arrives wrapped in literal double quotes, which are stripped.
    """
    _, system = _win_sections(payload)
    message = system.get("message")
    if not message:
        return ""
    return str(message).strip().strip('"')


def _azure_section(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Return the azure (Entra ID) audit event dict from a Wazuh alert.

    Wazuh's ``json`` decoder can expose the azure-logs wodle event either
    nested under ``data.azure`` or flat under ``data`` itself (tagged with
    ``data.azure_aad_tag`` / ``data.activityDisplayName``); both layouts are
    supported.
    """
    data = payload.get("data", {})
    if not isinstance(data, dict):
        return {}
    azure = data.get("azure")
    if isinstance(azure, dict) and azure:
        return azure
    if data.get("azure_aad_tag") or data.get("activityDisplayName"):
        return data
    return {}


def _azure_event_time(payload: Dict[str, Any]) -> Optional[datetime]:
    """Parse ``data.azure.activityDateTime`` (ISO 8601) for azure alerts."""
    raw = _azure_section(payload).get("activityDateTime")
    if not raw:
        return None
    try:
        return datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
    except ValueError:
        return None


def _fallback_event_time(payload: Dict[str, Any]) -> Optional[datetime]:
    """Best-effort event time from the alert's own ``timestamp`` field."""
    raw = payload.get("timestamp")
    if not raw:
        return None
    try:
        return datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
    except ValueError:
        return None


def _extract_source_ip(payload: Dict[str, Any]) -> Optional[str]:
    """Extract the source IP from a Wazuh alert payload."""
    data = payload.get("data", {})
    if isinstance(data, dict):
        for key in ("srcip", "src_ip", "source_ip", "client_ip", "remote_addr", "remip"):
            ip = data.get(key)
            if ip:
                return str(ip)

    eventdata, _ = _win_sections(payload)
    for key in ("ipAddress", "sourceAddress", "clientAddress", "workstationName"):
        ip = eventdata.get(key)
        if ip and str(ip) != "-":
            return str(ip)

    azure = _azure_section(payload)
    ip = azure.get("ipAddress")
    if not ip:
        initiated_by = azure.get("initiatedBy", {})
        if isinstance(initiated_by, dict):
            initiator = initiated_by.get("user", {})
            if isinstance(initiator, dict):
                ip = initiator.get("ipAddress")
    if ip:
        return str(ip)

    predecoder = payload.get("predecoder", {})
    if isinstance(predecoder, dict):
        hostname = predecoder.get("hostname")
        if hostname:
            return str(hostname)

    parameters = payload.get("parameters", {})
    if isinstance(parameters, dict):
        for key in ("srcip", "client_ip", "source_ip"):
            ip = parameters.get(key)
            if ip:
                return str(ip)

    return None


def _extract_dest_ip(payload: Dict[str, Any]) -> Optional[str]:
    """Extract the destination IP from a Wazuh alert payload."""
    data = payload.get("data", {})
    if isinstance(data, dict):
        for key in ("dstip", "dst_ip", "destination_ip", "dest_ip"):
            ip = data.get(key)
            if ip:
                return str(ip)

    _, system = _win_sections(payload)
    computer = system.get("computer")
    if computer:
        return str(computer)

    return None


def _extract_user(payload: Dict[str, Any]) -> Optional[str]:
    """Extract the username / user identity from a Wazuh alert payload."""
    data = payload.get("data", {})
    if isinstance(data, dict):
        for key in ("dstuser", "dst_user", "user", "username", "account", "srcuser"):
            user = data.get(key)
            if user:
                return str(user)

    eventdata, _ = _win_sections(payload)
    for key in ("targetUserName", "samAccountName", "subjectUserName", "user"):
        user = eventdata.get(key)
        if user and str(user) != "-":
            return str(user)

    azure = _azure_section(payload)
    user = None
    targets = azure.get("targetResources", [])
    if isinstance(targets, list) and targets and isinstance(targets[0], dict):
        user = targets[0].get("userPrincipalName")
    if not user:
        initiated_by = azure.get("initiatedBy", {})
        if isinstance(initiated_by, dict):
            initiator = initiated_by.get("user", {})
            if isinstance(initiator, dict):
                user = initiator.get("userPrincipalName")
    if not user:
        user = azure.get("userPrincipalName")
    if user:
        return str(user)

    parameters = payload.get("parameters", {})
    if isinstance(parameters, dict):
        user = parameters.get("username") or parameters.get("user")
        if user:
            return str(user)

    return None


def _extract_actor(payload: Dict[str, Any]) -> Optional[str]:
    """Extract WHO performed the action (Azure/Entra ID audit: initiatedBy).

    The affected account is ``user`` (targetResources); the actor is who did
    it -- an admin UPN or a service principal / app. In Windows EventChannel
    the equivalent is ``subjectUserName``, only reported when it differs
    from the affected account (otherwise most logons would report the same
    account twice, suggesting an actor/target split that doesn't exist).
    """
    azure = _azure_section(payload)
    initiated_by = azure.get("initiatedBy", {})
    if isinstance(initiated_by, dict):
        user = initiated_by.get("user")
        if isinstance(user, dict):
            upn = user.get("userPrincipalName")
            if upn and str(upn).lower() != "null":
                return str(upn)
        app = initiated_by.get("app")
        if isinstance(app, dict):
            name = app.get("displayName")
            if name and str(name).lower() != "null":
                return str(name)

    eventdata, _ = _win_sections(payload)
    subject = eventdata.get("subjectUserName")
    if subject and str(subject) != "-":
        subject = str(subject)
        if subject != (_extract_user(payload) or ""):
            domain = eventdata.get("subjectDomainName")
            if domain and str(domain) != "-":
                return f"{domain}\\{subject}"
            return subject
    return None


def _extract_mitre(payload: Dict[str, Any]) -> List[str]:
    """Extract MITRE ATT&CK technique IDs from a Wazuh alert payload.

    Wazuh's ``rule.mitre`` carries parallel lists -- ``id`` (T1565.001),
    ``tactic`` ("Impact") and ``technique`` ("Stored Data Manipulation").
    Only the ids are techniques: an earlier version flattened all three and
    the dashboard counted "Impact" as a technique 500 times.
    """
    rule = payload.get("rule", {})
    if not isinstance(rule, dict):
        return []

    mitre = rule.get("mitre", {})
    if not isinstance(mitre, dict):
        return []

    candidates: List[str] = []
    ids = mitre.get("id")
    if isinstance(ids, str):
        candidates.append(ids)
    elif isinstance(ids, list):
        for item in ids:
            if isinstance(item, str):
                candidates.append(item)
            elif isinstance(item, dict) and item.get("id"):
                candidates.append(str(item["id"]))
    # Some integrations ship ``technique`` as objects with their own id.
    for item in mitre.get("technique") or []:
        if isinstance(item, dict) and item.get("id"):
            candidates.append(str(item["id"]))

    return normalize_technique_ids(candidates)


class WazuhConnector:
    """Adapts webhook normalization to the ``ConnectorPlugin`` shape.

    The actual HTTP ingestion happens in the ``app`` FastAPI instance above
    (which runs ``_normalize_alert`` itself); this wrapper exists so
    ``plugins/wazuh/__init__.py`` can expose a module-level ``connector``
    object with an ``async def ingest(self, raw: dict) -> Alert`` method,
    matching ``plugins.base.ConnectorPlugin`` structurally, for any caller
    that wants to normalize a payload directly without going through HTTP.
    """

    async def ingest(self, raw: dict) -> dict:
        return _normalize_alert(raw)


connector = WazuhConnector()
