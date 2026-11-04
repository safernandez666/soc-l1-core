"""Wazuh Active Response integration.

Async client for the Wazuh manager API's ``PUT /active-response`` endpoint,
which executes response actions (block an IP, isolate a host). Ported from
the source fork's ``agents/executor/wazuh_active_response.py``.

**The rule that governs this whole module: never send a command to every
agent.** The endpoint accepts an ``agents_list`` query parameter, and when
it is omitted the API's default is *all agents*. The guard below (Review
Focus item 4, binding) makes the destination mandatory and explicit, and
rejects anything that looks like a wildcard, before any network call --
``_get_token()``/the HTTP ``PUT`` never run for an invalid target.

Deviation from the source fork (see task-3-report.md): the source's
``block_ip(self, ip, agents=None)`` returns a ``bool`` and silently refuses
(logs + returns ``False``) on an invalid target. The brief's Produces
section specifies a different, stricter public shape for this plugin:
``async def block_ip(self, ip: str, agents_list: str) -> dict`` with
``agents_list`` a *required* parameter, and the new test
(``test_block_ip_rejects_wildcard_agents_list``) expects a raised
``ValueError`` naming ``agents_list``, not a swallowed ``False``. The
destination-validation *logic* (``_is_valid_target``) is kept exactly as in
the source; only the public method's signature and failure mode changed to
match the brief.
"""

from __future__ import annotations

import base64
import os
from typing import Any, Dict, Optional

import httpx
import structlog

from plugins.base import pick_config

logger = structlog.get_logger()

# Default Wazuh script that adds an IP to the local firewall block list of
# the agent it runs on. Reads the IP from `alert.data.srcip`.
_BLOCK_COMMAND = "firewall-drop"


def _missing_parameter(name: str, action_type: Any, params: dict) -> dict:
    """A structured refusal for an action missing a required parameter."""
    logger.error(
        "action_missing_required_parameter",
        action_type=action_type,
        parameter=name,
        params=sorted(params),
    )
    return {
        "status": "failed",
        "ok": False,
        "accepted": False,
        "error": f"missing required parameter: {name}",
    }


class WazuhActiveResponse:
    """Async wrapper around the Wazuh Management API's active-response endpoint."""

    def __init__(
        self,
        api_url: str,
        username: str,
        password: str,
        verify_ssl: bool = False,
        block_agents: str = "000",
        isolate_command: str = "",
    ) -> None:
        self.api_url = api_url.rstrip("/")
        self.auth_header = base64.b64encode(f"{username}:{password}".encode()).decode()
        self.verify_ssl = verify_ssl
        # Where an IP block is applied. Defaults to the manager itself
        # (agent 000): blocking an attacker does not require touching every
        # endpoint, and targeting a specific host is a config decision, not
        # a fallback default.
        self.block_agents = block_agents
        # Host isolation has no native Wazuh script; it needs one deployed
        # on the agents. While unconfigured, the action reports as
        # unavailable instead of pretending it ran.
        self.isolate_command = isolate_command

    @property
    def isolate_supported(self) -> bool:
        return bool(self.isolate_command)

    # ------------------------------------------------------------------
    # Health / auth check
    # ------------------------------------------------------------------

    async def check_auth(self) -> bool:
        """Lightweight auth probe for a "test connection" UI action.

        Gets a bearer token and does an authenticated GET of the manager
        API root (no active-response side effect). Returns ``True`` on a
        2xx response, ``False`` on bad credentials, connection errors, or
        timeouts -- never raises.
        """
        try:
            token = await self._get_token()
            async with httpx.AsyncClient(verify=self.verify_ssl) as client:
                resp = await client.get(
                    f"{self.api_url}/",
                    headers={"Authorization": f"Bearer {token}"},
                )
                return resp.status_code < 300
        except Exception as exc:  # noqa: BLE001
            logger.warning("wazuh_api_check_auth_failed", error=str(exc))
            return False

    # ------------------------------------------------------------------
    # Token management
    # ------------------------------------------------------------------

    async def _get_token(self) -> str:
        """Authenticate and return a JWT bearer token."""
        async with httpx.AsyncClient(verify=self.verify_ssl) as client:
            resp = await client.post(
                f"{self.api_url}/security/user/authenticate",
                headers={"Authorization": f"Basic {self.auth_header}"},
            )
            resp.raise_for_status()
            return resp.json()["data"]["token"]

    # ------------------------------------------------------------------
    # Dispatch
    # ------------------------------------------------------------------

    @staticmethod
    def _is_valid_target(agents: str) -> bool:
        """A destination is valid only when it names concrete agents and
        none of them is a wildcard.

        Without this, an empty or ``*`` ``agents_list`` becomes "every
        agent" on the API side -- exactly the accident this module exists
        to make impossible.
        """
        if not agents or not agents.strip():
            return False
        parts = [p.strip() for p in agents.split(",")]
        return all(p and p != "*" for p in parts)

    async def _send(
        self,
        command: str,
        agents_list: str,
        alert_data: Optional[Dict[str, Any]] = None,
    ) -> dict:
        """Send *command* to *agents_list* and return the outcome.

        Review Focus item 4 (binding): validation runs first and raises
        before ``_get_token()`` or any HTTP call -- an invalid, missing, or
        wildcard ``agents_list`` must never reach the network.
        """
        if not self._is_valid_target(agents_list):
            logger.error(
                "active_response_invalid_target",
                command=command,
                agents_list=agents_list,
                reason="agents_list must be explicit and non-wildcard, or the "
                "API sends the command to ALL agents",
            )
            raise ValueError(
                f"agents_list must be an explicit, non-wildcard destination "
                f"(got {agents_list!r}); without it the Wazuh API sends the "
                f"command to ALL agents"
            )

        try:
            token = await self._get_token()
            async with httpx.AsyncClient(verify=self.verify_ssl) as client:
                resp = await client.put(
                    f"{self.api_url}/active-response",
                    params={"agents_list": agents_list},
                    headers={"Authorization": f"Bearer {token}"},
                    json={"command": command, "alert": {"data": alert_data or {}}},
                )
                if resp.status_code != 200:
                    logger.error(
                        "active_response_rejected",
                        command=command,
                        agents_list=agents_list,
                        status=resp.status_code,
                        body=resp.text[:300],
                    )
                    return {
                        "accepted": False,
                        "command": command,
                        "agents_list": agents_list,
                        "status_code": resp.status_code,
                    }
                logger.info("active_response_sent", command=command, agents_list=agents_list)
                return {
                    "accepted": True,
                    "command": command,
                    "agents_list": agents_list,
                    "status_code": resp.status_code,
                }
        except Exception as exc:  # noqa: BLE001
            logger.error(
                "active_response_error",
                command=command,
                agents_list=agents_list,
                error=str(exc),
            )
            return {
                "accepted": False,
                "command": command,
                "agents_list": agents_list,
                "error": str(exc),
            }

    # ------------------------------------------------------------------
    # Commands
    # ------------------------------------------------------------------

    async def block_ip(self, ip: str, agents_list: str) -> dict:
        """Block *ip* with ``firewall-drop`` on *agents_list*.

        ``agents_list`` is a required, comma-separated, non-wildcard
        destination -- see ``_send``'s docstring. Never sent to all agents.
        """
        return await self._send(_BLOCK_COMMAND, agents_list, {"srcip": ip})

    async def isolate_host(self, agent_id: str) -> dict:
        """Isolate *agent_id* with the configured isolation command.

        Returns ``{"accepted": False, ...}`` without sending anything if no
        isolation command is configured: there is no native Wazuh script
        for host isolation, and reporting success without having isolated
        anything is worse than reporting the gap.
        """
        if not self.isolate_supported:
            logger.error(
                "isolate_host_not_configured",
                agent_id=agent_id,
                reason="missing isolate_command (and its script on the agents)",
            )
            return {"accepted": False, "reason": "isolate command not configured"}
        return await self._send(self.isolate_command, agent_id)


class WazuhActionPlugin:
    """Adapts ``WazuhActiveResponse`` to the ``ActionPlugin`` shape.

    ``execute`` duck-types its ``action`` argument (``action_type`` +
    ``params``) rather than importing ``core.models.ResponseAction``: the
    agents dispatch plain dicts (see ``plugins/base.py``'s ``ActionPlugin``).

    The module-level ``action`` instance at the bottom of this file is built
    from ``os.environ``, which stays the default. ``reconfigure`` (finding
    C2) lets ``agents/executor_agent.py`` push the operator's
    marketplace-stored configuration in before each dispatch, so the
    marketplace's config form has a real runtime effect instead of being
    overridden by whatever the environment held at import time.
    """

    def __init__(self, client: Optional[WazuhActiveResponse] = None) -> None:
        # Tracked on the adapter, not read back off the client:
        # WazuhActiveResponse keeps only the derived basic-auth header, so
        # these are what lets ``reconfigure`` inherit one credential while
        # an operator overrides the other.
        self._username = os.environ.get("WAZUH_API_USER", "")
        self._password = os.environ.get("WAZUH_API_PASSWORD", "")
        self._client = client or WazuhActiveResponse(
            api_url=os.environ.get("WAZUH_API_URL", ""),
            username=self._username,
            password=self._password,
            verify_ssl=os.environ.get("WAZUH_API_VERIFY_SSL", "false").lower() == "true",
            block_agents=os.environ.get("WAZUH_AR_BLOCK_AGENTS", "000"),
            isolate_command=os.environ.get("WAZUH_AR_ISOLATE_COMMAND", ""),
        )

    def reconfigure(self, cfg: dict) -> None:
        """Rebuild the manager-API client from *cfg* (see ``plugin.yaml``).

        Keys map to this plugin's ``config_schema``: ``url``, ``user``,
        ``password``, ``verify_ssl``, ``ar_block_agents``,
        ``ar_isolate_command``. A key the operator left unset keeps the
        current (environment-derived) value -- see ``pick_config``, and note
        that each credential is inherited independently, so overriding only
        the username does not blank the password.
        """
        current = self._client
        self._username = str(pick_config(cfg, "user", self._username))
        self._password = str(pick_config(cfg, "password", self._password))
        self._client = WazuhActiveResponse(
            api_url=str(pick_config(cfg, "url", current.api_url)),
            username=self._username,
            password=self._password,
            verify_ssl=bool(pick_config(cfg, "verify_ssl", current.verify_ssl)),
            block_agents=str(pick_config(cfg, "ar_block_agents", current.block_agents)),
            isolate_command=str(pick_config(cfg, "ar_isolate_command", current.isolate_command)),
        )

    async def execute(self, action: Any, dry_run: bool = False) -> dict:
        action_type = getattr(action, "action_type", None)
        if action_type is None and isinstance(action, dict):
            action_type = action.get("action_type")
        params = getattr(action, "params", None)
        if params is None and isinstance(action, dict):
            params = action.get("params")
        params = params or {}

        if dry_run:
            return {"status": "simulated", "action_type": action_type, "params": params}

        # Refuse to call the vendor with a missing destination (finding C4):
        # `block_ip(ip=None)` would send a firewall-drop command carrying no
        # srcip, and `isolate_host(agent_id=None)` would hit _send's
        # wildcard guard as a raised ValueError the executor then reports as
        # an opaque plugin crash. A clear, structured refusal is the honest
        # outcome -- and it never reaches the network.
        if action_type == "block_ip":
            ip = params.get("ip")
            if not ip:
                return _missing_parameter("ip", action_type, params)
            result = await self._client.block_ip(
                ip=ip,
                agents_list=params.get("agents_list", self._client.block_agents),
            )
        elif action_type == "isolate_host":
            agent_id = params.get("agent_id")
            if not agent_id:
                return _missing_parameter("agent_id", action_type, params)
            result = await self._client.isolate_host(agent_id=agent_id)
        else:
            raise ValueError(f"unsupported action_type for wazuh action plugin: {action_type!r}")

        return {"status": "executed" if result.get("accepted") else "failed", **result}


action = WazuhActionPlugin()
