"""Fixtures for the lab end-to-end suite (Task 8 of the soc-l1-core phase-1 plan).

Everything in this file talks to EXTERNAL services (a Wazuh webhook connector,
Redis, the soar-api) over the network. It is only ever exercised by
``tests/integration/test_lab_e2e.py``'s ``@pytest.mark.lab`` test, which is
skipped unless ``RUN_LAB_TESTS=1`` is set (see that module's docstring) -- so
under a normal ``pytest tests/`` run, none of these fixtures are invoked: the
skip happens before fixture setup.

Per the project's Task 8 scope decision (see
``.superpowers/sdd/2026-11-04-soc-l1-core-phase1/progress.md``, "Ruling
(pre-Task-8"), nothing here is ever pointed at this user's real
infrastructure -- every default below is ``localhost``/example-domain
placeholder, and the actual values used in a real run come entirely from
environment variables the OPERATOR supplies (see ``lab/.env.lab.example``),
never from a hardcoded real host/credential.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from dataclasses import dataclass
from datetime import UTC, datetime

import httpx
import pytest

from core.cache import RedisClient

# ---------------------------------------------------------------------------
# Env var accessors -- centralized here so test_lab_e2e.py and this file
# agree on exactly one set of names, documented in lab/.env.lab.example.
# ---------------------------------------------------------------------------


def _env(name: str, default: str | None = None) -> str | None:
    return os.environ.get(name, default)


@dataclass(frozen=True)
class LabAdTestUser:
    """A pre-provisioned, lab-only AD test account.

    This suite never creates or deletes this account -- it must already
    exist in the lab domain (``lab/.env.lab.example`` documents this). That
    is a deliberate safety choice: an e2e test that provisions throwaway AD
    accounts on every run is a much larger blast radius than one that reuses
    a single account an operator set up once for exactly this purpose.
    """

    sam: str
    upn: str


# ---------------------------------------------------------------------------
# Wazuh side: a tiny HTTP client that signs and sends a webhook payload the
# same way the LAB's real Wazuh manager would, directly against this repo's
# own connector (plugins/wazuh/connector.py's ``POST /webhook/wazuh``) -- see
# the Task 8 dispatch note on why this is the right fidelity level without a
# live Wazuh manager actually forwarding alerts.
# ---------------------------------------------------------------------------


class LabWazuhClient:
    """Sends a synthetic Windows-RDP/logon brute-force alert to the Wazuh
    webhook connector, HMAC-signed exactly as
    ``plugins/wazuh/connector.py``'s ``receive_wazuh_alert`` verifies it
    (``hmac.new(secret, body, sha256).hexdigest()`` in the
    ``X-Wazuh-Signature`` header -- see that module's handler).
    """

    def __init__(self, connector_url: str, webhook_secret: str) -> None:
        self.connector_url = connector_url.rstrip("/")
        self.webhook_secret = webhook_secret

    def send_bruteforce_alert(
        self,
        target_user: str,
        source_ip: str = "203.0.113.50",
        timeout: float = 10.0,
    ) -> dict:
        """POST a Wazuh-shaped brute-force alert; returns the connector's
        JSON response (``{"status": "received", "alert_id": "<uuid>"}``).

        The payload shape matches what ``plugins/wazuh/connector.py``'s
        ``_normalize_alert``/``_extract_user``/``_extract_mitre`` actually
        parse: a ``windows_eventchannel``-style alert (fields nested under
        ``data.win.eventdata``/``data.win.system``) carrying rule.mitre.id =
        ["T1110"] (Brute Force -- the same technique
        ``plugins/wazuh/plugin.yaml`` declares this plugin covers).
        """
        payload = {
            "timestamp": datetime.now(UTC).isoformat(),
            "agent": {"id": "001", "name": "lab-dc01"},
            "rule": {
                "id": "60122",
                "level": 10,
                "description": "Multiple Windows Logon Failures (Possible Brute Force)",
                "mitre": {"id": ["T1110"]},
            },
            "data": {
                "win": {
                    "eventdata": {
                        "targetUserName": target_user,
                        "ipAddress": source_ip,
                    },
                    "system": {"computer": "lab-dc01.lab.example.com"},
                }
            },
            "full_log": f"Multiple failed logons for {target_user} from {source_ip}",
        }
        body = json.dumps(payload).encode()
        signature = hmac.new(self.webhook_secret.encode(), body, hashlib.sha256).hexdigest()

        resp = httpx.post(
            f"{self.connector_url}/webhook/wazuh",
            content=body,
            headers={
                "Content-Type": "application/json",
                "X-Wazuh-Signature": signature,
            },
            timeout=timeout,
        )
        resp.raise_for_status()
        return resp.json()


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def lab_wazuh_client() -> LabWazuhClient:
    return LabWazuhClient(
        connector_url=_env("LAB_WAZUH_CONNECTOR_URL", "http://localhost:8001"),
        webhook_secret=_env("WAZUH_WEBHOOK_SECRET", ""),
    )


@pytest.fixture
def lab_ad_test_user() -> LabAdTestUser:
    sam = _env("LAB_AD_TEST_USER_SAM")
    if not sam:
        pytest.skip("LAB_AD_TEST_USER_SAM is not set -- see lab/.env.lab.example")
    upn = _env("LAB_AD_TEST_USER_UPN", f"{sam}@lab.example.com")
    return LabAdTestUser(sam=sam, upn=upn)


@pytest.fixture
def lab_api_base_url() -> str:
    return _env("LAB_API_BASE_URL", "http://localhost:8000").rstrip("/")


@pytest.fixture
def lab_api_key() -> str | None:
    return _env("LAB_API_KEY") or None


@pytest.fixture
def lab_api_auth() -> tuple[str, str] | None:
    """The lab deployment's basic-auth credentials for the soar-api.

    The API requires an authenticated session on every route now (see
    ``api/main.py``'s ``require_authentication``), so a run without these
    gets 401 on the approve call. Same env var names the API itself reads --
    ``UI_AUTH_USERNAME``/``UI_AUTH_PASSWORD`` -- so a lab operator sets them
    once, in ``lab/.env.lab``, for both sides.
    """
    user = _env("UI_AUTH_USERNAME")
    password = _env("UI_AUTH_PASSWORD")
    if not user or not password:
        pytest.skip(
            "UI_AUTH_USERNAME/UI_AUTH_PASSWORD are not set -- the lab API "
            "requires an authenticated session; see lab/docker-compose.lab.yml"
        )
    return (user, password)


@pytest.fixture
async def lab_redis_client():
    """A real, connected ``core.cache.RedisClient`` against the lab's Redis.

    Used read-only by the polling helpers in ``test_lab_e2e.py`` (they read
    ``incident:*`` keys the way ``api/main.py``'s own routes do -- see
    ``RedisClient.get_json``/``.client`` in ``core/cache.py``).
    """
    client = RedisClient(_env("LAB_REDIS_URL", "redis://localhost:6379/0"))
    await client.connect()
    try:
        yield client
    finally:
        await client.close()
