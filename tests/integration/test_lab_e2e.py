"""End-to-end lab validation (Task 8 of the soc-l1-core phase-1 plan).

Drives the real, deployed pipeline from the outside: sends a Wazuh-shaped
RDP/logon brute-force webhook, waits for the real pipeline (ingest ->
triage -> enrichment -> narration) to turn it into an incident in Redis,
approves it through the real ``POST /incidents/{id}/approve`` route, and
waits for the AD ``disable_user`` action to show up executed on that
incident.

**Scope decision (binding -- see
``.superpowers/sdd/2026-11-04-soc-l1-core-phase1/progress.md``, "Ruling
(pre-Task-8"):** this test is code-only in this pass. It is NOT run against
any real infrastructure in this session, and it is marked
``@pytest.mark.lab`` + gated on the ``RUN_LAB_TESTS`` environment variable
so a plain ``pytest tests/`` (or even ``pytest tests/ -m lab``) always skips
it. Running it for real against a live lab (with your own
``lab/docker-compose.lab.yml`` stack up and a real test AD account
provisioned) is a manual follow-up, on your own schedule, with your own
credentials -- see ``lab/.env.lab.example`` for every variable this needs.

**Known gaps found while writing this test (static review, not fixed here
-- out of this task's scope; see task-8-report.md):**

1. ``agents/enrichment_agent.py:77-79`` computes ``enrichment_sources``/
   ``enrichment`` on its in-flight payload dict but never persists it back
   to Redis, and ``agents/narrator_agent.py:96`` immediately reconstructs
   ``Incident(**payload)`` -- ``core.models.Incident`` has no
   ``enrichment_sources`` field, so pydantic silently drops it. The incident
   actually sitting in Redis by the time this test polls for it will NOT
   carry ``enrichment_sources``. This test still asserts on it (matching the
   brief's intent for what a *working* pipeline should expose), so expect it
   to fail here first if it is ever run against a real lab before that gap
   is closed.
2. ``agents/narrator_agent.py`` populates ``incident.response_plan.actions``
   but never promotes any of them into ``incident.actions_executed``.
   ``api/main.py:267``'s ``approve_action`` (the only thing this test calls)
   reads ``incident.get("actions_executed", [])`` and 400s with "No pending
   actions to approve" when that list is empty -- which it always is right
   after narration today. Nothing in the current pipeline converts a
   response plan into pending-approval entries.
3. Even past gap 2, ``core.models.ResponseAction`` has no ``provider_id``
   field, and ``agents/executor_agent.py:70`` requires
   ``action_spec["provider_id"]`` to pick a plugin -- nothing sets it today.
4. ``agents/executor_agent.py:84-85`` folds a plain action's ``target`` into
   ``params["target"]``, but ``plugins/ad/action.py``'s ``disable_user``
   path reads ``params["sam_account_name"]``, not ``params["target"]`` --
   another naming mismatch specific to this exact scenario. Separately,
   ``agents/narrator_planner.py:116-117`` sets ``target=incident.user_context.upn``
   (a UPN) for ``DISABLE_USER``, not a ``sAMAccountName`` -- so even the
   *value*, not just the *key*, would need to change before this scenario
   could work.
5. No agent-runner entrypoint or Dockerfile exists anywhere in this repo:
   ``agents/triage_agent.py``, ``enrichment_agent.py``, ``narrator_agent.py``,
   and ``executor_agent.py`` have no ``if __name__ == "__main__"`` block,
   and there is no ``Dockerfile`` anywhere in the tree. ``lab/docker-compose.lab.yml``
   therefore only runs ``wazuh-connector`` and ``soar-api`` as containers --
   the four pipeline agent workers are not run as services by that compose
   file (and cannot be without first adding a runner), so the full
   alert -> incident -> execution flow cannot run end-to-end today
   regardless of any credential or wiring fix to gaps 1-4.

None of these are fixed by this task (per the Task 8 scope ruling, "fix any
wiring gaps" was Step 4, a live-lab action this session does not perform).
They are documented here, with file:line pointers, precisely so the first
person who runs this for real isn't surprised by where it stalls.

One more wrinkle worth flagging for whoever eventually closes gap 2:
``poll_until_action_executed`` below checks for a terminal status of
``"success"``/``"failed"`` (``core.models.ExecutedAction``'s convention),
not ``agents/executor_agent.py``'s own result envelope, which actually
returns ``status`` of ``"simulated"``/``"executed"``/``"failed"``. Nothing
today wires the executor's result back into ``incident.actions_executed``
at all (that is gap 2 itself), so there is no real ``actions_executed``
entry yet to be right or wrong against -- this helper is written to match
the `ExecutedAction`/approve-route convention on the assumption that
whatever eventually closes gap 2 will persist the executor's result using
that same convention, not the executor's raw envelope verbatim.
"""

from __future__ import annotations

import asyncio
import os
import time
from types import SimpleNamespace

import httpx
import pytest

pytestmark = [
    pytest.mark.lab,
    pytest.mark.skipif(
        os.environ.get("RUN_LAB_TESTS") != "1",
        reason=(
            "lab e2e test requires a live Wazuh+AD lab stack "
            "(lab/docker-compose.lab.yml) and real credentials; "
            "set RUN_LAB_TESTS=1 plus the LAB_*/WAZUH_*/LDAP_* env vars "
            "(see lab/.env.lab.example) to run it explicitly"
        ),
    ),
]


# ---------------------------------------------------------------------------
# Polling helpers (brief's sketch names these as free functions, not
# fixtures -- kept that way here; the fixtures they consume live in
# tests/integration/conftest.py)
# ---------------------------------------------------------------------------


async def poll_until_incident_created(
    redis_client,
    alert_id: str,
    timeout: float = 30.0,
    interval: float = 1.0,
) -> SimpleNamespace:
    """Poll Redis for the ``incident:*`` key whose ``alert_id`` matches
    *alert_id* (the id returned by the Wazuh connector's webhook response).

    Scans with the real ``RedisClient``'s underlying ``.client`` (see
    ``core/cache.py`` -- the same attribute ``api/main.py``'s own
    ``health_check`` reads) since ``RedisClient`` itself has no key-scan
    method; this is read-only and touches no production code path.
    """
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        keys = await redis_client.client.keys("incident:*")
        for key in keys:
            data = await redis_client.get_json(key)
            if data and data.get("alert_id") == alert_id:
                return SimpleNamespace(
                    id=data["id"],
                    mitre_techniques=data.get("mitre_techniques", []),
                    enrichment_sources=data.get("enrichment_sources", []),
                    raw=data,
                )
        await asyncio.sleep(interval)
    raise TimeoutError(
        f"no incident with alert_id={alert_id!r} appeared in Redis within {timeout}s "
        "(triage -> enrichment -> narration never completed)"
    )


async def approve_incident(api_base_url: str, incident_id: str, api_key: str | None = None) -> dict:
    """Call the real ``POST /incidents/{id}/approve`` route (approve-all
    shape: no body, no ``action_index`` -- see ``api/main.py``).
    """
    headers = {"X-SOC-L1-API-KEY": api_key} if api_key else {}
    async with httpx.AsyncClient(timeout=10.0) as client:
        resp = await client.post(
            f"{api_base_url}/incidents/{incident_id}/approve", headers=headers
        )
        resp.raise_for_status()
        return resp.json()


async def poll_until_action_executed(
    redis_client,
    incident_id: str,
    action_type: str = "disable_user",
    timeout: float = 30.0,
    interval: float = 1.0,
) -> SimpleNamespace:
    """Poll ``incident:{incident_id}`` in Redis until an
    ``actions_executed`` entry of *action_type* reaches a terminal status
    (``success``/``failed`` -- the shapes ``agents/executor_agent.py`` and
    ``api/main.py`` actually use).
    """
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        data = await redis_client.get_json(f"incident:{incident_id}")
        if data:
            for entry in data.get("actions_executed", []):
                if (
                    entry.get("action", {}).get("action_type") == action_type
                    and entry.get("status") in ("success", "failed")
                ):
                    return SimpleNamespace(
                        action=action_type,
                        ok=entry.get("status") == "success",
                        raw=entry,
                    )
        await asyncio.sleep(interval)
    raise TimeoutError(
        f"action_type={action_type!r} on incident {incident_id} never reached a "
        f"terminal status within {timeout}s"
    )


# ---------------------------------------------------------------------------
# The test
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_rdp_bruteforce_alert_flows_to_ad_disable_user(
    lab_wazuh_client, lab_ad_test_user, lab_redis_client, lab_api_base_url, lab_api_key
):
    """RDP brute-force alert -> triage/enrichment/narration -> approval ->
    AD ``disable_user`` execution, driven entirely through the real HTTP and
    Redis surfaces (webhook, approve route, incident records) -- no direct
    calls into any agent or plugin class.
    """
    response = lab_wazuh_client.send_bruteforce_alert(target_user=lab_ad_test_user.sam)
    alert_id = response["alert_id"]

    incident = await poll_until_incident_created(lab_redis_client, alert_id, timeout=30)
    assert incident.mitre_techniques, "triage did not tag the incident with any MITRE technique"
    assert "wazuh" in incident.enrichment_sources, (
        "wazuh enrichment never ran for this incident -- see this module's "
        "docstring, known gap 1"
    )
    assert "ad" in incident.enrichment_sources, (
        "ad enrichment never ran for this incident -- see this module's "
        "docstring, known gap 1"
    )

    await approve_incident(lab_api_base_url, incident.id, api_key=lab_api_key)
    executed = await poll_until_action_executed(lab_redis_client, incident.id, timeout=30)
    assert executed.action == "disable_user"
    assert executed.ok is True
