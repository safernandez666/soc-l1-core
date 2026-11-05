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

**Status of the gaps this test originally documented.**

When this test was written (Task 8) the pipeline did not compose at all, and
this docstring listed five blockers. The pipeline-wiring ones (the original
gaps 1-4: enrichment being dropped by ``Incident(**payload)``, a response
plan never becoming ``actions_executed`` entries, no ``provider_id`` on an
action, and ``target`` vs ``sam_account_name``/``ip`` key mismatches) are
**all closed** -- by the post-Task-8 cross-task fix round and then by the
final whole-branch review fix round (findings C1-C4, I1-I8; see
``.superpowers/sdd/2026-11-04-soc-l1-core-phase1/final-review-fix-report.md``).
The chain they describe is now covered by unit tests that drive the real
agents in sequence, with no live infrastructure:
``tests/test_pipeline_end_to_end.py``.

**What still blocks a LIVE run, as of the end of that fix round:**

1. **No agent-runner entrypoint or Dockerfile** (the original gap 5, still
   deliberately deferred -- out of scope for every round so far).
   ``agents/triage_agent.py``, ``enrichment_agent.py``,
   ``narrator_agent.py`` and ``executor_agent.py`` have no
   ``if __name__ == "__main__"`` block, and there is no ``Dockerfile``
   anywhere in the tree (verified: ``find . -iname 'Dockerfile*'`` is
   empty). ``lab/docker-compose.lab.yml`` therefore runs only
   ``rabbitmq``/``redis``/``postgres``/``wazuh-connector``/``soar-api`` --
   the four pipeline workers are not services there and cannot be without
   first adding a runner. **This alone means the flow below cannot complete
   against a live lab**, independent of everything else in this list.

2. **That runner must construct the agents with their new dependencies.**
   The agents are no longer constructible from just a broker + cache:

   * ``EnrichmentAgent(broker, cache, registry, config_service=...)`` and
     ``ExecutorAgent(broker, cache, registry, config_service=...)`` resolve
     plugin enabled-state and effective config through that
     ``config_service`` (finding C2, see
     ``agents/plugin_lookup.resolve_enabled_plugins``). Passing ``None``
     makes every registered plugin run with its import-time, env-derived
     configuration -- fine for tests, but it means the marketplace's
     toggles and config form do nothing.
   * ``NarratorAgent(broker, cache, registry=...)`` needs the registry to
     resolve each action's ``provider_id`` (finding C1). Without it, every
     planned action carries ``provider_id=None`` and the executor refuses
     it with "no plugin declares this action type".

3. **Plugins must be ENABLED first.** With a real ``ConfigService`` wired,
   ``api.plugin_state.is_plugin_enabled`` defaults to **False**, so a
   never-touched plugin does not enrich and is not dispatched to. A live run
   must first ``POST /plugins/wazuh/enable`` and ``POST /plugins/ad/enable``
   (and ``POST /plugins/{id}/config`` with real credentials, or supply the
   ``WAZUH_*``/``LDAP_*`` environment variables). This test does neither.

4. **The executor must be run with ``dry_run=False``.**
   ``ExecutorAgent.__init__``'s ``dry_run`` defaults to ``True``, and a
   simulated action is now recorded with status ``"simulated"`` rather than
   being mislabelled ``"success"`` (finding C4). Nothing is actually
   disabled in AD under a dry run, so ``poll_until_action_executed`` below
   treats ``"simulated"`` as terminal-but-not-ok, which fails fast with a
   clear message instead of timing out ambiguously.

5. **``enrichment_sources`` now means "this plugin returned data"**, not
   "this plugin didn't raise" (finding C3). The Wazuh enricher returns
   ``{"user_activity": None}`` when the indexer holds no history for the
   test account, which is a successful lookup that found nothing -- so
   ``"wazuh"`` legitimately will NOT appear in ``enrichment_sources`` for a
   freshly-provisioned lab account. The assertion below therefore checks
   ``"wazuh"`` in the raw ``enrichment`` map (every plugin that ran) and
   ``"ad"`` in ``enrichment_sources`` (the directory lookup does return the
   account).

6. **Non-gated actions are now auto-approved** (finding I7): the planner's
   ``NOTIFY`` is ``automated=True, approval_required=False``, so narration
   marks it ``"approved"`` and the executor dispatches it immediately. No
   notification/ticketing action plugin exists in this phase, so that entry
   lands as ``"failed"`` with "no plugin declares this action type". That is
   honest but noisy, and anyone reading a live incident record should expect
   it. The destructive actions this test cares about still start
   ``"pending_approval"`` and still require the approve call below.

7. Unchanged, by explicit user decision: these endpoints have no real
   authentication and no audit logging (see ``api/main.py``'s module
   docstring). ``lab_api_key`` below is the placeholder shared-secret
   header.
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
                    # Every enricher that RAN, whether or not it found
                    # anything -- see this module's docstring, point 5.
                    enrichment=data.get("enrichment", {}),
                    raw=data,
                )
        await asyncio.sleep(interval)
    raise TimeoutError(
        f"no incident with alert_id={alert_id!r} appeared in Redis within {timeout}s "
        "(triage -> enrichment -> narration never completed)"
    )


async def approve_incident(
    api_base_url: str,
    incident_id: str,
    api_key: str | None = None,
    auth: tuple[str, str] | None = None,
) -> dict:
    """Call the real ``POST /incidents/{id}/approve`` route (approve-all
    shape: no body, no ``action_index`` -- see ``api/main.py``).

    *auth* are the deployment's basic-auth credentials. Required since the API
    gained real authentication (``api/main.py``'s ``require_authentication``):
    without them this route answers 401, or 503 if the lab host never got
    ``UI_AUTH_USERNAME``/``UI_AUTH_PASSWORD`` set at all. *api_key* is the
    separate, narrower shared-secret header, unrelated to the session.
    """
    headers = {"X-SOC-L1-API-KEY": api_key} if api_key else {}
    async with httpx.AsyncClient(timeout=10.0) as client:
        resp = await client.post(
            f"{api_base_url}/incidents/{incident_id}/approve", headers=headers, auth=auth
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
    ``actions_executed`` entry of *action_type* reaches a terminal status.

    Terminal statuses are ``core.models.ExecutedAction``'s own:
    ``"success"``, ``"failed"`` and ``"simulated"``. Only ``"success"``
    counts as ``ok``. ``"simulated"`` is included on purpose (see this
    module's docstring, point 4): a dry-run executor never produces
    ``"success"``, and failing immediately with "the executor is in dry-run
    mode" beats a 30-second timeout that looks like the pipeline stalled.
    """
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        data = await redis_client.get_json(f"incident:{incident_id}")
        if data:
            for entry in data.get("actions_executed", []):
                if (
                    entry.get("action", {}).get("action_type") == action_type
                    and entry.get("status") in ("success", "failed", "simulated")
                ):
                    return SimpleNamespace(
                        action=action_type,
                        status=entry.get("status"),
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
    lab_wazuh_client,
    lab_ad_test_user,
    lab_redis_client,
    lab_api_base_url,
    lab_api_key,
    lab_api_auth,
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
    # "ran" vs "found something": see this module's docstring, point 5.
    assert "wazuh" in incident.enrichment, (
        "the wazuh enricher never ran for this incident -- is the plugin "
        "enabled (docstring point 3) and is the agent runner up (point 1)?"
    )
    assert "ad" in incident.enrichment, (
        "the ad enricher never ran for this incident -- is the plugin "
        "enabled (docstring point 3) and is the agent runner up (point 1)?"
    )
    assert "ad" in incident.enrichment_sources, (
        "the ad enricher ran but resolved no account for the test user -- "
        "check LAB_AD_TEST_USER_SAM exists in the lab domain and the "
        "plugin's bind credentials are right"
    )
    assert incident.raw.get("account_resolution") == "exact"
    assert (incident.raw.get("user_context") or {}).get("upn")

    await approve_incident(
        lab_api_base_url, incident.id, api_key=lab_api_key, auth=lab_api_auth
    )
    executed = await poll_until_action_executed(lab_redis_client, incident.id, timeout=30)
    assert executed.action == "disable_user"
    assert executed.status != "simulated", (
        "the executor is running in dry-run mode, so nothing was actually "
        "disabled in AD -- run it with dry_run=False (docstring point 4)"
    )
    assert executed.ok is True, executed.raw.get("result_message")
