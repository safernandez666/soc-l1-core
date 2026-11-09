"""
ExecutorAgent -- Executes (or simulates) response actions by dispatching to
the plugin named by each action's ``provider_id``.

Fresh, generic implementation (NOT a port): the source fork's
``agents/executor/executor_agent.py`` + ``action_handlers.py`` dispatch via
a fixed ``HANDLER_REGISTRY`` keyed by action type, with a ``HandlerContext``
dataclass carrying hardcoded client fields (``wazuh_ar``, ``entra``,
``fortigate``, ...). This agent has no knowledge of any specific vendor --
it resolves ``provider_id`` against the plugin registry and dispatches
``plugin.action.execute(action, dry_run=self.dry_run)``. Adding a new action
plugin requires zero changes here.

Calls the plugin actions with a plain dict (``{"action_type": ...,
"params": {...}}``), matching how ``plugins/wazuh/action.py`` and
``plugins/ad/action.py`` duck-type their ``action`` argument (see
``plugins/base.py``'s ``ActionPlugin``) -- not by constructing a
``core.models.ResponseAction`` instance.

Two payload shapes are understood by ``process()``:

1. **Single action** (Task 5's original, still-tested contract):
   ``{"action": {"provider_id": ..., "type"/"action_type": ..., "target":
   ..., "params"/"parameters": {...}}}``. Dispatches that one action and
   returns the plugin's result envelope directly.
2. **Whole incident**: ``api/main.py``'s ``approve_action`` route
   republishes the *entire* incident dict to ``QUEUE_EXECUTION`` after
   flipping one or more ``actions_executed[i]["status"]`` to
   ``"approved"``. This mode is detected by the presence of an
   ``actions_executed`` list (and no ``action`` key) and is the idempotent
   re-queue the approve route's own docstring describes: every entry whose
   status is ``"approved"`` is dispatched; entries already in a terminal
   state (or still ``"pending_approval"``/``"rejected"``) are left
   untouched, so re-queuing the same incident never re-runs an action that
   already ran. The updated incident is persisted back to Redis.

Final-review fixes applied here:

- **C2**: ``provider_id`` is resolved against the registry *per dispatch*,
  including a live enabled-state check and a push of the plugin's effective
  configuration. Previously this agent snapshotted the whole registry into
  ``self.plugins`` at construction with no enabled filter, so disabling a
  plugin in the marketplace never stopped it from being dispatched to.
- **C4**: a plugin result whose ``status`` is ``"simulated"`` is recorded as
  ``"simulated"``, not ``"success"``. ``dry_run`` defaults to ``True``, so
  the old mapping meant a dry run looked exactly like a real containment in
  the incident record and in ``Incident.actions_successful``.
- **I2**: the two plugins' divergent result envelopes are normalized into a
  single human-readable ``result_message`` here, in the agent, rather than
  forcing the plugins to change their native return shapes (see
  ``_result_message``).
- **I3**: whole-incident mode re-reads the incident from Redis and uses the
  queued payload only to learn WHICH incident to act on, closing the
  approve/execute lost-update race.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Optional

from agents.guardrails import (
    EFFECT_BLOCK,
    blocked_message,
    evaluate_guardrails_or_raise,
    rule_label,
)
from agents.plugin_lookup import resolve_action_plugin
from core.base_agent import BaseAgent
from core.cache import RedisClient
from core.constants import QUEUE_EXECUTION, TTL_INCIDENT
from core.message_broker import BrokerClient
from core.models import DESTRUCTIVE_ACTIONS

# Statuses an entry is never re-dispatched from (idempotency): a terminal
# result from a previous pass, or a decision that isn't "run it".
_ALREADY_DECIDED = frozenset({"success", "failed", "simulated", "rejected", "pending_approval"})
_OPEN_ENTRY = frozenset({"pending_approval", "approved"})
_CONTAINMENT_ACTIONS = frozenset(a.value for a in DESTRUCTIVE_ACTIONS)
_HUMAN_FINAL = frozenset({"resolved", "closed"})


def incident_status_after(entries: list[dict], current: Optional[str]) -> str:
    """The incident status the executed actions justify -- never more.

    - a human's final word (resolved/closed) is never overridden;
    - anything still pending or queued keeps the incident ``in_progress``;
    - a containment action that REALLY ran (``success``, not ``simulated``:
      in dry run nothing was contained) moves it to ``contained``;
    - otherwise it stays as it was: notifications alone, failures, or a
      simulated run do not change what happened to the asset.
    """
    if current in _HUMAN_FINAL:
        return current
    statuses = [e.get("status") for e in entries]
    if any(s in _OPEN_ENTRY for s in statuses):
        return "in_progress"
    for entry in entries:
        action = entry.get("action") or {}
        action_type = action.get("action_type") or action.get("type")
        if action_type in _CONTAINMENT_ACTIONS and entry.get("status") == "success":
            return "contained"
    return current or "in_progress"


class ExecutorAgent(BaseAgent):
    """Pipeline stage 4 -- execution, driven entirely by the plugin registry."""

    name = "executor"
    input_queue = QUEUE_EXECUTION
    output_queue = None  # terminal stage

    def __init__(
        self,
        broker: BrokerClient,
        cache: RedisClient,
        registry: dict,
        dry_run: bool = True,
        config_service: Optional[object] = None,
        config: Optional[dict] = None,
    ) -> None:
        super().__init__(broker, cache, config)
        self.registry = registry or {}
        self.dry_run = dry_run
        # Resolves each plugin's enabled state and effective config on every
        # dispatch (C2). None = no config service wired (dev/tests): every
        # registered action plugin is dispatchable with its import-time
        # configuration. See ``agents.plugin_lookup.resolve_action_plugin``.
        self.config_service = config_service

    async def process(self, payload: dict) -> Optional[dict]:
        """Dispatch the action(s) embedded in *payload* -- see the module
        docstring for the two payload shapes this understands.
        """
        if "action" in payload:
            return await self._process_single_action(payload)
        if isinstance(payload.get("actions_executed"), list):
            return await self._process_whole_incident(payload)

        self.logger.warning("executor_unrecognized_payload_shape", keys=list(payload.keys()))
        return {
            "ok": False,
            "dry_run": self.dry_run,
            "status": "failed",
            "error": "payload has neither an 'action' key nor an 'actions_executed' list",
        }

    # ------------------------------------------------------------------
    # Mode 1: single action (Task 5's original, still-tested contract)
    # ------------------------------------------------------------------

    async def _process_single_action(self, payload: dict) -> dict:
        """Execute the single response action embedded in *payload*.

        Expected shape: ``{"action": {"provider_id": "<plugin id>", "type":
        "<action type>", "target": "...", "params": {...}}}``. ``type`` may
        also be given as ``action_type``; ``params``/``parameters``/
        ``target`` are reconciled by ``_build_params``.

        The whole *payload* is passed on as the guardrail incident context:
        this shape carries no incident body, but a caller that happens to
        include ``category``/``priority``/``risk_score`` alongside
        ``action`` gets them evaluated (see ``_dispatch_action_spec``).
        """
        action_spec = payload.get("action") or {}
        return await self._dispatch_action_spec(action_spec, payload)

    # ------------------------------------------------------------------
    # Mode 2: whole incident, re-queued by api/main.py's approve_action
    # ------------------------------------------------------------------

    async def _process_whole_incident(self, payload: dict) -> dict:
        """Execute every ``"approved"`` entry on the incident *payload* names.

        The queued payload is used only to learn the incident id (I3): the
        state acted on is re-read from Redis immediately before acting, so
        two overlapping approvals -- or an approval followed closely by a
        reject -- cannot clobber each other by each writing back the body it
        happened to be queued with. (A full distributed lock is not needed
        for this phase; re-reading fresh state right before acting closes
        the realistic window.)

        Idempotent by construction: only entries whose ``status`` is exactly
        ``"approved"`` are touched. Anything already terminal (from a
        previous pass) or not approved is left untouched -- re-queuing the
        same incident never re-runs an action that already ran.
        """
        incident_id = payload.get("id")
        incident = await self._current_incident(incident_id, payload)
        actions_executed = [dict(entry) for entry in incident.get("actions_executed", [])]
        log_entries: list[dict] = []

        for entry in actions_executed:
            status = entry.get("status")
            if status != "approved":
                if status in _ALREADY_DECIDED:
                    continue
                self.logger.debug(
                    "executor_entry_not_approved", incident_id=incident_id, status=status
                )
                continue

            action_spec = entry.get("action") or {}
            # ``incident`` is the FRESHLY-READ body (I3), so the guardrail
            # context (category/priority/risk_score) is the current one, not
            # whatever the queued payload happened to carry.
            result = await self._dispatch_action_spec(action_spec, incident)

            entry["status"] = self._entry_status(result)
            entry["result_message"] = result.get("result_message") or result.get("message")
            entry["error"] = result.get("error")
            entry["executed_at"] = datetime.now(timezone.utc).isoformat()
            log_entries.append({
                "at": entry["executed_at"],
                "event": "action_executed",
                "action_type": action_spec.get("action_type") or action_spec.get("type"),
                "target": action_spec.get("target"),
                "provider_id": action_spec.get("provider_id"),
                "status": entry["status"],
                "approved_by": entry.get("approved_by") or entry.get("decided_by"),
                "message": entry.get("error") or entry.get("result_message"),
            })

        incident["actions_executed"] = actions_executed
        if log_entries:
            incident["execution_log"] = list(incident.get("execution_log") or []) + log_entries
            incident["updated_at"] = log_entries[-1]["at"]
        incident["status"] = incident_status_after(actions_executed, incident.get("status"))

        if incident_id:
            await self.cache.set_json(f"incident:{incident_id}", incident, ttl=TTL_INCIDENT)

        return incident

    async def _current_incident(self, incident_id: Optional[str], payload: dict) -> dict:
        """Freshly-read incident state for *incident_id* (I3).

        Falls back to the queued payload when there is no id, when Redis has
        no record (an expired TTL, or a test driving this agent directly),
        or when the read itself fails -- losing the approval entirely would
        be worse than acting on a slightly stale body, and the fallback is
        logged.
        """
        if not incident_id:
            return dict(payload)
        try:
            stored = await self.cache.get_json(f"incident:{incident_id}")
        except Exception as exc:  # noqa: BLE001 -- fall back rather than drop the approval
            self.logger.warning(
                "executor_incident_reread_failed", incident_id=incident_id, error=str(exc)
            )
            return dict(payload)
        if not stored:
            self.logger.warning("executor_incident_not_in_cache", incident_id=incident_id)
            return dict(payload)
        return dict(stored)

    # ------------------------------------------------------------------
    # Shared dispatch logic
    # ------------------------------------------------------------------

    @staticmethod
    def _build_params(action_spec: dict) -> dict:
        """Reconcile the two action-param naming conventions.

        Merges, in this order (later overrides earlier): ``action_spec["params"]``,
        then ``action_spec["parameters"]`` (the real ``core.models.ResponseAction``
        field name -- what an incident's JSON ``model_dump`` actually carries),
        then folds ``target`` in under ``params["target"]`` only if ``"target"``
        isn't already a key. This makes both naming conventions work without
        guessing which one a given action used.

        It deliberately does NOT invent the vendor-specific key a plugin
        reads (``ip``, ``agent_id``, ``sam_account_name``): that is the
        planner's job, at plan time, from the real incident fields (C4), and
        a plugin now refuses rather than calling its vendor with a missing
        required parameter.
        """
        params: dict[str, Any] = {}
        params.update(action_spec.get("params") or {})
        params.update(action_spec.get("parameters") or {})
        if "target" in action_spec and "target" not in params:
            params["target"] = action_spec["target"]
        return params

    @staticmethod
    def _incident_context(incident: Optional[dict]) -> dict:
        """A bounded, read-only view of the incident for the plugin.

        A containment plugin only needs its ``params`` (the ip, the account);
        a notification plugin needs to SAY something about the incident --
        title, priority, narrative, what is waiting for approval. This is
        that something: plain values copied out of the incident dict (the
        freshly-read one in whole-incident mode; the raw payload in
        single-action mode, which may carry none of these -- every field is
        then ``None``/empty). Nothing here is a live reference the plugin
        could mutate, and no credentials or enrichment payloads travel.
        """
        src = incident or {}
        plan = src.get("response_plan") or {}
        plan_actions = plan.get("actions") if isinstance(plan, dict) else None
        executed = src.get("actions_executed") or []
        return {
            "id": src.get("id"),
            "title": src.get("title"),
            "priority": src.get("priority"),
            "category": src.get("category"),
            "status": src.get("status"),
            "risk_score": src.get("risk_score"),
            "narrative": src.get("narrative"),
            "created_at": src.get("created_at"),
            "source_ip": src.get("source_ip"),
            "user": src.get("user"),
            "actor": src.get("actor"),
            "agent_name": src.get("agent_name"),
            "rule_id": src.get("rule_id"),
            "mitre_techniques": list(src.get("mitre_techniques") or []),
            "mitre_techniques_source": src.get("mitre_techniques_source"),
            "actions": [
                {
                    "action_type": a.get("action_type"),
                    "target": a.get("target"),
                    "automated": bool(a.get("automated", False)),
                    "approval_required": bool(a.get("approval_required", True)),
                }
                for a in (plan_actions or [])
                if isinstance(a, dict)
            ],
            "pending_approval": sum(
                1 for e in executed if isinstance(e, dict) and e.get("status") == "pending_approval"
            ),
        }

    def _entry_status(self, result: dict) -> str:
        """``ExecutedAction.status`` for a plugin *result* (C4).

        ``"simulated"`` is a distinct, documented ``ExecutedAction`` status
        and must stay distinct: ``dry_run`` defaults to ``True``, so mapping
        it to ``"success"`` made every dry run look like a real containment
        in the incident record (and inflate
        ``Incident.actions_successful``). ``"success"``/``"failed"`` are
        reserved for a real attempt.
        """
        if result.get("status") == "simulated":
            return "simulated"
        return "success" if result.get("ok") else "failed"

    @staticmethod
    def _result_message(result: dict, action_type: Any, provider_id: Any) -> Optional[str]:
        """One human-readable message out of either plugin envelope (I2).

        The two shipped plugins return genuinely different envelopes, and
        normalizing here means neither has to change its native shape:

        * ``plugins/ad/action.py`` -> ``{ok, action, target_sam, target_dn,
          message}`` -- already carries a ``message``, which wins.
        * ``plugins/wazuh/action.py`` -> ``{accepted, command, agents_list,
          status_code | error | reason}`` -- no ``message`` at all, which is
          why every Wazuh action used to persist ``result_message: null``.
          A sentence is composed from whichever of those fields are present.

        A plugin that provides neither gets a generic line naming what was
        dispatched, so the field is never silently empty.
        """
        message = result.get("message")
        if message:
            return str(message)

        if result.get("status") == "simulated":
            return f"dry run: {action_type} was not sent to '{provider_id}'"

        # Wazuh-shaped envelope.
        if "command" in result or "accepted" in result:
            parts: list[str] = []
            command = result.get("command")
            agents_list = result.get("agents_list")
            if command:
                parts.append(f"active-response '{command}'")
            if agents_list:
                parts.append(f"on agents {agents_list}")
            parts.append("accepted" if result.get("accepted") else "not accepted")
            status_code = result.get("status_code")
            if status_code is not None:
                parts.append(f"(HTTP {status_code})")
            for key in ("error", "reason"):
                if result.get(key):
                    parts.append(f"- {result[key]}")
                    break
            return " ".join(parts)

        if result.get("error"):
            return str(result["error"])
        return f"{action_type} dispatched to '{provider_id}'"

    async def _dispatch_action_spec(
        self, action_spec: dict, incident: Optional[dict] = None
    ) -> dict:
        """Look up the plugin by ``provider_id`` and execute *action_spec*.

        Shared by both payload modes so the plugin-lookup-and-execute logic
        and the param-naming reconciliation (``_build_params``) are not
        duplicated between them -- and, since this is the single point at
        which an action is actually handed to a plugin, the one place a
        ``"block"`` guardrail can be enforced with no way around it.

        *incident* is the incident context used to evaluate guardrails: the
        freshly-read incident dict in whole-incident mode, or the raw payload
        in single-action mode (which normally carries no incident fields --
        see ``agents/guardrails.py``'s note on absent context). ``None``
        behaves the same as an empty context.

        The action's own ``params["sam_account_name"]`` is threaded in too,
        so an account-scoped guardrail (``sam_account_names``, e.g. the
        default "never touch Administrator/krbtgt" rule) is evaluated here --
        in BOTH payload modes, since it comes off the action spec rather than
        the incident body.
        """
        provider_id = action_spec.get("provider_id")
        action_type = action_spec.get("type") or action_spec.get("action_type")

        # Built BEFORE the guardrail check (it used to be built just before
        # ``execute()``) so the account-scoped ``sam_account_names`` filter is
        # evaluated against the EXACT value the plugin would be handed --
        # ``_build_params``'s reconciliation of params/parameters/target
        # included. Evaluating a differently-derived value here would leave a
        # gap between what the rule inspects and what AD would receive.
        params = self._build_params(action_spec)

        # Configurable "block" guardrails are an ABSOLUTE veto, checked
        # FIRST -- before the plugin is even resolved, let alone called.
        #
        # This deliberately applies to an action a human has ALREADY
        # approved (whole-incident mode only ever dispatches entries whose
        # status is "approved"): a hard block is a safety rail an operator
        # must not be able to override by clicking approve anyway. The only
        # ways past it are disabling or editing the rule itself, in the
        # guardrails UI. Same refuse-before-any-network-call discipline
        # ``plugins/wazuh/action.py`` / ``plugins/ad/action.py`` already
        # apply to a missing required parameter: the plugin's ``execute()``
        # is never reached, so nothing can leave this process.
        context = incident or {}
        # ``evaluate_guardrails_or_raise`` (unlike the plain
        # ``evaluate_guardrails`` used for require_approval/escalate_priority
        # in agents/narrator_agent.py) does NOT fail open on a
        # config_service.get() error: for this one effect, "the rule store
        # could not be read" must mean "refuse to dispatch", never "proceed
        # as if no block rule matched" (fix round 2 -- a transient Postgres
        # hiccup must not let an already-approved destructive action through
        # with only a log line as the trace).
        try:
            blocking = await evaluate_guardrails_or_raise(
                self.config_service,
                action_type=action_type,
                category=context.get("category"),
                priority=context.get("priority"),
                risk_score=context.get("risk_score"),
                sam_account_name=params.get("sam_account_name"),
                ip_target=params.get("ip"),
                effects=(EFFECT_BLOCK,),
            )
        except Exception as exc:  # noqa: BLE001 -- fail CLOSED, see above
            message = (
                "guardrail rules could not be read; refusing to dispatch as "
                f"a precaution: {exc}"
            )
            self.logger.error(
                "executor_block_check_failed_failing_closed",
                incident_id=context.get("id"),
                provider_id=provider_id,
                action_type=action_type,
                error=str(exc),
            )
            return {
                "ok": False,
                "dry_run": self.dry_run,
                "status": "failed",
                "error": message,
                "result_message": message,
            }
        if blocking:
            message = blocked_message(blocking)
            self.logger.warning(
                "executor_action_blocked_by_guardrail",
                incident_id=context.get("id"),
                provider_id=provider_id,
                action_type=action_type,
                rules=[rule_label(rule) for rule in blocking],
            )
            return {
                "ok": False,
                "dry_run": self.dry_run,
                "status": "failed",
                "error": message,
                "result_message": message,
            }

        # Live resolution on every dispatch (C2): a plugin disabled in the
        # marketplace after this agent started must not be dispatched to,
        # and an enabled one gets the operator's current configuration.
        plugin_action, reason = await resolve_action_plugin(
            self.registry, self.config_service, provider_id
        )
        if plugin_action is None:
            self.logger.warning(
                "executor_action_not_dispatchable",
                provider_id=provider_id,
                action_type=action_type,
                reason=reason,
            )
            return {
                "ok": False,
                "dry_run": self.dry_run,
                "status": "failed",
                "error": reason,
                "result_message": reason,
            }

        action_dict = {
            "action_type": action_type,
            "params": params,
            "incident": self._incident_context(incident),
        }

        try:
            result = await plugin_action.execute(action_dict, dry_run=self.dry_run)
        except Exception as exc:  # noqa: BLE001
            self.logger.error(
                "executor_plugin_failed", provider_id=provider_id, action_type=action_type, error=str(exc)
            )
            return {
                "ok": False,
                "dry_run": self.dry_run,
                "status": "failed",
                "error": str(exc),
                "result_message": f"{provider_id} plugin raised: {exc}",
            }

        result = dict(result)
        # Normalize the envelope: the plugins' dry-run ("simulated") branch
        # doesn't set "ok"/"dry_run" itself (see plugins/*/action.py).
        result.setdefault("dry_run", self.dry_run if result.get("status") == "simulated" else False)
        if "ok" not in result:
            result["ok"] = result.get("status") in ("simulated", "executed")
        result.setdefault(
            "result_message", self._result_message(result, action_type, provider_id)
        )

        self.logger.info(
            "executor_action_dispatched",
            provider_id=provider_id,
            action_type=action_type,
            ok=result["ok"],
            dry_run=result["dry_run"],
            status=result.get("status"),
        )

        return result
