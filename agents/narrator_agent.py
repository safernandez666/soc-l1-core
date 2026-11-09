"""
NarratorAgent -- Generates a narrative summary and response plan for an
enriched incident using an LLM (Ollama / OpenAI / OpenRouter / Anthropic).

Consumes from ``incidents.narration`` and publishes incidents that carry a
narrative + :class:`ResponsePlan` to ``incidents.execution``.

When an LLM is configured the agent builds a prompt from the enrichment
available on the incident and asks the model to produce both the narrative
and the structured response plan. If no LLM is available (or it fails), the
built-in heuristic planner (:class:`ResponsePlanner`) is used as fallback.

Ported from the source fork's ``agents/narrator/narrator_agent.py``.
Deviations:

- Import paths adjusted (``shared.*`` -> ``core.*``, the planner's new flat
  location).
- The runtime-config hot-reload path (``_refresh_llm`` re-reading an
  ``integrations``/``llm`` override from Postgres via ``ConfigService`` so a
  dashboard-set key applies without a restart) is dropped: there is no
  dashboard/API in this repo yet for that override to come from (Task 6+).
  The LLM client is built once from ``config`` at construction time instead.
- ``ResponsePlanner`` is now constructed with the SOC/security-leads email
  addresses from ``config`` (see ``agents/narrator_planner.py``'s docstring)
  instead of reading a global settings singleton.

Final-review fixes applied here:

- **C1**: the agent takes the plugin ``registry`` (mirroring how
  ``EnrichmentAgent``/``ExecutorAgent`` already do) and resolves each
  action's ``provider_id`` from it at runtime -- both in the heuristic
  planner and in the LLM path -- instead of from a hardcoded
  vendor-to-action-type map in ``core/models.py``.
- **I7**: an action the plan itself marks as needing no approval and safe to
  automate starts life ``"approved"`` rather than ``"pending_approval"``, so
  the planner's distinctions actually reach the executor -- EXCEPT that a
  destructive action is never auto-approved, whichever path produced the
  plan. ``_generate_with_llm``'s "destructive actions are ALWAYS
  approval-gated no matter what the model said" backstop is untouched, and
  ``_initial_status`` now applies the same rule to the heuristic planner's
  output (see its docstring for why that path needed it only once I7 made
  ``approval_required`` live).

Configurable guardrails (added later, see ``agents/guardrails.py``): this
agent now also evaluates the operator-configured guardrail rules for every
planned action, live from the ``config_service`` it already received, and
enforces two of the three effects -- ``"require_approval"`` (in
``_initial_status``) and ``"escalate_priority"`` (in ``_apply_escalation``,
incident-level, before the incident is persisted). The third, ``"block"``,
belongs to ``agents/executor_agent.py``. The hardcoded
``DESTRUCTIVE_ACTIONS`` backstop described above is a permanent safety floor
and is untouched by any rule: guardrails are purely additive.
"""

from __future__ import annotations

import json
from datetime import datetime
from typing import Optional, Sequence, Tuple

from core.cache import RedisClient
from core.constants import QUEUE_EXECUTION, QUEUE_NARRATION, TTL_INCIDENT
from core.llm_client import LLMClient
from core.llm_settings import build_client, config_from_agent_config, describe, merge_config, stored_settings
from core.message_broker import BrokerClient
from core.mitre_ids import (
    AI_TAG_CACHE_KEY,
    AI_TAG_CACHE_TTL,
    incident_fingerprint,
    is_known_technique,
    normalize_technique_ids,
)
from core.models import (
    DESTRUCTIVE_ACTIONS,
    ActionType,
    AppliedControl,
    ExecutedAction,
    Incident,
    IncidentStatus,
    Priority,
    ResponseAction,
    ResponsePlan,
)

from core.base_agent import BaseAgent
from agents.guardrails import (
    EFFECT_ESCALATE_PRIORITY,
    EFFECT_REQUIRE_APPROVAL,
    escalation_target,
    evaluate_guardrails,
    rule_label,
)
from agents.narrator_planner import ResponsePlanner
from agents.plugin_lookup import build_action_provider_map, resolve_action_providers


def _initial_status(action: ResponseAction, guardrail_rules: Sequence[dict] = ()) -> str:
    """Initial ``ExecutedAction.status`` for a freshly planned *action* (I7).

    An action the plan declares both ``automated`` and not
    ``approval_required`` (e.g. NOTIFY) is approved on creation, so
    ``ExecutorAgent``'s existing "only dispatch status == approved" rule
    runs it without a human in the loop. Everything else starts
    ``"pending_approval"``.

    **A destructive action is never auto-approved here, whatever the plan
    says.** This mirrors ``_generate_with_llm``'s existing backstop
    (``approval_required = True if destructive else ...``) and enforces the
    invariant ``core/models.py``'s ``DESTRUCTIVE_ACTIONS`` docstring already
    states: "a response plan's own ``approval_required`` flag does not
    authorize these on its own -- a destructive action is always treated as
    approval-gated regardless of what produced the plan".

    The LLM path enforced that; the HEURISTIC path never did, because it
    did not have to -- before I7, every planned action started
    ``"pending_approval"`` and ``approval_required`` had no effect on
    anything. I7 made the flag live, which turned that dormant asymmetry
    into a real hole: ``agents/narrator_planner.py`` sets
    ``approval_required=incident.priority != Priority.CRITICAL`` for
    ``BLOCK_IP``/``ISOLATE_HOST`` (and, in the INTRUSION branch,
    ``approval_required=False`` unconditionally), so a CRITICAL incident
    would have had its network block executed with nobody in the loop.

    *guardrail_rules* are the configurable guardrail rules that matched this
    action + its incident (see ``agents/guardrails.py``), already filtered to
    the ENABLED ones by ``evaluate_guardrails``. A matching
    ``"require_approval"`` rule forces ``"pending_approval"`` here -- the
    generalization of the destructive-action check above to any action type,
    layered ON TOP of it: the hardcoded floor is evaluated regardless of
    whether any rule exists, so a guardrail can only ever make an action
    MORE gated, never less. With no rules configured (the default) this
    function behaves exactly as it did before guardrails existed.
    """
    for rule in guardrail_rules:
        if rule.get("effect") == EFFECT_REQUIRE_APPROVAL:
            return "pending_approval"
    if (
        action.approval_required is False
        and action.automated is True
        and action.action_type not in DESTRUCTIVE_ACTIONS
    ):
        return "approved"
    return "pending_approval"


class NarratorAgent(BaseAgent):
    """Pipeline stage 3 -- LLM-powered narration & response planning."""

    name = "narrator"
    input_queue = QUEUE_NARRATION
    output_queue = QUEUE_EXECUTION

    def __init__(
        self,
        broker: BrokerClient,
        cache: RedisClient,
        registry: Optional[dict] = None,
        config_service: Optional[object] = None,
        config: Optional[dict] = None,
    ) -> None:
        super().__init__(broker, cache, config)
        cfg = self.config
        self.registry = registry or {}
        # Originally kept for symmetry with EnrichmentAgent/ExecutorAgent
        # (C2) and for a future runtime-config hot reload of the LLM
        # settings. It is now a live dependency: ``process`` reads the
        # configurable guardrail rules through it on every incident (see
        # ``agents/guardrails.py``). This agent still dispatches to no
        # plugin itself, so it does no plugin enabled-state filtering.
        # ``None`` (dev/tests) simply means no guardrails are configurable
        # in this process.
        self.config_service = config_service
        # ActionType value -> plugin id, from the live registry (C1).
        self.action_providers = build_action_provider_map(self.registry)
        self.planner = ResponsePlanner(
            soc_email=cfg.get("soc_notification_email") or cfg.get("smtp_default_to", "soc@localhost"),
            security_leads_email=cfg.get("security_leads_email", ""),
            registry=self.registry,
        )

        # LLM settings: the environment (handed over as ``config``) is the
        # base; what the operator saved from the UI (runtime_config
        # ``llm_settings``) goes on top and is re-read before every incident
        # (``_refresh_llm``), so a key saved a second ago narrates the next
        # incident with no restart.
        self._llm_base_cfg = config_from_agent_config(cfg)
        self._llm_cfg = dict(self._llm_base_cfg)
        self._llm_stored_snapshot: dict = {}   # nothing stored yet == what we built from
        self.llm = build_client(self._llm_cfg)

        state = describe(self._llm_cfg)
        self.logger.info("narrator_init", mode=state["mode"], provider=state["provider"], model=state["model"])

    async def _refresh_llm(self) -> None:
        """Apply the operator-stored LLM settings if they changed."""
        if self.config_service is None:
            return
        try:
            stored = await stored_settings(self.config_service)
        except Exception as exc:  # noqa: BLE001 - keep narrating with what we have
            self.logger.warning("llm_settings_unavailable", error=str(exc))
            return
        if stored == self._llm_stored_snapshot:
            return
        self._llm_stored_snapshot = stored
        self._llm_cfg = merge_config(self._llm_base_cfg, stored)
        self.llm = build_client(self._llm_cfg)
        state = describe(self._llm_cfg)
        self.logger.info("narrator_llm_reconfigured", mode=state["mode"], provider=state["provider"], model=state["model"])

    async def _cached_ai_tags(self, payload: dict) -> Optional[list[str]]:
        if payload.get("mitre_techniques"):
            return None
        try:
            cached = await self.cache.get_json(AI_TAG_CACHE_KEY.format(fingerprint=incident_fingerprint(payload)))
        except Exception as exc:  # noqa: BLE001 - a cache miss, not a failure
            self.logger.warning("mitre_ai_cache_unavailable", error=str(exc))
            return None
        if not isinstance(cached, dict) or "techniques" not in cached:
            return None
        return normalize_technique_ids(cached.get("techniques"))

    async def _remember_ai_tags(self, payload: dict, techniques: list[str]) -> None:
        try:
            await self.cache.set_json(
                AI_TAG_CACHE_KEY.format(fingerprint=incident_fingerprint(payload)),
                {"techniques": techniques, "model": self._llm_cfg.get(f"llm_{self.llm.provider}_model", ""),
                 "at": datetime.utcnow().isoformat(), "by": "narrator"},
                ttl=AI_TAG_CACHE_TTL,
            )
        except Exception as exc:  # noqa: BLE001
            self.logger.warning("mitre_ai_cache_write_failed", error=str(exc))

    # ------------------------------------------------------------------
    # Core process hook
    # ------------------------------------------------------------------

    async def process(self, payload: dict) -> Optional[dict]:
        """Generate narrative and response plan for *payload*."""
        incident = Incident(**payload)

        # Which plugin executes each action type, resolved live: only
        # ENABLED plugins, honouring the operator's preference when two
        # declare the same type (e.g. block_ip on Wazuh and Fortinet).
        # The import-time map above is only the no-config-service fallback.
        self.action_providers = await resolve_action_providers(self.registry, self.config_service)
        self.planner.action_providers = self.action_providers

        narrative: Optional[str] = None
        response_plan: Optional[ResponsePlan] = None
        inferred_techniques: list[str] = []
        llm_extras: dict = {}

        # 1. Try LLM first when configured (settings saved from the UI apply here)
        await self._refresh_llm()
        if self.llm.is_configured:
            # Twins of an untagged incident share one MITRE answer: if this
            # event's fingerprint was already tagged (by this agent or the
            # backfill), the prompt gets those techniques as given and the
            # model does not re-infer them -- same event, same answer.
            cached_tags = await self._cached_ai_tags(payload)
            prompt_payload = payload if cached_tags is None else {**payload, "mitre_techniques": cached_tags}
            try:
                narrative, response_plan, inferred_techniques, llm_extras = await self._generate_with_llm(prompt_payload)
                if cached_tags is not None:
                    inferred_techniques = cached_tags
                elif narrative is not None and not payload.get("mitre_techniques"):
                    await self._remember_ai_tags(payload, inferred_techniques)
            except Exception as exc:  # noqa: BLE001
                self.logger.warning("llm_generation_failed", incident_id=incident.id, error=str(exc))

        # 2. Fallback to heuristic planner
        if narrative is None or response_plan is None:
            response_plan = self.planner.generate_plan(incident)
            narrative = response_plan.summary
            self.logger.info("narrator_fallback_heuristic", incident_id=incident.id)

        incident.narrative = narrative
        incident.response_plan = response_plan

        # The model's confidence rides on the incident when the LLM produced
        # the analysis (not on the heuristic fallback).
        if llm_extras.get("confidence") is not None:
            incident.confidence = llm_extras["confidence"]
            incident.confidence_reason = llm_extras.get("confidence_reason") or None

        # MITRE tagging by the model, ONLY for an incident the source left
        # untagged, and only with ids the reference matrix knows: the SIEM's
        # own mapping is never overwritten, and the provenance is recorded.
        if inferred_techniques and not incident.mitre_techniques:
            incident.mitre_techniques = inferred_techniques
            incident.mitre_techniques_source = "ai"
            self.logger.info("mitre_tagged_by_ai", incident_id=incident.id, techniques=inferred_techniques)

        # Promote the plan's actions into actions_executed entries: without
        # this, api/main.py's approve_action always sees an empty
        # actions_executed list and 400s with "No pending actions to
        # approve" -- nothing upstream of this agent ever populates it.
        # The initial status honours the plan's own automated /
        # approval_required flags (I7) instead of gating everything.
        # Configurable guardrails (agents/guardrails.py) are evaluated per
        # planned action, live from ConfigService -- a rule an operator
        # created a second ago applies here with no restart. They layer ON
        # TOP of the hardcoded DESTRUCTIVE_ACTIONS floor inside
        # _initial_status, which is evaluated whether or not any rule exists.
        if response_plan is not None:
            entries: list[ExecutedAction] = []
            escalate_rules: list[dict] = []
            # Which guardrail rules actually fired, deduplicated by rule id
            # across every planned action, so the incident detail can state
            # deterministically why an action is gated / the priority rose
            # (incident.security_controls -- see core.models.AppliedControl).
            controls: dict[str, dict] = {}
            for action in response_plan.actions:
                matched = await evaluate_guardrails(
                    self.config_service,
                    action_type=action.action_type,
                    category=incident.category,
                    priority=incident.priority,
                    risk_score=incident.risk_score,
                    # The account-scoped filter (agents/guardrails.py's
                    # ``sam_account_names``) is threaded in here as well as
                    # at dispatch time, so a require_approval/escalate rule
                    # written against a privileged account actually fires
                    # instead of silently never matching. Per reading 3 of
                    # that module's docstring, an action with no
                    # ``sam_account_name`` simply does not match such a rule.
                    sam_account_name=(action.parameters or {}).get("sam_account_name"),
                    # Likewise the IP-scoped list filter (guardrails'
                    # ``ip_lists``): a block/require_approval rule referencing
                    # a protected-IP/CIDR list fires on the action's target IP
                    # (``params["ip"]`` -- what plugins/*/action.py read).
                    ip_target=(action.parameters or {}).get("ip"),
                )
                entries.append(
                    ExecutedAction(action=action, status=_initial_status(action, matched))
                )
                escalate_rules.extend(matched)
                action_type_value = getattr(action.action_type, "value", action.action_type)
                for rule in matched:
                    rid = str(rule.get("id") or rule.get("name") or "")
                    slot = controls.setdefault(
                        rid,
                        {
                            "rule_id": rid,
                            "name": str(rule.get("name") or rid),
                            "effect": str(rule.get("effect") or ""),
                            "action_types": [],
                        },
                    )
                    if action_type_value and action_type_value not in slot["action_types"]:
                        slot["action_types"].append(str(action_type_value))
            incident.actions_executed = entries
            incident.security_controls = [AppliedControl(**c) for c in controls.values()]

            # "escalate_priority" is an INCIDENT-level effect, so it is
            # applied once here from every matching rule across all of the
            # plan's actions (highest target wins, never a downgrade) rather
            # than per action. Deliberately NOT fed back into the evaluation
            # above: every rule on this incident is judged against the
            # priority it was planned with, so the outcome cannot depend on
            # action order or on how many passes a cascade would take.
            self._apply_escalation(incident, escalate_rules)

        incident.status = IncidentStatus.IN_PROGRESS
        incident.updated_at = datetime.utcnow()

        # 3. Persist updated incident
        await self.cache.set_json(
            f"incident:{incident.id}", incident.model_dump(mode="json"), ttl=TTL_INCIDENT
        )
        await self.update_stage(incident.id, "execution")

        actions = response_plan.actions if response_plan else []
        self.logger.info(
            "narrative_created",
            incident_id=incident.id,
            mode="llm" if self.llm.is_configured else "heuristic",
            actions_planned=len(actions),
            automated_actions=sum(1 for a in actions if a.automated),
            approval_required=sum(1 for a in actions if a.approval_required),
        )

        return incident.model_dump(mode="json")

    def _apply_escalation(self, incident: Incident, matched_rules: list[dict]) -> None:
        """Raise *incident*'s priority per any matching ``escalate_priority``
        rule, BEFORE the incident is persisted/returned.

        No-op when no escalate rule matched, when the rule's target is not
        above the current priority (an escalate rule never downgrades), or
        when such a rule carries no target priority at all (meaningless --
        skipped and logged by ``agents.guardrails.escalation_target``; the
        API refuses to create one).
        """
        target = escalation_target(matched_rules, incident.priority)
        if target is None:
            return
        previous = incident.priority
        incident.priority = Priority(target)
        self.logger.info(
            "guardrail_escalated_priority",
            incident_id=incident.id,
            previous_priority=getattr(previous, "value", previous),
            new_priority=target,
            rules=[
                rule_label(r)
                for r in matched_rules
                if r.get("effect") == EFFECT_ESCALATE_PRIORITY
            ],
        )

    # ------------------------------------------------------------------
    # LLM generation
    # ------------------------------------------------------------------

    async def _generate_with_llm(self, payload: dict) -> Tuple[Optional[str], Optional[ResponsePlan], list[str], dict]:
        """Send a prompt to the LLM and parse the JSON response: narrative,
        plan, the MITRE technique ids the model inferred (validated against
        the reference matrix; empty unless the incident arrived untagged),
        and ``extras`` (confidence + its reason)."""
        prompt = LLMClient.build_narrator_prompt(payload)
        raw = await self.llm.generate(prompt)

        if not raw:
            return None, None, [], {}

        cleaned = raw.strip()
        # Strip markdown fences if present
        for prefix in ("```json", "```"):
            if cleaned.startswith(prefix):
                cleaned = cleaned[len(prefix):]
        if cleaned.endswith("```"):
            cleaned = cleaned[:-3]
        cleaned = cleaned.strip()

        try:
            data = json.loads(cleaned)
        except json.JSONDecodeError as exc:
            self.logger.warning("llm_json_parse_failed", error=str(exc), raw_preview=raw[:300])
            return None, None, [], {}

        narrative = data.get("narrative", "")
        plan_data = data.get("response_plan", {})
        if not narrative or not plan_data:
            return None, None, [], {}

        confidence = data.get("confidence")
        try:
            confidence = max(0, min(100, int(confidence))) if confidence is not None else None
        except (TypeError, ValueError):
            confidence = None
        extras = {"confidence": confidence, "confidence_reason": str(data.get("confidence_reason") or "").strip()}

        inferred: list[str] = []
        if not payload.get("mitre_techniques"):
            proposed = normalize_technique_ids(data.get("mitre_techniques"))
            inferred = [t for t in proposed if is_known_technique(t)][:3]
            if len(proposed) > len(inferred):
                self.logger.info(
                    "mitre_ai_unknown_ids_dropped",
                    incident_id=payload.get("id"),
                    dropped=[t for t in proposed if t not in inferred],
                )

        # Build actions from LLM JSON
        actions: list[ResponseAction] = []
        for item in plan_data.get("actions", []):
            # The LLM returns the enum NAME (e.g. "BLOCK_IP"); ActionType(...)
            # matches by VALUE ("block_ip"). Resolve by name first, then value.
            raw_type = str(item.get("action_type", "NOTIFY")).strip()
            try:
                action_type = ActionType[raw_type.upper()]
            except KeyError:
                try:
                    action_type = ActionType(raw_type.lower())
                except ValueError:
                    action_type = ActionType.NOTIFY

            # The LLM PROPOSES, it does not AUTHORIZE: a destructive action
            # always carries approval_required=True no matter what the
            # model said -- a field the model omits must never read as "run
            # this unattended".
            destructive = action_type in DESTRUCTIVE_ACTIONS
            approval_required = True if destructive else bool(item.get("approval_required", True))
            # Same runtime, registry-derived mapping the heuristic planner
            # uses (C1) -- no hardcoded vendor table.
            provider_id = self.action_providers.get(action_type.value)
            parameters = dict(item.get("parameters", {}))

            # An LLM-proposed DISABLE_USER/RESET_PASSWORD needs
            # sam_account_name, not a UPN target, for the AD plugin. Same
            # bounded UPN-prefix heuristic as agents/narrator_planner.py --
            # NOT real account resolution; see that module's comment and
            # core/models.py's ACCOUNT_RESOLUTION_* doc comments. Derived
            # from payload['user_context']['upn'] when present (the LLM
            # path only has the raw incident dict here, not the Incident
            # instance), falling back to leaving sam_account_name unset.
            if (
                action_type in (ActionType.DISABLE_USER, ActionType.RESET_PASSWORD)
                and "sam_account_name" not in parameters
            ):
                upn = (payload.get("user_context") or {}).get("upn")
                if upn:
                    parameters["sam_account_name"] = upn.split("@")[0]

            # Same reason (C4): the plugins read params["ip"]/
            # params["agent_id"], not the generic target, so an LLM-proposed
            # containment action is given the real incident field here
            # rather than dispatching with None.
            if action_type == ActionType.BLOCK_IP and not parameters.get("ip"):
                ip = payload.get("source_ip") or item.get("target")
                if ip:
                    parameters["ip"] = str(ip)
            if action_type == ActionType.ISOLATE_HOST and not parameters.get("agent_id"):
                endpoint = payload.get("agent_id") or item.get("target")
                if endpoint:
                    parameters["agent_id"] = str(endpoint)

            actions.append(
                ResponseAction(
                    action_type=action_type,
                    target=item.get("target", "soc@company.com"),
                    provider_id=provider_id,
                    parameters=parameters,
                    automated=bool(item.get("automated", True)),
                    approval_required=approval_required,
                    depends_on=item.get("depends_on", []),
                )
            )

        # Ensure NOTIFY is always present. Its provider_id comes from the
        # same registry-derived map as every other action (C1), so a
        # deployment that installs a notification plugin gets these routed
        # to it with no change here.
        if not any(a.action_type == ActionType.NOTIFY for a in actions):
            soc_target = self.config.get("soc_notification_email") or self.config.get(
                "smtp_default_to", "soc@localhost"
            )
            actions.insert(
                0,
                ResponseAction(
                    action_type=ActionType.NOTIFY,
                    target=soc_target,
                    provider_id=self.action_providers.get(ActionType.NOTIFY.value),
                    parameters={"target": soc_target},
                    automated=True,
                    approval_required=False,
                ),
            )

        response_plan = ResponsePlan(
            summary=plan_data.get("summary", "No summary"),
            actions=actions,
            estimated_time_minutes=plan_data.get("estimated_time_minutes", 30),
            manual_steps=plan_data.get("manual_steps", []),
        )

        return narrative, response_plan, inferred, extras
