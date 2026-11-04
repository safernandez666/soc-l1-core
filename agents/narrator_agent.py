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
"""

from __future__ import annotations

import json
from datetime import datetime
from typing import Optional, Tuple

from core.cache import RedisClient
from core.constants import QUEUE_EXECUTION, QUEUE_NARRATION, TTL_INCIDENT
from core.llm_client import LLMClient
from core.message_broker import BrokerClient
from core.models import (
    ACTION_TYPE_PROVIDER_IDS,
    DESTRUCTIVE_ACTIONS,
    ActionType,
    ExecutedAction,
    Incident,
    IncidentStatus,
    ResponseAction,
    ResponsePlan,
)

from core.base_agent import BaseAgent
from agents.narrator_planner import ResponsePlanner


class NarratorAgent(BaseAgent):
    """Pipeline stage 3 -- LLM-powered narration & response planning."""

    name = "narrator"
    input_queue = QUEUE_NARRATION
    output_queue = QUEUE_EXECUTION

    def __init__(
        self,
        broker: BrokerClient,
        cache: RedisClient,
        config: Optional[dict] = None,
    ) -> None:
        super().__init__(broker, cache, config)
        cfg = self.config
        self.planner = ResponsePlanner(
            soc_email=cfg.get("soc_notification_email") or cfg.get("smtp_default_to", "soc@localhost"),
            security_leads_email=cfg.get("security_leads_email", ""),
        )

        self.llm = LLMClient(
            provider=cfg.get("llm_provider", "ollama"),
            ollama_url=cfg.get("llm_ollama_url", "http://localhost:11434"),
            ollama_model=cfg.get("llm_ollama_model", "llama3.2"),
            openai_api_key=cfg.get("llm_openai_api_key", ""),
            openai_model=cfg.get("llm_openai_model", "gpt-4o"),
            openai_base_url=cfg.get("llm_openai_base_url", "https://api.openai.com/v1"),
            openrouter_api_key=cfg.get("llm_openrouter_api_key", ""),
            openrouter_model=cfg.get("llm_openrouter_model", "anthropic/claude-sonnet-4-20250514"),
            anthropic_api_key=cfg.get("llm_anthropic_api_key", ""),
            anthropic_model=cfg.get("llm_anthropic_model", "claude-sonnet-4-20250514"),
            temperature=float(cfg.get("llm_temperature", 0.3)),
            max_tokens=int(cfg.get("llm_max_tokens", 2000)),
            timeout=int(cfg.get("llm_timeout", 60)),
        )

        mode = "llm" if self.llm.is_configured else "heuristic"
        self.logger.info("narrator_init", mode=mode, provider=getattr(self.llm, "provider", None))

    # ------------------------------------------------------------------
    # Core process hook
    # ------------------------------------------------------------------

    async def process(self, payload: dict) -> Optional[dict]:
        """Generate narrative and response plan for *payload*."""
        incident = Incident(**payload)

        narrative: Optional[str] = None
        response_plan: Optional[ResponsePlan] = None

        # 1. Try LLM first when configured
        if self.llm.is_configured:
            try:
                narrative, response_plan = await self._generate_with_llm(payload)
            except Exception as exc:  # noqa: BLE001
                self.logger.warning("llm_generation_failed", incident_id=incident.id, error=str(exc))

        # 2. Fallback to heuristic planner
        if narrative is None or response_plan is None:
            response_plan = self.planner.generate_plan(incident)
            narrative = response_plan.summary
            self.logger.info("narrator_fallback_heuristic", incident_id=incident.id)

        incident.narrative = narrative
        incident.response_plan = response_plan

        # Promote the plan's actions into pending-approval entries: without
        # this, api/main.py's approve_action always sees an empty
        # actions_executed list and 400s with "No pending actions to
        # approve" -- nothing upstream of this agent ever populates it.
        if response_plan is not None:
            incident.actions_executed = [
                ExecutedAction(action=action, status="pending_approval")
                for action in response_plan.actions
            ]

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

    # ------------------------------------------------------------------
    # LLM generation
    # ------------------------------------------------------------------

    async def _generate_with_llm(self, payload: dict) -> Tuple[Optional[str], Optional[ResponsePlan]]:
        """Send a prompt to the LLM and parse the JSON response."""
        prompt = LLMClient.build_narrator_prompt(payload)
        raw = await self.llm.generate(prompt)

        if not raw:
            return None, None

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
            return None, None

        narrative = data.get("narrative", "")
        plan_data = data.get("response_plan", {})
        if not narrative or not plan_data:
            return None, None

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
            provider_id = ACTION_TYPE_PROVIDER_IDS.get(action_type)
            parameters = dict(item.get("parameters", {}))

            # An LLM-proposed DISABLE_USER/RESET_PASSWORD needs a
            # provider_id too (same mapping as the heuristic planner), and
            # the AD plugin needs sam_account_name, not a UPN target. Same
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

        # Ensure NOTIFY is always present
        if not any(a.action_type == ActionType.NOTIFY for a in actions):
            actions.insert(
                0,
                ResponseAction(
                    action_type=ActionType.NOTIFY,
                    target="soc@company.com",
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

        return narrative, response_plan
