"""
Response plan generator (heuristic fallback for the NarratorAgent).

Builds a :class:`ResponsePlan` tailored to the incident's category and
priority. Each plan contains a narrative summary, a list of automated /
semi-automated :class:`ResponseAction` items, manual steps, and a time
estimate.

Ported from the source fork's ``agents/narrator/planner.py``. Deviations:

- The source reads notification recipients from a global
  ``config.settings.Settings()`` singleton (``effective_soc_email`` /
  ``effective_security_leads_email``, SMTP branding config). That module
  does not exist in this repo (Task 4 removed the unused
  ``pydantic-settings`` dependency). ``ResponsePlanner`` now takes
  ``soc_email``/``security_leads_email`` as constructor parameters instead,
  with ``effective_security_leads_email`` falling back to ``soc_email`` --
  the same resolution the original settings properties did.
- The client-specific "known VPN attacker rule IDs -> deterministic
  FortiGate auto-block" branch (``_VPN_ATTACKER_RULES = {"100200", "100201",
  "100210"}``, tied to that deployment's custom Wazuh rule numbering) is
  dropped. The rest of the category-based planning logic is unchanged.
- ``WAZUH_MANAGER_AGENT_ID`` ("000", Wazuh's convention for "the manager
  received this directly, not an agent on an endpoint") is kept as a local
  module constant rather than added to ``core/constants.py``: Task 1
  deliberately scoped ``core/constants.py`` to vendor-agnostic constants
  only, dropping SIEM-specific agent ids as explicitly out of scope there.
"""

from __future__ import annotations

from typing import List

from core.models import (
    ACTION_TYPE_PROVIDER_IDS,
    ActionType,
    Incident,
    IncidentCategory,
    Priority,
    ResponseAction,
    ResponsePlan,
)

# Wazuh's convention: anything that reaches the manager directly (syslog
# sources with no installed agent -- a firewall, an identity provider) is
# tagged with this agent id. It identifies the COLLECTOR, not the endpoint
# the incident is about.
WAZUH_MANAGER_AGENT_ID = "000"

# Actions that run against an installed endpoint agent.
_HOST_ACTIONS = {ActionType.ISOLATE_HOST, ActionType.QUARANTINE_FILE}


def _has_endpoint(incident: Incident) -> bool:
    """Whether the incident points at an endpoint that runs an agent.

    ``WAZUH_MANAGER_AGENT_ID`` is the manager itself -- the collector that
    RECEIVED the alert, not the host it is about. Everything ingested via
    syslog arrives with that id.
    """
    agent = str(getattr(incident, "agent_id", "") or "").strip()
    return bool(agent) and agent != WAZUH_MANAGER_AGENT_ID


class ResponsePlanner:
    """Generates category-aware response plans for enriched incidents."""

    def __init__(self, soc_email: str = "soc@localhost", security_leads_email: str = "") -> None:
        self.soc_email = soc_email
        self.security_leads_email = security_leads_email

    @property
    def effective_security_leads_email(self) -> str:
        """Resolved security-leads recipient (falls back to the SOC email)."""
        return self.security_leads_email or self.soc_email

    def generate_plan(self, incident: Incident) -> ResponsePlan:
        """Create a :class:`ResponsePlan` for *incident*.

        The plan includes:
        - A plain-language narrative summary.
        - A list of response actions (some automated, some approval-gated).
        - Human-only manual steps where automation is insufficient.
        - A rough time estimate for full resolution.
        """
        actions: List[ResponseAction] = []
        manual_steps: List[str] = []
        estimated_time = 15

        # Every incident starts with a SOC notification
        actions.append(
            ResponseAction(
                action_type=ActionType.NOTIFY,
                target=self.soc_email,
                automated=True,
                approval_required=False,
            )
        )

        # --------------------------------------------------------------
        # Category-specific branching
        # --------------------------------------------------------------

        if incident.category == IncidentCategory.BRUTE_FORCE:
            if incident.priority in (Priority.HIGH, Priority.CRITICAL):
                actions.append(
                    ResponseAction(
                        action_type=ActionType.BLOCK_IP,
                        target="{source_ip}",
                        provider_id=ACTION_TYPE_PROVIDER_IDS.get(ActionType.BLOCK_IP),
                        automated=True,
                        approval_required=incident.priority != Priority.CRITICAL,
                    )
                )
                if incident.user_context:
                    actions.append(
                        ResponseAction(
                            action_type=ActionType.DISABLE_USER,
                            target=incident.user_context.upn,
                            provider_id=ACTION_TYPE_PROVIDER_IDS.get(ActionType.DISABLE_USER),
                            # Best-effort heuristic, NOT real account resolution:
                            # UPN prefix == sAMAccountName is the common/default
                            # AD convention (see ACCOUNT_RESOLUTION_EXACT/
                            # ACCOUNT_RESOLUTION_CLOUD_ONLY in core/models.py). A
                            # real lookup is out of scope here; a mismatched or
                            # non-existent sam is handled safely downstream --
                            # plugins/ad/action.py's disable_user returns
                            # ok=False rather than raising when it isn't found.
                            parameters={
                                "sam_account_name": incident.user_context.upn.split("@")[0]
                            },
                            automated=True,
                            approval_required=True,
                        )
                    )
                estimated_time = 30
            else:
                manual_steps.append("Monitor for additional failed login attempts")
                estimated_time = 60

        elif incident.category == IncidentCategory.UNAUTHORIZED_ACCESS:
            actions.append(
                ResponseAction(
                    action_type=ActionType.ISOLATE_HOST,
                    target="{agent_id}",
                    provider_id=ACTION_TYPE_PROVIDER_IDS.get(ActionType.ISOLATE_HOST),
                    automated=True,
                    approval_required=incident.priority != Priority.CRITICAL,
                )
            )
            if incident.user_context and incident.user_context.is_privileged:
                actions.append(
                    ResponseAction(
                        action_type=ActionType.RESET_PASSWORD,
                        target=incident.user_context.upn,
                        provider_id=ACTION_TYPE_PROVIDER_IDS.get(ActionType.RESET_PASSWORD),
                        # Same bounded UPN-prefix heuristic as DISABLE_USER
                        # above -- not real account resolution; see the
                        # comment there and core/models.py's
                        # ACCOUNT_RESOLUTION_* doc comments.
                        parameters={
                            "sam_account_name": incident.user_context.upn.split("@")[0]
                        },
                        automated=False,
                        approval_required=True,
                    )
                )
                manual_steps.append("Verify privileged account activity with user directly")
            estimated_time = 45

        elif incident.category == IncidentCategory.MALWARE:
            actions.append(
                ResponseAction(
                    action_type=ActionType.ISOLATE_HOST,
                    target="{agent_id}",
                    provider_id=ACTION_TYPE_PROVIDER_IDS.get(ActionType.ISOLATE_HOST),
                    automated=incident.priority == Priority.CRITICAL,
                    approval_required=incident.priority != Priority.CRITICAL,
                )
            )
            actions.append(
                ResponseAction(
                    action_type=ActionType.QUARANTINE_FILE,
                    target="{agent_id}",
                    automated=True,
                    approval_required=True,
                )
            )
            estimated_time = 60

        elif incident.category == IncidentCategory.DATA_EXFILTRATION:
            actions.append(
                ResponseAction(
                    action_type=ActionType.ISOLATE_HOST,
                    target="{agent_id}",
                    provider_id=ACTION_TYPE_PROVIDER_IDS.get(ActionType.ISOLATE_HOST),
                    automated=False,
                    approval_required=True,
                )
            )
            actions.append(
                ResponseAction(
                    action_type=ActionType.BLOCK_IP,
                    target="{source_ip}",
                    provider_id=ACTION_TYPE_PROVIDER_IDS.get(ActionType.BLOCK_IP),
                    automated=True,
                    approval_required=True,
                )
            )
            manual_steps.append("Initiate data loss assessment procedure")
            manual_steps.append("Notify legal/compliance team")
            estimated_time = 120

        elif incident.category == IncidentCategory.INTRUSION:
            actions.append(
                ResponseAction(
                    action_type=ActionType.ISOLATE_HOST,
                    target="{agent_id}",
                    provider_id=ACTION_TYPE_PROVIDER_IDS.get(ActionType.ISOLATE_HOST),
                    automated=incident.priority == Priority.CRITICAL,
                    approval_required=incident.priority != Priority.CRITICAL,
                )
            )
            actions.append(
                ResponseAction(
                    action_type=ActionType.BLOCK_IP,
                    target="{source_ip}",
                    provider_id=ACTION_TYPE_PROVIDER_IDS.get(ActionType.BLOCK_IP),
                    automated=True,
                    approval_required=False,
                )
            )
            estimated_time = 30

        elif incident.category in (IncidentCategory.ANOMALY, IncidentCategory.SUSPICIOUS_ACTIVITY):
            if incident.priority in (Priority.HIGH, Priority.CRITICAL):
                actions.append(
                    ResponseAction(
                        action_type=ActionType.NOTIFY,
                        target=self.effective_security_leads_email,
                        automated=True,
                        approval_required=False,
                    )
                )
                actions.append(
                    ResponseAction(
                        action_type=ActionType.CREATE_TICKET,
                        target="jira",
                        automated=True,
                        approval_required=False,
                    )
                )
            else:
                manual_steps.append("Include in daily security digest for review")
            estimated_time = 20

        elif incident.category == IncidentCategory.POLICY_VIOLATION:
            actions.append(
                ResponseAction(
                    action_type=ActionType.CREATE_TICKET,
                    target="servicedesk",
                    automated=True,
                    approval_required=False,
                )
            )
            if incident.user_context:
                actions.append(
                    ResponseAction(
                        action_type=ActionType.NOTIFY,
                        target=(incident.user_context.manager or incident.user_context.upn),
                        automated=True,
                        approval_required=False,
                    )
                )
            estimated_time = 15

        # The branches above assume an endpoint with an agent behind the
        # incident. Alerts that arrive via syslog (a firewall, an identity
        # provider) have none -- proposing "isolate the host" on one of
        # those points at the SIEM's own collector.
        if not _has_endpoint(incident):
            hostless = [a for a in actions if a.action_type in _HOST_ACTIONS]
            if hostless:
                dropped_ids = {id(a) for a in hostless}
                actions = [a for a in actions if id(a) not in dropped_ids]
                manual_steps.append(
                    "This alert does not identify an endpoint (it reached the "
                    "SIEM via syslog, without an agent): identify which host the "
                    "activity originated from before containing anything on the "
                    "endpoint side"
                )

        # Build narrative summary
        summary = self._build_summary(incident, actions)

        return ResponsePlan(
            summary=summary,
            actions=actions,
            estimated_time_minutes=estimated_time,
            manual_steps=manual_steps,
        )

    # ------------------------------------------------------------------
    # Summary builder
    # ------------------------------------------------------------------

    @staticmethod
    def _build_summary(incident: Incident, actions: List[ResponseAction]) -> str:
        """Compose a human-readable narrative paragraph for *incident*."""
        parts = [f"Incident {incident.id}: {incident.title}"]

        if incident.threat_intel and incident.threat_intel.is_malicious:
            parts.append(
                f"Source identified as malicious "
                f"(confidence: {incident.threat_intel.confidence_score}%) "
                f"by {incident.threat_intel.source}."
            )

        if incident.source_geo:
            parts.append(
                f"Origin: {incident.source_geo.city}, "
                f"{incident.source_geo.country} "
                f"({incident.source_geo.isp})."
            )

        if incident.user_context:
            user = incident.user_context
            priv = "PRIVILEGED" if user.is_privileged else "standard"
            parts.append(
                f"Target user: {user.display_name} "
                f"({user.department}, {priv} account, "
                f"MFA: {'enabled' if user.mfa_enabled else 'disabled'})."
            )

        actor = getattr(incident, "actor", None)
        if actor:
            actor_line = f"Actor: {actor}"
            actor_ctx = getattr(incident, "actor_context", None)
            if actor_ctx:
                priv = "PRIVILEGED" if actor_ctx.is_privileged else "standard"
                actor_line += f" ({actor_ctx.display_name}, {priv} account)"
            parts.append(actor_line + ".")

        parts.append(f"Priority: {incident.priority.value} | Category: {incident.category.value}")
        parts.append(
            f"Planned actions: {len(actions)} "
            f"({sum(1 for a in actions if a.automated)} automated, "
            f"{sum(1 for a in actions if a.approval_required)} require approval)"
        )

        return " ".join(parts)
