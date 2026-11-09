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

Final-review fixes applied here (see
``.superpowers/sdd/2026-11-04-soc-l1-core-phase1/final-review-fix-report.md``):

- **C1**: ``provider_id`` comes from the live registry (via
  ``agents/plugin_lookup.build_action_provider_map``, passed in as
  ``registry``) instead of a hardcoded vendor map in ``core/models.py``. The
  old Wazuh-specific ``WAZUH_MANAGER_AGENT_ID = "000"`` sentinel is gone
  too: "does this incident identify something to act on?" is now a generic
  presence check on the field itself, so nothing under ``agents/`` encodes
  one SIEM's conventions.
- **C4**: actions carry REAL targets taken from the incident, never
  unresolved template strings like ``"{source_ip}"``. When the field an
  action needs is missing, the action is not emitted at all (a manual step
  explains the gap) -- emitting an action that is guaranteed to dispatch
  with a ``None`` target is worse than not planning it.
"""

from __future__ import annotations

from typing import List, Optional

from agents.plugin_lookup import build_action_provider_map
from core.models import (
    ActionType,
    Incident,
    IncidentCategory,
    Priority,
    ResponseAction,
    ResponsePlan,
)


# Same Spanish labels the UI's PRIORITY_LABEL (incidents.html) already
# uses, kept in sync by hand since the enum lives in core/models.py and
# nothing here imports JS. Used only by _build_summary's narrative text.
_PRIORITY_LABEL_ES = {
    Priority.CRITICAL.value: "Crítica",
    Priority.HIGH.value: "Alta",
    Priority.MEDIUM.value: "Media",
    Priority.LOW.value: "Baja",
}


def _has_endpoint(incident: Incident) -> bool:
    """Whether the incident identifies an endpoint to act on.

    A generic presence check on ``agent_id``, deliberately with no
    knowledge of any particular SIEM's sentinel values: an alert that
    reaches a collector directly (syslog from a firewall, an identity
    provider) carries no endpoint identifier, and host-side containment
    cannot be aimed at anything.
    """
    return bool(str(getattr(incident, "agent_id", "") or "").strip())


def _source_ip(incident: Incident) -> str:
    """The incident's source IP as a non-empty string, or ``""``."""
    return str(getattr(incident, "source_ip", "") or "").strip()


def _agent_id(incident: Incident) -> str:
    """The incident's endpoint identifier as a non-empty string, or ``""``."""
    return str(getattr(incident, "agent_id", "") or "").strip()


_NO_ENDPOINT_STEP = (
    "This alert does not identify an endpoint (it reached the SIEM via "
    "syslog, without an agent): identify which host the activity "
    "originated from before containing anything on the endpoint side"
)
_NO_SOURCE_IP_STEP = (
    "This alert carries no source IP, so no network block was planned: "
    "establish where the activity came from before trying to contain it "
    "at the network layer"
)


class ResponsePlanner:
    """Generates category-aware response plans for enriched incidents."""

    def __init__(
        self,
        soc_email: str = "soc@localhost",
        security_leads_email: str = "",
        registry: Optional[dict] = None,
    ) -> None:
        self.soc_email = soc_email
        self.security_leads_email = security_leads_email
        # ActionType value -> plugin id, built from the plugin manifests in
        # *registry* (C1). Empty when no registry is wired: planned actions
        # then carry provider_id=None, which ExecutorAgent reports as
        # "no action plugin registered" rather than dispatching blindly.
        self.action_providers = build_action_provider_map(registry)

    def _provider_for(self, action_type: ActionType) -> Optional[str]:
        """Plugin id that executes *action_type*, or ``None`` if none does."""
        return self.action_providers.get(action_type.value)

    @property
    def effective_security_leads_email(self) -> str:
        """Resolved security-leads recipient (falls back to the SOC email)."""
        return self.security_leads_email or self.soc_email

    # ------------------------------------------------------------------
    # Action builders
    # ------------------------------------------------------------------
    #
    # Each returns None when the incident does not carry the field the
    # action would have to act on (C4): an action with a missing target
    # would reach the vendor with ``None`` and be recorded as a success or
    # a cryptic failure. Not planning it, and saying why in a manual step,
    # is the honest outcome.

    def _notify_action(self, target: str) -> ResponseAction:
        """A notification to *target*: never gated, always routed by registry.

        ``provider_id`` is resolved here like every other action's (C1). No
        plugin in this phase declares ``notify``, so it is normally ``None``
        -- but a deployment that installs a notification plugin declaring
        ``action_types: [notify]`` gets these routed to it with no change
        here, which is the whole point of the registry-derived mapping.
        """
        return ResponseAction(
            action_type=ActionType.NOTIFY,
            target=target,
            provider_id=self._provider_for(ActionType.NOTIFY),
            parameters={"target": target},
            automated=True,
            approval_required=False,
        )

    def _ticket_action(self, target: str) -> Optional[ResponseAction]:
        """A ticket in the *target* system, ONLY when a ticketing plugin is
        enabled to execute it. Creating a ticket is OPTIONAL: many clients have
        no ticketer, so with no provider the planner does not emit a dead
        ``create_ticket`` action (it would just fail at dispatch with "no
        plugin registered"). Same registry routing as the other builders."""
        provider = self._provider_for(ActionType.CREATE_TICKET)
        if not provider:
            return None
        return ResponseAction(
            action_type=ActionType.CREATE_TICKET,
            target=target,
            provider_id=provider,
            parameters={"target": target},
            automated=True,
            approval_required=False,
        )

    def _block_ip_action(
        self, incident: Incident, *, automated: bool, approval_required: bool
    ) -> Optional[ResponseAction]:
        """BLOCK_IP against the incident's real source IP."""
        ip = _source_ip(incident)
        if not ip:
            return None
        return ResponseAction(
            action_type=ActionType.BLOCK_IP,
            target=ip,
            provider_id=self._provider_for(ActionType.BLOCK_IP),
            # The action plugin reads params["ip"] (see
            # plugins/wazuh/action.py); target alone never reached it.
            parameters={"ip": ip},
            automated=automated,
            approval_required=approval_required,
        )

    def _isolate_host_action(
        self, incident: Incident, *, automated: bool, approval_required: bool
    ) -> Optional[ResponseAction]:
        """ISOLATE_HOST against the incident's real endpoint identifier."""
        agent_id = _agent_id(incident)
        if not agent_id:
            return None
        return ResponseAction(
            action_type=ActionType.ISOLATE_HOST,
            target=agent_id,
            provider_id=self._provider_for(ActionType.ISOLATE_HOST),
            # The action plugin reads params["agent_id"].
            parameters={"agent_id": agent_id},
            automated=automated,
            approval_required=approval_required,
        )

    def _quarantine_file_action(self, incident: Incident) -> Optional[ResponseAction]:
        """QUARANTINE_FILE on the incident's endpoint (no backing plugin yet)."""
        agent_id = _agent_id(incident)
        if not agent_id:
            return None
        return ResponseAction(
            action_type=ActionType.QUARANTINE_FILE,
            target=agent_id,
            provider_id=self._provider_for(ActionType.QUARANTINE_FILE),
            parameters={"agent_id": agent_id},
            automated=True,
            approval_required=True,
        )

    def _identity_action(
        self,
        incident: Incident,
        action_type: ActionType,
        *,
        automated: bool,
        approval_required: bool,
    ) -> Optional[ResponseAction]:
        """DISABLE_USER / RESET_PASSWORD against the resolved directory user.

        Requires ``incident.user_context`` -- without a resolved identity
        there is nothing to act on, and acting on the raw login string from
        the log risks hitting an unrelated account (see
        ``core/models.py``'s ``ACCOUNT_RESOLUTION_*`` comments).
        """
        user_context = getattr(incident, "user_context", None)
        upn = str(getattr(user_context, "upn", "") or "").strip() if user_context else ""
        if not upn:
            return None
        return ResponseAction(
            action_type=action_type,
            target=upn,
            provider_id=self._provider_for(action_type),
            # Best-effort heuristic, NOT real account resolution: UPN prefix
            # == sAMAccountName is the common/default AD convention (see
            # ACCOUNT_RESOLUTION_EXACT/ACCOUNT_RESOLUTION_CLOUD_ONLY in
            # core/models.py). A real lookup with mismatch detection is out
            # of scope here; a mismatched or non-existent sam is handled
            # safely downstream -- plugins/ad/action.py returns ok=False
            # rather than raising when it isn't found.
            parameters={"sam_account_name": upn.split("@")[0]},
            automated=automated,
            approval_required=approval_required,
        )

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
        # Set when a category branch wanted a containment action but the
        # incident carried no field to aim it at -- turned into a manual
        # step below instead of an unaimable action.
        skipped_host_action = False
        skipped_ip_block = False

        def add(action: Optional[ResponseAction], *, host: bool = False, ip: bool = False) -> None:
            nonlocal skipped_host_action, skipped_ip_block
            if action is not None:
                actions.append(action)
                return
            if host:
                skipped_host_action = True
            if ip:
                skipped_ip_block = True

        # Every incident starts with a SOC notification
        actions.append(self._notify_action(self.soc_email))

        # --------------------------------------------------------------
        # Category-specific branching
        # --------------------------------------------------------------

        if incident.category == IncidentCategory.BRUTE_FORCE:
            if incident.priority in (Priority.HIGH, Priority.CRITICAL):
                add(
                    self._block_ip_action(
                        incident,
                        automated=True,
                        approval_required=incident.priority != Priority.CRITICAL,
                    ),
                    ip=True,
                )
                add(
                    self._identity_action(
                        incident,
                        ActionType.DISABLE_USER,
                        automated=True,
                        approval_required=True,
                    )
                )
                estimated_time = 30
            else:
                manual_steps.append("Monitor for additional failed login attempts")
                estimated_time = 60

        elif incident.category == IncidentCategory.UNAUTHORIZED_ACCESS:
            add(
                self._isolate_host_action(
                    incident,
                    automated=True,
                    approval_required=incident.priority != Priority.CRITICAL,
                ),
                host=True,
            )
            if incident.user_context and incident.user_context.is_privileged:
                add(
                    self._identity_action(
                        incident,
                        ActionType.RESET_PASSWORD,
                        automated=False,
                        approval_required=True,
                    )
                )
                manual_steps.append("Verify privileged account activity with user directly")
            estimated_time = 45

        elif incident.category == IncidentCategory.MALWARE:
            add(
                self._isolate_host_action(
                    incident,
                    automated=incident.priority == Priority.CRITICAL,
                    approval_required=incident.priority != Priority.CRITICAL,
                ),
                host=True,
            )
            add(self._quarantine_file_action(incident), host=True)
            estimated_time = 60

        elif incident.category == IncidentCategory.DATA_EXFILTRATION:
            add(
                self._isolate_host_action(incident, automated=False, approval_required=True),
                host=True,
            )
            add(
                self._block_ip_action(incident, automated=True, approval_required=True),
                ip=True,
            )
            manual_steps.append("Initiate data loss assessment procedure")
            manual_steps.append("Notify legal/compliance team")
            estimated_time = 120

        elif incident.category == IncidentCategory.INTRUSION:
            add(
                self._isolate_host_action(
                    incident,
                    automated=incident.priority == Priority.CRITICAL,
                    approval_required=incident.priority != Priority.CRITICAL,
                ),
                host=True,
            )
            add(
                self._block_ip_action(incident, automated=True, approval_required=False),
                ip=True,
            )
            estimated_time = 30

        elif incident.category in (IncidentCategory.ANOMALY, IncidentCategory.SUSPICIOUS_ACTIVITY):
            if incident.priority in (Priority.HIGH, Priority.CRITICAL):
                actions.append(self._notify_action(self.effective_security_leads_email))
                actions.append(self._ticket_action("jira"))
            else:
                manual_steps.append("Include in daily security digest for review")
            estimated_time = 20

        elif incident.category == IncidentCategory.POLICY_VIOLATION:
            actions.append(self._ticket_action("servicedesk"))
            if incident.user_context:
                actions.append(
                    self._notify_action(
                        incident.user_context.manager or incident.user_context.upn
                    )
                )
            estimated_time = 15

        # The branches above assume the incident identifies what to contain.
        # Alerts that arrive via syslog (a firewall, an identity provider)
        # carry no endpoint; some carry no source IP either. Those actions
        # were never emitted (see the builders above) -- say so here, so the
        # gap reaches a human instead of becoming an action that dispatches
        # against nothing.
        if skipped_host_action and not _has_endpoint(incident):
            manual_steps.append(_NO_ENDPOINT_STEP)
        if skipped_ip_block and not _source_ip(incident):
            manual_steps.append(_NO_SOURCE_IP_STEP)

        # Creating a ticket is optional: ``_ticket_action`` returns None when no
        # ticketing plugin is enabled, and the notify/ticket branches append it
        # directly (not through ``add``), so drop any None before the plan.
        actions = [action for action in actions if action is not None]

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
        """Compose a human-readable narrative paragraph for *incident*.

        Spanish, to match the rest of the panel (the source fork's version
        of this method was English prose -- fine there, but every other
        string an analyst sees in this app is Spanish, so an English
        narrative read as broken/untranslated, not as a stylistic choice).
        Priority uses the same Spanish labels as the UI's own
        ``PRIORITY_LABEL`` (incidents.html); category is left as its raw
        enum value, same as everywhere else in this app -- no Spanish
        mapping for it exists anywhere, client or server side.
        """
        priority_es = _PRIORITY_LABEL_ES.get(incident.priority.value, incident.priority.value)
        parts = [f"Incidente {incident.id}: {incident.title}"]

        if incident.threat_intel and incident.threat_intel.is_malicious:
            parts.append(
                f"Origen identificado como malicioso "
                f"(confianza: {incident.threat_intel.confidence_score}%) "
                f"según {incident.threat_intel.source}."
            )

        if incident.source_geo:
            parts.append(
                f"Origen geográfico: {incident.source_geo.city}, "
                f"{incident.source_geo.country} "
                f"({incident.source_geo.isp})."
            )

        if incident.user_context:
            user = incident.user_context
            priv = "privilegiada" if user.is_privileged else "estándar"
            mfa = "habilitado" if user.mfa_enabled else "deshabilitado"
            parts.append(
                f"Usuario afectado: {user.display_name} "
                f"({user.department}, cuenta {priv}, "
                f"MFA: {mfa})."
            )

        actor = getattr(incident, "actor", None)
        if actor:
            actor_line = f"Actor: {actor}"
            actor_ctx = getattr(incident, "actor_context", None)
            if actor_ctx:
                priv = "privilegiada" if actor_ctx.is_privileged else "estándar"
                actor_line += f" ({actor_ctx.display_name}, cuenta {priv})"
            parts.append(actor_line + ".")

        parts.append(f"Prioridad: {priority_es} | Categoría: {incident.category.value}")
        parts.append(
            f"Acciones planificadas: {len(actions)} "
            f"({sum(1 for a in actions if a.automated)} automáticas, "
            f"{sum(1 for a in actions if a.approval_required)} requieren aprobación)"
        )

        return " ".join(parts)
