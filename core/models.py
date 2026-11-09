"""Shared pydantic data models for the pipeline.

Ported from the source fork's ``shared/models.py`` (600 lines), trimmed to
only what Task 5's ported agents (``agents/triage_agent.py``,
``agents/narrator_agent.py`` and their dependencies: ``triage_scorer.py``,
``narrator_planner.py``, ``core/llm_client.py``) actually need. See
task-5-report.md for the full included/excluded rationale.

This also resolves Task 2's deferred forward-reference debt for
``Alert``/``Incident``/``ResponseAction``/``ExecutedAction``: ``plugins/base.py``
referenced these as bare forward-ref strings under
``from __future__ import annotations`` because no task had defined them yet.
They are real classes now, and ``plugins/base.py`` imports them under
``TYPE_CHECKING`` (final-review fix I1).

Deliberately EXCLUDED from this port (none of the ported agents need them):
- ``UserActivity`` / ``EventContext`` -- these described the OLD
  ``EnrichmentAgent``'s Wazuh-indexer/Entra-ID activity-baseline enrichment,
  which Task 5 replaces with a fresh, generic, dict-based ``EnrichmentAgent``
  (see ``agents/enrichment_agent.py``). ``plugins/wazuh/enricher.py`` already
  defines its own local, unrelated ``UserActivity``/``EventContext``
  dataclasses for its own internal use.
- Confidence-scoring fields (``confianza*`` on ``Incident``) and
  ``NON_IDENTITY_ACCOUNT_RESOLUTIONS`` -- these back ``shared/confidence_scorer.py``
  and the old ``ExecutorAgent``'s identity-guardrail logic, neither of which
  this task ports (the new ``ExecutorAgent`` dispatches through
  ``ActionPlugin.execute()`` dicts, not this model).
- ``ALWAYS_HUMAN_ACTIONS`` -- an old-``ExecutorAgent``-only authorization
  concept; the new ``ExecutorAgent`` doesn't consume ``core.models`` at all.
- ``tags``, ``deduplicated``, ``duplicate_of``, ``assigned_to`` on
  ``Incident`` -- unused by any ported agent.
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Annotated, Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field, PlainSerializer, computed_field


def _iso_utc(value: datetime) -> Any:
    """Serialize a datetime to ISO-8601 with an explicit UTC offset.

    The pipeline generates timestamps in UTC (``datetime.utcnow()``) but a
    naive ISO string (no offset) is misread as local time by some JSON
    consumers. Naive values are assumed to be UTC here and get a ``+00:00``
    suffix so every consumer reads an unambiguous instant. Applied on JSON
    dumps only; ``mode="python"`` keeps the native datetime for internal use.
    """
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.isoformat()


# A datetime that always serializes to JSON carrying an explicit UTC offset.
UtcDateTime = Annotated[datetime, PlainSerializer(_iso_utc, when_used="json")]


# ---------------------------------------------------------------------------
# Enumerations
# ---------------------------------------------------------------------------


class AlertStatus(str, Enum):
    """Pipeline processing status for an alert."""

    NEW = "new"
    TRIAGING = "triaging"
    ENRICHING = "enriching"
    ANALYZING = "analyzing"
    EXECUTING = "executing"
    CONTAINED = "contained"
    RESOLVED = "resolved"
    CLOSED = "closed"


class Priority(str, Enum):
    """Incident priority levels."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class IncidentStatus(str, Enum):
    """Incident lifecycle status."""

    OPEN = "open"
    IN_PROGRESS = "in_progress"
    CONTAINED = "contained"
    RESOLVED = "resolved"
    CLOSED = "closed"


class IncidentCategory(str, Enum):
    """Incident classification categories."""

    MALWARE = "malware"
    INTRUSION = "intrusion"
    POLICY_VIOLATION = "policy_violation"
    ANOMALY = "anomaly"
    UNAUTHORIZED_ACCESS = "unauthorized_access"
    DATA_EXFILTRATION = "data_exfiltration"
    BRUTE_FORCE = "brute_force"
    SUSPICIOUS_ACTIVITY = "suspicious_activity"


class ActionType(str, Enum):
    """Available response action types."""

    ISOLATE_HOST = "isolate_host"
    BLOCK_IP = "block_ip"
    DISABLE_USER = "disable_user"
    RESET_PASSWORD = "reset_password"
    NOTIFY = "notify"
    QUARANTINE_FILE = "quarantine_file"
    CREATE_TICKET = "create_ticket"
    ESCALATE = "escalate"


# NOTE: there is deliberately NO ``ActionType -> provider_id`` table in this
# module. Which plugin backs which action type is not core-model knowledge:
# each plugin declares its own supported action types in its manifest
# (``action_types`` in ``plugins/<id>/plugin.yaml``) and the mapping is built
# from the live registry by ``agents/plugin_lookup.build_action_provider_map``.
# Adding a third action plugin therefore requires no edit here (nor anywhere
# else outside its own ``plugins/<id>/`` directory). An action type that no
# enabled plugin declares simply gets ``provider_id=None``, which
# ``agents/executor_agent.py`` already handles gracefully (``ok=False`` with
# a clear error) rather than silently dropping.


# Actions that change the world and are painful to undo: they cut network
# access, lock someone out, take a host off the wire, or touch a file. A
# response plan's own ``approval_required`` flag does not authorize these on
# its own -- a destructive action is always treated as approval-gated
# regardless of what produced the plan (e.g. an LLM-generated plan). NOTIFY /
# CREATE_TICKET / ESCALATE are excluded: they contain nothing, so a plan may
# run them unattended.
DESTRUCTIVE_ACTIONS = frozenset(
    {
        ActionType.ISOLATE_HOST,
        ActionType.BLOCK_IP,
        ActionType.DISABLE_USER,
        ActionType.RESET_PASSWORD,
        ActionType.QUARANTINE_FILE,
    }
)


# ---------------------------------------------------------------------------
# Account resolution: does the login in the log belong to a real identity?
# ---------------------------------------------------------------------------
#
# An incident's ``user`` field is the raw string that ended up in the log --
# on an internet-facing portal, whatever the attacker typed. Before treating
# it as an identity it has to be resolved against the directory, and that
# result travels with the incident: it is what separates a compromised
# account from a dictionary-attack login that doesn't correspond to anyone.
ACCOUNT_RESOLUTION_EXACT = "exact"  # directory sAMAccountName == the login
ACCOUNT_RESOLUTION_CLOUD_ONLY = "cloud_only"  # no on-prem account; UPN prefix == the login
ACCOUNT_RESOLUTION_MISMATCH = "mismatch"  # resolved to an account with a DIFFERENT login
ACCOUNT_RESOLUTION_NOT_FOUND = "not_found"  # the directory doesn't know this login
ACCOUNT_RESOLUTION_ERROR = "error"  # could not be checked (token/network/directory down)
ACCOUNT_RESOLUTION_NOT_CHECKED = "not_checked"  # no user on the incident / lookup not configured

# Windows principals that are not people and will never exist in a cloud
# directory. Kept apart from ``not_found`` deliberately: "the directory
# doesn't know this login" and "this isn't anyone's login" look alike but
# mean opposite things for an identity-containment action (e.g. a computer
# account joining the domain is not a credential-spray attempt).
ACCOUNT_RESOLUTION_MACHINE = "machine_account"  # AD computer account (trailing '$')
ACCOUNT_RESOLUTION_BUILTIN = "builtin"  # SYSTEM, ANONYMOUS LOGON, NT AUTHORITY\*

# Resolutions where the login does NOT correspond to a verified identity
# because it simply does not exist -- a string someone typed, not a person.
UNVERIFIED_ACCOUNT_RESOLUTIONS = frozenset(
    {ACCOUNT_RESOLUTION_MISMATCH, ACCOUNT_RESOLUTION_NOT_FOUND}
)


# ---------------------------------------------------------------------------
# Supporting models
# ---------------------------------------------------------------------------


class GeoData(BaseModel):
    """Geolocation data for an IP address."""

    model_config = ConfigDict(from_attributes=True)

    country: Optional[str] = None
    country_code: Optional[str] = None
    city: Optional[str] = None
    region: Optional[str] = None
    lat: Optional[float] = None
    lon: Optional[float] = None
    isp: Optional[str] = None
    org: Optional[str] = None


class ThreatIntel(BaseModel):
    """Threat intelligence data for an indicator."""

    model_config = ConfigDict(from_attributes=True)

    source: str
    is_malicious: bool = False
    threat_types: List[str] = Field(default_factory=list)
    confidence_score: int = Field(default=0, ge=0, le=100)
    first_seen: Optional[UtcDateTime] = None
    last_seen: Optional[UtcDateTime] = None
    details: Dict[str, Any] = Field(default_factory=dict)


class UserContext(BaseModel):
    """User context from an identity provider (e.g. Entra ID)."""

    model_config = ConfigDict(from_attributes=True)

    upn: str
    display_name: Optional[str] = None
    department: Optional[str] = None
    job_title: Optional[str] = None
    manager: Optional[str] = None
    mfa_enabled: bool = False
    risk_level: Optional[str] = None
    recent_signins: List[Dict[str, Any]] = Field(default_factory=list)
    groups: List[str] = Field(default_factory=list)
    is_privileged: bool = False


class ResponseAction(BaseModel):
    """A single response action within a response plan."""

    model_config = ConfigDict(from_attributes=True)

    action_type: ActionType
    target: str
    # Which action plugin executes this action -- a plugin id, resolved at
    # plan time from the live registry by
    # ``agents/plugin_lookup.build_action_provider_map`` (which reads each
    # plugin manifest's ``action_types``) and looked up by
    # ``agents/executor_agent.py``'s ``self.plugins``. ``None`` means no
    # installed plugin declares this action type (e.g. NOTIFY,
    # CREATE_TICKET, ESCALATE have no backing plugin in Phase 1).
    provider_id: Optional[str] = None
    parameters: Dict[str, Any] = Field(default_factory=dict)
    automated: bool = False
    approval_required: bool = True
    depends_on: List[str] = Field(default_factory=list)


class ResponsePlan(BaseModel):
    """A complete response plan for an incident."""

    model_config = ConfigDict(from_attributes=True)

    version: str = "1.0"
    summary: str
    actions: List[ResponseAction] = Field(default_factory=list)
    estimated_time_minutes: int = 0
    manual_steps: List[str] = Field(default_factory=list)


class ExecutedAction(BaseModel):
    """Record of an executed response action."""

    model_config = ConfigDict(from_attributes=True)

    action: ResponseAction
    status: str = "pending"  # success, failed, pending, simulated, ...
    executed_at: Optional[UtcDateTime] = None
    result_message: Optional[str] = None
    error: Optional[str] = None
    approved_by: Optional[str] = None
    approved_at: Optional[UtcDateTime] = None
    decided_by: Optional[str] = None


class LogEntry(BaseModel):
    """A single log entry within an incident's execution log."""

    model_config = ConfigDict(from_attributes=True)

    timestamp: UtcDateTime = Field(default_factory=datetime.utcnow)
    level: str = "info"
    message: str
    source: Optional[str] = None


# ---------------------------------------------------------------------------
# Core models
# ---------------------------------------------------------------------------


class Alert(BaseModel):
    """Normalized alert ingested into the pipeline.

    Represents a single normalized alert after ingestion. Carries both the
    original alert data and pipeline-managed fields (``status``,
    ``priority``, ``incident_id``).
    """

    model_config = ConfigDict(from_attributes=True)

    # Identity
    id: str
    timestamp: UtcDateTime

    # Source agent info
    agent_id: str
    agent_name: str

    # Rule info
    rule_id: str
    rule_description: str
    rule_level: int = Field(ge=1, le=15)

    # Network / actor
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    user: Optional[str] = None
    # Who performed the action (e.g. initiatedBy.user in a directory audit
    # log). ``user`` is the AFFECTED party; ``actor`` is the one who acted.
    actor: Optional[str] = None

    # Raw data
    full_log: str = ""
    decoder: Optional[str] = None
    location: str = ""
    mitre_techniques: List[str] = Field(default_factory=list)
    original_payload: Dict[str, Any] = Field(default_factory=dict)

    # Pipeline-managed fields
    status: AlertStatus = AlertStatus.NEW
    priority: Priority = Priority.MEDIUM
    incident_id: Optional[str] = None


class AppliedControl(BaseModel):
    """A configurable guardrail (``agents/guardrails.py``) that actually fired
    on an incident. Recorded at narration time, per rule (deduplicated across
    the plan's actions), so the detail view can state which rule gated an
    action or escalated the priority, and why -- deterministic, not the LLM's
    account. ``effect`` is the stored rule's effect
    (block/require_approval/escalate_priority); ``action_types`` are the
    planned action types this rule touched on this incident."""

    model_config = ConfigDict(extra="forbid")
    rule_id: str
    name: str
    effect: str
    action_types: List[str] = Field(default_factory=list)


class Incident(BaseModel):
    """Central incident model aggregating pipeline data.

    Created by the Triage Agent from a normalized Alert, then enriched and
    augmented as it progresses through later pipeline stages.
    """

    model_config = ConfigDict(from_attributes=True)

    # Identity & lifecycle
    id: str
    alert_id: str
    created_at: UtcDateTime
    updated_at: UtcDateTime = Field(default_factory=datetime.utcnow)
    status: IncidentStatus = IncidentStatus.OPEN
    priority: Priority = Priority.MEDIUM
    category: IncidentCategory = IncidentCategory.SUSPICIOUS_ACTIVITY
    title: str
    description: str

    # Source alert reference. ``alert_timestamp`` is the EVENT time per the
    # source, distinct from ``created_at`` (when the pipeline processed it).
    alert_timestamp: Optional[UtcDateTime] = None
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    user: Optional[str] = None
    # Who performed the action (directory audit: initiatedBy).
    actor: Optional[str] = None
    agent_id: Optional[str] = None
    agent_name: Optional[str] = None
    rule_id: Optional[str] = None
    mitre_techniques: List[str] = Field(default_factory=list)
    # Who tagged the techniques: ``None`` while they come from the source
    # connector (the SIEM's own mapping), ``"ai"`` when the narrator's model
    # inferred them for an incident that arrived untagged -- the UI shows
    # the difference, the advisor counts both.
    mitre_techniques_source: Optional[str] = None

    # Enrichment (populated by an enrichment stage)
    # Plugin ids that successfully enriched this incident (see
    # ``agents/enrichment_agent.py``'s ``sources`` list) -- carried on the
    # model itself so it survives the ``Incident(**payload)`` round-trip in
    # ``agents/narrator_agent.py`` instead of being silently dropped.
    enrichment_sources: List[str] = Field(default_factory=list)
    # Raw, per-plugin enrichment output, keyed by plugin id -- exactly what
    # each enricher's ``enrich()`` returned (JSON-normalized). The typed
    # fields below (``user_context``, ``source_geo``, ``threat_intel``) are
    # the pipeline's *interpretation* of that raw data and only cover what
    # the mapping in ``agents/enrichment_agent.py`` knows how to read; this
    # field preserves everything else so a narration stage (or
    # ``core/llm_client.py``'s prompt builder) can use plugin output the
    # typed fields have no place for, instead of it being silently dropped
    # by ``Incident(**payload)``.
    enrichment: Dict[str, Any] = Field(default_factory=dict)
    source_geo: Optional[GeoData] = None
    threat_intel: Optional[ThreatIntel] = None
    user_context: Optional[UserContext] = None
    # How confidently the raw login in the log (``user``) could be mapped to
    # a real directory account. See the ``ACCOUNT_RESOLUTION_*`` constants
    # above -- this is what separates "this person is under attack" from
    # "someone typed a name that doesn't belong to anyone": without it, a
    # response plan risks acting against an unrelated person who merely
    # shares a similar-looking username.
    account_resolution: str = ACCOUNT_RESOLUTION_NOT_CHECKED
    # Directory context for the actor (who performed the action), when applicable.
    actor_context: Optional[UserContext] = None

    # Narration (populated by a narration stage)
    narrative: Optional[str] = None
    response_plan: Optional[ResponsePlan] = None
    # The model's self-assessed confidence in its analysis, 0-100, with a
    # short reason. ``None`` when no model ran (heuristic path): the UI shows
    # the gauge only when there is a real assessment to show.
    confidence: Optional[int] = None
    confidence_reason: Optional[str] = None

    # Execution (populated by an execution stage)
    actions_executed: List[ExecutedAction] = Field(default_factory=list)
    execution_log: List[LogEntry] = Field(default_factory=list)

    # Metadata
    risk_score: Optional[int] = None
    # Where each point of risk_score came from, so a narration stage doesn't
    # have to invent a justification for the number (see triage_scorer.py's
    # ``RiskScorer.score_breakdown``). The applied risk-score ADJUSTMENTS
    # (core/risk_adjustments.py) already appear here as readable terms.
    risk_score_basis: List[str] = Field(default_factory=list)
    # Configurable guardrails (agents/guardrails.py) that actually fired on
    # this incident, recorded deterministically at narration time so the
    # detail view can explain WHY an action is gated or the priority was
    # raised -- never the LLM's word for it. Empty when no rule matched.
    security_controls: List["AppliedControl"] = Field(default_factory=list)

    @computed_field
    @property
    def has_user_context(self) -> bool:
        """Return True if user context enrichment is available."""
        return self.user_context is not None
