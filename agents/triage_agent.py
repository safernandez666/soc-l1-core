"""
TriageAgent -- Alert classification, deduplication, prioritisation and
incident creation.

Consumes normalised alerts from ``alerts.raw``, applies risk scoring
courtesy of :class:`RiskScorer`, and publishes newly created incidents to
``incidents.enrichment``.

Ported from the source fork's ``agents/triage/triage_agent.py``. Only the
import paths changed (``shared.*`` -> ``core.*``, the scorer's new flat
location) and ``RiskScorer`` is now built from ``self.config`` instead of a
global settings singleton -- see ``agents/triage_scorer.py``'s docstring.
"""

from __future__ import annotations

from datetime import datetime
from typing import Optional

from core.cache import RedisClient
from core.constants import QUEUE_ALERTS_RAW, QUEUE_ENRICHMENT, TTL_ALERT, TTL_INCIDENT
from core.message_broker import BrokerClient
from core.models import Alert, Incident, IncidentStatus

from core.base_agent import BaseAgent
from core.detections import record_detection
from core.entity_lists import load_lists
from core.risk_adjustments import load_adjustments
from core.scoring_settings import load_scoring_settings
from agents.triage_scorer import RiskScorer


class TriageAgent(BaseAgent):
    """Pipeline stage 1 -- triage.

    1. Deduplicate alerts (same *source_ip* + *rule_id* within a sliding window).
    2. Calculate risk score and map to priority.
    3. Classify incident category.
    4. Generate a monotonic incident identifier.
    5. Persist alert and incident in Redis.
    6. Forward the incident to the enrichment queue.
    """

    name = "triage"
    input_queue = QUEUE_ALERTS_RAW
    output_queue = QUEUE_ENRICHMENT

    def __init__(
        self,
        broker: BrokerClient,
        cache: RedisClient,
        config: Optional[dict] = None,
        config_service: Optional[object] = None,
    ) -> None:
        super().__init__(broker, cache, config)
        # Live config: the operator's named lists and risk adjustments are read
        # per alert (like the narrator reads guardrails), so a change applies
        # to the next incident with no restart. ``None`` (tests) = no lists.
        self.config_service = config_service
        self.scorer = RiskScorer(
            business_hours_start=self.config.get("business_hours_start", 8),
            business_hours_end=self.config.get("business_hours_end", 18),
            scoring_timezone=self.config.get("scoring_timezone", "UTC"),
            sensitive_networks=self.config.get("sensitive_networks_list", []),
            off_hours_bonus=self.config.get("off_hours_bonus", RiskScorer.BONUS_OFF_HOURS),
        )
        # Env values are the FALLBACK; the operator's live scoring settings
        # (``core.scoring_settings``, read per alert) override them so the
        # business-hours window / timezone / off-hours weight retune without a
        # restart. Captured once here, applied onto the scorer in ``process``.
        self._scoring_base = {
            "business_hours_start": self.scorer.business_hours_start,
            "business_hours_end": self.scorer.business_hours_end,
            "timezone": self.scorer.scoring_timezone,
            "off_hours_bonus": self.scorer.off_hours_bonus,
        }
        self.dedup_window_minutes = self.config.get("dedup_window_minutes", 30)

    # ------------------------------------------------------------------
    # Core process hook
    # ------------------------------------------------------------------

    async def process(self, payload: dict) -> Optional[dict]:
        """Process a single alert payload."""
        alert = Alert(**payload)

        # Detection catalog: record the rule behind this alert (even if it's
        # about to be deduplicated -- the rule still fired). Fail-soft.
        try:
            await record_detection(self.cache, alert)
        except Exception as exc:  # noqa: BLE001
            self.logger.warning("detection_record_failed", rule_id=alert.rule_id, error=str(exc))

        # 1. Duplicate check
        if await self._check_duplicate(alert):
            self.logger.info(
                "duplicate_alert_dropped",
                alert_id=alert.id,
                source_ip=alert.source_ip,
                rule_id=alert.rule_id,
            )
            return None

        # 2. Category classification (needed before scoring -- an adjustment
        #    rule can be scoped to a category).
        category = self.scorer.classify_category(alert)

        # 3. Risk scoring, with the operator's live context adjustments.
        #    The business-hours window / timezone / off-hours weight are also
        #    live: apply them onto the scorer before scoring this alert.
        scoring = await load_scoring_settings(self.config_service, base=self._scoring_base)
        self.scorer.business_hours_start = scoring["business_hours_start"]
        self.scorer.business_hours_end = scoring["business_hours_end"]
        self.scorer.scoring_timezone = scoring["timezone"]
        self.scorer.off_hours_bonus = scoring["off_hours_bonus"]
        lists_by_id = await load_lists(self.config_service)
        adjustments = await load_adjustments(self.config_service)
        score, score_basis = self.scorer.score_breakdown(
            alert,
            category=getattr(category, "value", category),
            adjustments=adjustments,
            lists_by_id=lists_by_id,
        )
        priority = self.scorer.score_to_priority(score)

        # 4. Generate incident ID
        incident_id = await self._generate_incident_id()

        # 5. Create incident record
        now = datetime.utcnow()
        incident = Incident(
            id=incident_id,
            alert_id=alert.id,
            created_at=now,
            updated_at=now,
            status=IncidentStatus.OPEN,
            priority=priority,
            category=category,
            # The category is a field on the incident (shown as a tag in the
            # UI); it does not belong prefixed into the human title.
            title=alert.rule_description,
            description=(
                f"Alert from {alert.agent_name}: {alert.rule_description}\n\n"
                f"Full log: {alert.full_log[:2000]}"
            ),
            alert_timestamp=alert.timestamp,
            source_ip=alert.source_ip,
            destination_ip=alert.destination_ip,
            user=alert.user,
            actor=alert.actor,
            agent_id=alert.agent_id,
            agent_name=alert.agent_name,
            rule_id=alert.rule_id,
            mitre_techniques=alert.mitre_techniques,
            risk_score=score,
            risk_score_basis=score_basis,
        )

        # 6. Persist to Redis
        await self.cache.set_json(f"alert:{alert.id}", alert.model_dump(mode="json"), ttl=TTL_ALERT)
        await self.cache.set_json(
            f"incident:{incident.id}", incident.model_dump(mode="json"), ttl=TTL_INCIDENT
        )
        await self.update_stage(incident.id, "enrichment")

        self.logger.info(
            "incident_created",
            incident_id=incident.id,
            alert_id=alert.id,
            priority=priority.value,
            category=category.value,
            risk_score=score,
        )

        return incident.model_dump(mode="json")

    # ------------------------------------------------------------------
    # Internals
    # ------------------------------------------------------------------

    async def _check_duplicate(self, alert: Alert) -> bool:
        """Return ``True`` when this alert is a known duplicate.

        A duplicate is the same *scope* + *rule_id* seen within the configured
        window. The scope is the *source_ip* when present (the usual case:
        collapse a burst from one attacker IP into one incident). Some alerts
        carry no attacker IP -- e.g. a Windows/SMB brute-force aggregate that
        only names the targeted host -- and those used to skip dedup entirely,
        so each burst made a fresh incident. For them we fall back to the
        *agent_id* (the reporting host + rule), namespaced so it can't collide
        with an IP-scoped key. Without either, there's nothing stable to key
        on, so we don't dedup (a new incident is the safe choice).
        """
        if not alert.rule_id:
            return False

        if alert.source_ip:
            scope = alert.source_ip
        elif alert.agent_id:
            scope = f"agent:{alert.agent_id}"
        else:
            return False

        dup_key = f"dedup:{scope}:{alert.rule_id}"
        existing = await self.cache.get(dup_key)
        if existing:
            return True

        await self.cache.set(dup_key, alert.id, ttl=self.dedup_window_minutes * 60)
        return False

    async def _generate_incident_id(self) -> str:
        """Generate a daily-sequential incident ID: ``INC-YYYYMMDD-XXXX``."""
        today = datetime.utcnow().strftime("%Y%m%d")
        seq_key = f"incident_seq:{today}"
        seq = await self.cache.incr(seq_key, ttl=86400)
        return f"INC-{today}-{seq:04d}"
