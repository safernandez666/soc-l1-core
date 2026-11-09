"""
Risk scoring logic for the TriageAgent.

Maps a normalized alert's metadata to a numeric risk score (0-100) and
derives priority / incident category from that score.

Ported from the source fork's ``agents/triage/scorer.py``. Deviation: the
source reads business-hours/timezone/sensitive-network settings from a
global ``config.settings.Settings()`` singleton (pydantic-settings) that
does not exist in this repo (Task 4 removed the unused ``pydantic-settings``
dependency; no replacement settings module has been ported). Rather than
reintroducing that dependency, ``RiskScorer`` takes these as constructor
parameters instead, with the same defaults as the original module except
for ``scoring_timezone``, whose original default ("America/Argentina/Cordoba")
was a client-specific value -- here it defaults to UTC, generic. Callers
(``TriageAgent``) pass these through from their own ``config`` dict, the
same pattern already used by other agents in this repo.
"""

from __future__ import annotations

import ipaddress
from datetime import datetime, time, timezone
from typing import Any, List, Optional
from zoneinfo import ZoneInfo

from core.models import Alert, IncidentCategory, Priority
from core.risk_adjustments import apply_adjustments


class RiskScorer:
    """Calculates risk scores and derives incident metadata from alerts.

    Scoring factors:
    - Base score from rule severity (``rule_level``)
    - Critical MITRE ATT&CK technique bonus
    - Off-hours activity bonus (evaluated in the configured local timezone)
    - Sensitive network source bonus (CIDR membership)
    """

    # MITRE techniques that genuinely aggravate an alert beyond what its rule
    # level already says.
    #
    # Deliberately excluded because they are UBIQUITOUS, not dangerous: every
    # successful login is T1078 (Valid Accounts), every HTTP request is T1071
    # (Application Layer Protocol), any directory listing is T1083, and most
    # admin work is T1059 (Command and Scripting Interpreter). Tagging those
    # as "critical" would hand the bonus to routine traffic.
    CRITICAL_MITRE_TECHNIQUES: List[str] = [
        "T1110",  # Brute Force
        "T1190",  # Exploit Public-Facing Application
        "T1550",  # Use Alternate Authentication Material
        "T1567",  # Exfiltration Over Web Service
        "T1041",  # Exfiltration Over C2 Channel
        "T1560",  # Archive Collected Data
    ]

    # Context bonuses. These MODULATE the rule level, they do not override
    # it: capped at +30 total against a 0-100 scale, so a bonus can push an
    # alert at most one priority tier up.
    BONUS_MITRE = 10
    BONUS_OFF_HOURS = 10
    BONUS_SENSITIVE_NET = 10

    def __init__(
        self,
        business_hours_start: int = 8,
        business_hours_end: int = 18,
        scoring_timezone: str = "UTC",
        sensitive_networks: Optional[List[str]] = None,
        off_hours_bonus: Optional[int] = None,
    ) -> None:
        self.business_hours_start = business_hours_start
        self.business_hours_end = business_hours_end
        self.scoring_timezone = scoring_timezone
        self.sensitive_networks = list(sensitive_networks or [])
        # Operator-tunable (``core.scoring_settings``); defaults to the class
        # constant so direct constructions and tests keep the original weight.
        self.off_hours_bonus = self.BONUS_OFF_HOURS if off_hours_bonus is None else int(off_hours_bonus)

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _local_time(self, alert: Alert) -> time:
        """Return the alert time in the configured scoring timezone.

        Naive timestamps are assumed to be UTC. Falls back to 'now' when the
        alert has no usable timestamp, and to UTC if the configured timezone
        name cannot be resolved.
        """
        ts = alert.timestamp if isinstance(alert.timestamp, datetime) else None
        if ts is None:
            ts = datetime.now(timezone.utc)
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        try:
            local_tz = ZoneInfo(self.scoring_timezone)
        except Exception:  # noqa: BLE001 -- missing tzdata / bad name -> UTC
            local_tz = timezone.utc
        return ts.astimezone(local_tz).time()

    def _is_sensitive_ip(self, ip_str: str) -> bool:
        """True when *ip_str* falls inside any configured sensitive CIDR range."""
        try:
            ip = ipaddress.ip_address(ip_str)
        except ValueError:
            return False
        for cidr in self.sensitive_networks:
            try:
                if ip in ipaddress.ip_network(cidr, strict=False):
                    return True
            except ValueError:
                continue
        return False

    # ------------------------------------------------------------------
    # Score calculation
    # ------------------------------------------------------------------

    def is_off_hours(self, alert: Alert) -> bool:
        """Whether the alert fell outside business hours (local scoring tz)."""
        if not alert.timestamp:
            return False
        alert_time = self._local_time(alert)
        start = time(self.business_hours_start, 0)
        end = time(self.business_hours_end, 0)
        return not (start <= alert_time <= end)

    def score_breakdown(
        self,
        alert: Alert,
        *,
        category: Any = None,
        adjustments: Optional[List[dict]] = None,
        lists_by_id: Optional[dict] = None,
    ) -> tuple[int, List[str]]:
        """Return ``(score, terms)`` -- the score and where each point came from.

        The breakdown travels with the incident so a later narration stage
        does not have to invent a justification for the number. Operator
        ``adjustments`` (``core.risk_adjustments``) can RAISE or LOWER the
        score from context the raw Wazuh level can't know -- an admin's
        after-hours VPN is expected, a known-bad source IP is not.
        """
        base = min(int(alert.rule_level * 6.6), 100)
        score = base
        terms = [
            f"{base} puntos base por el nivel {alert.rule_level} de la regla de Wazuh "
            f"(nivel x 6.6): el criterio del AUTOR de la regla sobre la CLASE del "
            f"evento, no sobre este evento en particular"
        ]

        # MITRE critical-technique bonus
        for technique in alert.mitre_techniques:
            if any(technique.startswith(ct) for ct in self.CRITICAL_MITRE_TECHNIQUES):
                score += self.BONUS_MITRE
                terms.append(f"+{self.BONUS_MITRE} por una técnica MITRE agravante ({technique})")
                break

        # Outside-business-hours bonus (evaluated in the local scoring timezone)
        off_hours = self.is_off_hours(alert)
        if off_hours and self.off_hours_bonus:
            score += self.off_hours_bonus
            terms.append(
                f"+{self.off_hours_bonus} por ocurrir fuera del horario laboral "
                f"({self.business_hours_start}:00-{self.business_hours_end}:00 "
                f"{self.scoring_timezone})"
            )

        # Sensitive-network bonus (CIDR membership). Inert while
        # sensitive_networks is empty.
        if alert.source_ip and self._is_sensitive_ip(alert.source_ip):
            score += self.BONUS_SENSITIVE_NET
            terms.append(f"+{self.BONUS_SENSITIVE_NET} por una IP de origen en una red sensible")

        # Operator context adjustments (raise or lower). Evaluated against the
        # actor (the account on the event) and the source IP, via named lists.
        if adjustments:
            delta, adj_terms = apply_adjustments(
                category=category,
                is_off_hours=off_hours,
                actor=alert.user or alert.actor,
                source_ip=alert.source_ip,
                adjustments=adjustments,
                lists_by_id=lists_by_id or {},
            )
            score += delta
            terms.extend(adj_terms)

        # A negative adjustment can push below 0; clamp to the 0-100 band.
        return max(0, min(score, 100)), terms

    @staticmethod
    def score_to_priority(score: int) -> Priority:
        """Map a numeric *score* to a :class:`Priority` enum member.

        The cuts are aligned to what a rule level of a given severity should
        reach after the bonuses, so priority stays readable back to the rule
        that fired.
        """
        if score <= 38:
            return Priority.LOW
        elif score <= 58:
            return Priority.MEDIUM
        elif score <= 78:
            return Priority.HIGH
        else:
            return Priority.CRITICAL

    # ------------------------------------------------------------------
    # Category classification
    # ------------------------------------------------------------------

    @staticmethod
    def classify_category(alert: Alert) -> IncidentCategory:
        """Classify *alert* into an :class:`IncidentCategory` using keyword
        heuristics on ``rule_description``.

        Deviation from the source fork: the custom Wazuh rule-id range
        branching (100100-100899, specific to that deployment's custom
        rules) was dropped -- it is deployment-specific rule numbering, not
        generic classification logic. Plugins that define their own custom
        rule ranges can layer that mapping on top of this generic fallback.
        """
        desc_lower = alert.rule_description.lower()

        if "brute" in desc_lower or "force" in desc_lower:
            return IncidentCategory.BRUTE_FORCE
        elif "malware" in desc_lower:
            return IncidentCategory.MALWARE
        elif "data" in desc_lower and ("exfil" in desc_lower or "transfer" in desc_lower):
            return IncidentCategory.DATA_EXFILTRATION
        elif "intrusion" in desc_lower or "attack" in desc_lower:
            return IncidentCategory.INTRUSION
        elif "policy" in desc_lower:
            return IncidentCategory.POLICY_VIOLATION
        elif "anomal" in desc_lower:
            return IncidentCategory.ANOMALY
        elif "unauth" in desc_lower:
            return IncidentCategory.UNAUTHORIZED_ACCESS

        return IncidentCategory.SUSPICIOUS_ACTIVITY
