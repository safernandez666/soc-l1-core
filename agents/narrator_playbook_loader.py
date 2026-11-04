"""Load playbooks from YAML files and evaluate conditions against incidents.

Ported from the source fork's ``agents/narrator/playbook_loader.py`` as-is
(logic unchanged, only the ``shared.models`` -> ``core.models`` import path
adjusted). This is purely a generic, data-driven loading/evaluation
mechanism -- no client playbook YAML content from the source fork's
``config/playbooks/`` directory is ported alongside it (per the task-5
ruling); a minimal generic fixture playbook is used for tests instead.
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional

import structlog
import yaml

from core.models import ActionType, Incident, ResponseAction, ResponsePlan

logger = structlog.get_logger(__name__)


class PlaybookLoader:
    """Load and execute playbooks from YAML files."""

    def __init__(self, playbooks_dir: str = "config/playbooks"):
        self.playbooks_dir = Path(playbooks_dir)
        self.playbooks: dict[str, dict] = {}
        self._load_all()

    def _load_all(self) -> None:
        if not self.playbooks_dir.exists():
            logger.warning("playbooks_dir_not_found", path=str(self.playbooks_dir))
            return
        for path in self.playbooks_dir.glob("*.yaml"):
            try:
                with open(path) as f:
                    data = yaml.safe_load(f)
                if data and "category" in data:
                    self.playbooks[data["category"]] = data
                    logger.info("playbook_loaded", category=data["category"], file=path.name)
            except Exception as e:  # noqa: BLE001
                logger.error("playbook_load_failed", file=path.name, error=str(e))

    def reload(self) -> None:
        self.playbooks.clear()
        self._load_all()

    def get_playbook(self, category: str) -> Optional[dict]:
        return self.playbooks.get(category) or self.playbooks.get("default")

    def evaluate_conditions(self, conditions: list, incident: Incident) -> bool:
        """Evaluate playbook conditions against an incident."""
        if not conditions:
            return True
        for cond in conditions:
            field = cond.get("field", "")
            op = cond.get("op", "eq")
            expected = cond.get("value")
            actual = self._get_field_value(field, incident)
            if not self._compare(actual, op, expected):
                return False
        return True

    def _get_field_value(self, field: str, incident: Incident):
        """Extract a field value from incident using dot notation."""
        if field == "priority":
            return incident.priority.value if incident.priority else None
        if field == "category":
            return incident.category.value if incident.category else None
        if field.startswith("user_context."):
            attr = field.split(".")[1]
            return getattr(incident.user_context, attr, None) if incident.user_context else None
        if field.startswith("source_geo."):
            attr = field.split(".")[1]
            return getattr(incident.source_geo, attr, None) if incident.source_geo else None
        return None

    def _compare(self, actual, op: str, expected) -> bool:
        if op == "eq":
            return actual == expected
        if op == "ne":
            return actual != expected
        if op == "in":
            return actual in expected if isinstance(expected, list) else False
        if op == "gt":
            return actual > expected if actual is not None else False
        if op == "lt":
            return actual < expected if actual is not None else False
        return False

    def build_plan(self, incident: Incident, config: dict) -> ResponsePlan:
        """Build a ResponsePlan from the playbook matching the incident's category."""
        pb = self.get_playbook(incident.category.value if incident.category else "default")
        if not pb:
            # Fallback: empty plan with just NOTIFY
            return ResponsePlan(
                summary=f"No playbook found for {incident.category}",
                actions=[
                    ResponseAction(
                        action_type=ActionType.NOTIFY,
                        target=config.get("smtp_default_to", "soc@company.com"),
                        automated=True,
                        approval_required=False,
                    )
                ],
                estimated_time_minutes=15,
            )

        actions = []
        for step in pb.get("steps", []):
            conditions = step.get("condition", [])
            if not self.evaluate_conditions(conditions, incident):
                continue

            action_type_str = step.get("action", "NOTIFY")
            try:
                action_type = ActionType(action_type_str)
            except ValueError:
                action_type = ActionType.NOTIFY

            # Auto-approve CRITICAL if configured
            approval_required = bool(step.get("approval_required", False))
            # NOTE (ported as-is, pre-existing fork issue -- see task-5-report.md):
            # Priority.CRITICAL.value is "critical" (lowercase), so this
            # comparison against "CRITICAL" never matches. Left verbatim per
            # the "port as close to verbatim as possible" instruction rather
            # than silently fixed; documented, not corrected, same as other
            # deferred findings in this project's SDD ledger.
            if (
                incident.priority
                and incident.priority.value == "CRITICAL"
                and config.get("auto_approve_critical")
            ):
                approval_required = False

            target = step.get("target", "soc@company.com")
            # Resolve template variables
            target = target.replace(
                "{smtp_default_to}", config.get("smtp_default_to", "soc@company.com")
            )

            actions.append(
                ResponseAction(
                    action_type=action_type,
                    target=target,
                    automated=bool(step.get("automated", True)),
                    approval_required=approval_required,
                )
            )

        # Ensure NOTIFY is first
        if not any(a.action_type == ActionType.NOTIFY for a in actions):
            actions.insert(
                0,
                ResponseAction(
                    action_type=ActionType.NOTIFY,
                    target=config.get("smtp_default_to", "soc@company.com"),
                    automated=True,
                    approval_required=False,
                ),
            )

        return ResponsePlan(
            summary=f"[{incident.category}] {pb.get('description', incident.title)}",
            actions=actions,
            estimated_time_minutes=30,
            manual_steps=pb.get("manual_steps", []),
        )
