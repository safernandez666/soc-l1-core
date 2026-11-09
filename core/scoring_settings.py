"""Operator-editable scoring settings: the business-hours window, the timezone
it is evaluated in, and the weight of the off-hours bonus.

The triage scorer's off-hours bonus used to be wired from STARTUP config
(env), so retuning "what counts as off-hours" -- or how much it weighs --
needed an agent restart. These three knobs now live in ``runtime_config``
under :data:`SCORING_SETTINGS_KEY`, read live at triage like the risk
adjustments and named lists, so the operator changes them from the UI and the
next incident already scores with the new window. Everything else in the score
(base rule level, MITRE and sensitive-network bonuses, priority cuts) stays in
code on purpose -- see ``agents/triage_scorer.py``.

The timezone matters as much as the window: with the default ``UTC`` an attack
at 20:52 local in Argentina (UTC-3, i.e. 17:52) would be judged against UTC
and wrongly flagged off-hours. A client sets their own tz once and the window
means what they expect.
"""

from __future__ import annotations

from typing import Any, Optional
from zoneinfo import ZoneInfo

SCORING_SETTINGS_KEY = "scoring_settings"

# Matches ``RiskScorer``'s constructor defaults (generic, tz-neutral).
DEFAULTS: dict = {
    "business_hours_start": 8,
    "business_hours_end": 18,
    "timezone": "UTC",
    "off_hours_bonus": 10,
}

# The bonus modulates the rule level; it must not be able to swing more than
# one priority tier on its own (the cuts are ~20 points apart).
MAX_OFF_HOURS_BONUS = 50


def _valid_tz(name: Any) -> bool:
    try:
        ZoneInfo(str(name))
        return True
    except Exception:  # noqa: BLE001 -- unknown name / missing tzdata
        return False


def _coerce_hour(value: Any, fallback: int) -> int:
    if value is None or value == "":
        return int(fallback)
    try:
        hour = int(value)
    except (TypeError, ValueError):
        raise ValueError("Las horas deben ser números enteros entre 0 y 24")
    if not (0 <= hour <= 24):
        raise ValueError("Las horas deben estar entre 0 y 24")
    return hour


def normalize_scoring_settings(raw: Optional[dict], *, base: Optional[dict] = None) -> dict:
    """Validate *raw* onto *base* (defaults when omitted). Raises ``ValueError``
    with an operator-facing message on any invalid field -- the API surfaces it
    as a 400 so a bad save is rejected instead of silently ignored."""
    merged = {**DEFAULTS, **(base or {})}
    raw = raw if isinstance(raw, dict) else {}
    out = dict(merged)

    start = _coerce_hour(raw.get("business_hours_start"), merged["business_hours_start"])
    end = _coerce_hour(raw.get("business_hours_end"), merged["business_hours_end"])
    if start >= end:
        raise ValueError("La hora de inicio del horario laboral debe ser menor que la de fin")
    out["business_hours_start"] = start
    out["business_hours_end"] = end

    tz = raw.get("timezone", merged["timezone"])
    if tz is None or tz == "":
        tz = merged["timezone"]
    if not _valid_tz(tz):
        raise ValueError(f"Zona horaria desconocida: {tz}")
    out["timezone"] = str(tz)

    bonus = raw.get("off_hours_bonus", merged["off_hours_bonus"])
    try:
        bonus = int(bonus)
    except (TypeError, ValueError):
        raise ValueError("El peso del recargo fuera de horario debe ser un número entero")
    if not (0 <= bonus <= MAX_OFF_HOURS_BONUS):
        raise ValueError(f"El peso del recargo debe estar entre 0 y {MAX_OFF_HOURS_BONUS}")
    out["off_hours_bonus"] = bonus

    return out


async def load_scoring_settings(config_service: Any, *, base: Optional[dict] = None) -> dict:
    """Live scoring settings: DEFAULTS <- *base* (env fallback) <- stored.

    Never raises for stored data: a corrupt/invalid row falls back to the merged
    base so a bad save can't wedge triage. Writes go through
    :func:`normalize_scoring_settings`, which DOES raise.
    """
    merged = {**DEFAULTS, **(base or {})}
    if config_service is None:
        return merged
    try:
        stored = await config_service.get(SCORING_SETTINGS_KEY, default=None)
    except Exception:  # noqa: BLE001
        stored = None
    if not isinstance(stored, dict) or not stored:
        return merged
    try:
        return normalize_scoring_settings(stored, base=merged)
    except ValueError:
        return merged
