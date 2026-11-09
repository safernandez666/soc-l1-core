"""Operator-editable correlation settings: the time window within which two
incidents that share an entity (IP or account) are folded into the same Case.

Live from ``runtime_config`` under :data:`CORRELATION_SETTINGS_KEY`, read when
the correlator runs, so an operator retunes "how far apart can related
incidents be" from the UI with no restart -- same pattern as
``core.scoring_settings``.
"""

from __future__ import annotations

from typing import Any, Optional

CORRELATION_SETTINGS_KEY = "correlation_settings"

DEFAULTS: dict = {"window_hours": 24}

MIN_WINDOW_HOURS = 1
MAX_WINDOW_HOURS = 720  # 30 days: a hard ceiling so a typo can't glue a month of noise into one case


def normalize_correlation_settings(raw: Optional[dict], *, base: Optional[dict] = None) -> dict:
    """Validate onto *base* (defaults when omitted). Raises ``ValueError`` on a
    bad value -- the API surfaces it as a 400."""
    merged = {**DEFAULTS, **(base or {})}
    raw = raw if isinstance(raw, dict) else {}
    hours = raw.get("window_hours", merged["window_hours"])
    try:
        hours = int(hours)
    except (TypeError, ValueError):
        raise ValueError("La ventana de correlación debe ser un número entero de horas")
    if not (MIN_WINDOW_HOURS <= hours <= MAX_WINDOW_HOURS):
        raise ValueError(f"La ventana debe estar entre {MIN_WINDOW_HOURS} y {MAX_WINDOW_HOURS} horas")
    return {"window_hours": hours}


async def load_correlation_settings(config_service: Any, *, base: Optional[dict] = None) -> dict:
    """Live correlation settings; never raises (a corrupt row falls back)."""
    merged = {**DEFAULTS, **(base or {})}
    if config_service is None:
        return merged
    try:
        stored = await config_service.get(CORRELATION_SETTINGS_KEY, default=None)
    except Exception:  # noqa: BLE001
        stored = None
    if not isinstance(stored, dict) or not stored:
        return merged
    try:
        return normalize_correlation_settings(stored, base=merged)
    except ValueError:
        return merged
