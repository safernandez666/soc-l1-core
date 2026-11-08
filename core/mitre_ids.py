"""MITRE ATT&CK technique ids: what counts as one, and its parent.

Shared by the source connectors (which tag alerts), the dashboard and the
advisor (which count and cross them). A SIEM's ``rule.mitre`` block mixes
ids, tactic names and technique names; only the ids are techniques.
"""

from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path

_TECHNIQUE_ID = re.compile(r"^T\d{4}(?:\.\d{3})?$")
_MATRIX_PATH = Path(__file__).resolve().parent.parent / "data" / "mitre_attack_matrix.json"


@lru_cache(maxsize=1)
def known_technique_ids() -> frozenset[str]:
    """Top-level ids of the bundled ATT&CK reference matrix."""
    with _MATRIX_PATH.open() as handle:
        matrix = json.load(handle)
    return frozenset(t["id"] for t in matrix.get("techniques", []) if t.get("id"))


def is_known_technique(technique_id: str) -> bool:
    """In the reference matrix, directly or through its parent (T1565.001 -> T1565)."""
    return parent_technique(technique_id) in known_technique_ids()


def is_technique_id(value: object) -> bool:
    return isinstance(value, str) and bool(_TECHNIQUE_ID.match(value.strip().upper()))


def parent_technique(technique_id: str) -> str:
    """``T1565.001`` -> ``T1565``; a top-level id is its own parent."""
    return technique_id.split(".", 1)[0]


AI_TAG_CACHE_KEY = "mitre:ai-tag:{fingerprint}"
AI_TAG_CACHE_TTL = 2_592_000   # 30 days, the incident's own lifetime

_DIGITS = re.compile(r"\d+")
_SPACES = re.compile(r"\s+")
_QUOTED = re.compile(r"'[^']*'|\"[^\"]*\"")
_ALERT_HOST = re.compile(r"^alert from \S+:")


def incident_fingerprint(incident: dict) -> str:
    """The same KIND of event, seen N times, gets ONE answer from the model.

    Category + title + description, lower-cased, whitespace collapsed, with
    the parts that vary between twins masked: digit runs (timestamps, PIDs,
    IPs, counters), quoted objects (the file in "File '/dev/.lxc/proc/x'
    present", the user in "user 'x' created") and the reporting host. The
    technique depends on what the event IS, not on which file or host it
    named: 400 rootcheck "possible hidden file" events naming 90 different
    files are one question.
    """
    import hashlib

    parts = []
    for key in ("category", "title", "description"):
        value = str(incident.get(key) or "")[:1500].lower()
        value = _ALERT_HOST.sub("alert from #:", value)
        value = _QUOTED.sub("'#'", value)
        value = _DIGITS.sub("#", value)
        parts.append(_SPACES.sub(" ", value).strip())
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:32]


def normalize_technique_ids(values: object) -> list[str]:
    """Only the real technique ids, upper-cased, deduplicated, order kept."""
    if not isinstance(values, (list, tuple, set)):
        return []
    out: list[str] = []
    for value in values:
        if is_technique_id(value):
            tid = value.strip().upper()
            if tid not in out:
                out.append(tid)
    return out
