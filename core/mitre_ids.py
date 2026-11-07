"""MITRE ATT&CK technique ids: what counts as one, and its parent.

Shared by the source connectors (which tag alerts), the dashboard and the
advisor (which count and cross them). A SIEM's ``rule.mitre`` block mixes
ids, tactic names and technique names; only the ids are techniques.
"""

from __future__ import annotations

import re

_TECHNIQUE_ID = re.compile(r"^T\d{4}(?:\.\d{3})?$")


def is_technique_id(value: object) -> bool:
    return isinstance(value, str) and bool(_TECHNIQUE_ID.match(value.strip().upper()))


def parent_technique(technique_id: str) -> str:
    """``T1565.001`` -> ``T1565``; a top-level id is its own parent."""
    return technique_id.split(".", 1)[0]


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
