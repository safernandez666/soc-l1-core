"""Guardrail rule CRUD API.

``GET /guardrails``, ``POST /guardrails``, ``PATCH /guardrails/{rule_id}``,
``DELETE /guardrails/{rule_id}`` -- the HTTP surface
``api/static/guardrails.html`` drives to manage the configurable guardrail
rules that ``agents/guardrails.py`` evaluates (and ``agents/narrator_agent.py``
/``agents/executor_agent.py`` enforce). This module owns no evaluation logic
of its own; it only reads/writes the single ``ConfigService`` key
(``agents.guardrails.GUARDRAILS_KEY``, as ``{"rules": [...]}``) that
``agents/guardrails.py``'s ``load_guardrails`` reads live on every action --
a rule created here applies to the very next planned/dispatched action with
no restart.

Like ``api/incidents.py``/``api/marketplace.py``/``api/mitre.py`` (all
mounted the same way, via ``app.include_router``), this module deliberately
does NOT call ``api/main.py``'s ``_check_api_key``: that function is a local
closure defined inside ``create_app``, not importable, and applied only to
``api/main.py``'s OWN inline routes (``/config``, approve/reject). See
``api/incidents.py``'s module docstring for the fuller rationale --this
module matches that existing convention rather than inventing a new one.
``tests/test_guardrails_api.py`` has a test asserting this (and, for
contrast, that ``/config`` on the same app instance DOES still require the
key).

This module also owns the ONE rule the platform ships with rather than
waiting for an operator to write it: ``ensure_default_guardrails`` seeds the
privileged-account hard block (never ``disable_user``/``reset_password`` on
``admin``/``administrator``/``krbtgt``) under a stable, well-known id. It
lives here, next to the only other code that knows this storage layout,
and is CALLED from ``api/main.py``'s production lifespan only -- see that
function's docstring for its idempotency and delete-vs-recreate semantics,
and ``api/main.py``'s for why the call site is the production lifespan and
not ``create_app``.
"""

from __future__ import annotations

import uuid
from typing import Any, Optional

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field, field_validator

from agents.guardrails import EFFECT_BLOCK, EFFECTS, GUARDRAILS_KEY, RULES_FIELD
from core.models import ActionType, IncidentCategory, Priority

router = APIRouter()


def _config_service(request: Request) -> Any:
    return request.app.state.config_service


async def _load_rules(config_service: Any) -> list[dict]:
    stored = await config_service.get(GUARDRAILS_KEY, default=None) or {}
    rules = stored.get(RULES_FIELD)
    return list(rules) if isinstance(rules, list) else []


async def _save_rules(config_service: Any, rules: list[dict]) -> None:
    await config_service.set(GUARDRAILS_KEY, {RULES_FIELD: rules})


# ---------------------------------------------------------------------------
# The one seeded default rule (production startup only)
# ---------------------------------------------------------------------------

# STABLE, well-known id -- deliberately NOT a uuid4 like every
# operator-created rule gets. The whole idempotency check is "is there
# already a rule with this id?", so the id has to be the same string on
# every startup, for the lifetime of the deployment. Never change it: a new
# id would be read as "the default has never been seeded here" and would
# re-create the rule next to the operator's (possibly disabled) copy of it.
DEFAULT_PRIVILEGED_ACCOUNTS_RULE_ID = "default-privileged-accounts-block"

# The built-in accounts an operator must not be able to disable/reset by
# clicking approve. ``krbtgt`` is Kerberos' own service account -- resetting
# its password twice in quick succession invalidates every ticket in the
# domain -- and ``admin``/``administrator`` are the built-in local/domain
# administrators. Lowercase here only as a convention; matching is
# case-insensitive (``agents/guardrails.py``), so "Administrator" is covered.
DEFAULT_PRIVILEGED_ACCOUNTS = ["admin", "administrator", "krbtgt"]

DEFAULT_PRIVILEGED_ACCOUNTS_RULE: dict = {
    "id": DEFAULT_PRIVILEGED_ACCOUNTS_RULE_ID,
    "name": "No tocar cuentas privilegiadas",
    "enabled": True,
    "action_types": [ActionType.DISABLE_USER.value, ActionType.RESET_PASSWORD.value],
    "categories": [],
    "sam_account_names": list(DEFAULT_PRIVILEGED_ACCOUNTS),
    "account_lists": [],
    "ip_lists": [],
    "min_priority": None,
    "min_risk_score": None,
    "effect": EFFECT_BLOCK,
}


async def ensure_default_guardrails(config_service: Any) -> Optional[dict]:
    """Seed the one default guardrail rule if it has never been seeded.

    Called from ``api/main.py``'s PRODUCTION lifespan only (not from
    ``create_app``, which ``tests/conftest.py``'s ``api_app`` fixture also
    builds -- tests must keep starting from zero rules). Returns the rule it
    created, or ``None`` when it did nothing.

    Known scope limit, stated rather than implied: the API process is the
    only one that seeds. The agent processes (narrator/executor) READ the
    same ``ConfigService`` key live, so they enforce the rule as soon as it
    exists -- but a deployment that runs the agents without ever starting
    the API (``uvicorn api.main:app``; this repo's ``docker-compose.yml``
    only brings up RabbitMQ/Redis/Postgres, the processes are started by
    hand) would never get it written. The hardcoded ``DESTRUCTIVE_ACTIONS``
    approval floor is unaffected either way, and an operator can create the
    same rule from the guardrails UI.

    **Idempotency and the delete-vs-recreate decision.** The ONLY condition
    that creates the rule is "no rule with
    ``DEFAULT_PRIVILEGED_ACCOUNTS_RULE_ID`` exists in the store". Anything
    the operator did to the rule afterwards -- disabling it, renaming it,
    narrowing its account list, changing its effect -- is left strictly
    alone, because the rule is still there under its id and this function
    never writes over an existing one. A restart therefore cannot resurrect
    a disabled default or undo an edit.

    DELETING it, however, DOES bring it back on the next startup, and that
    is a deliberate choice rather than an oversight: this rule is a safety
    floor, so the failure modes are asymmetric -- a re-appearing block rule
    costs an operator one click to disable, while a silently-gone one lets
    the next person approve a ``krbtgt`` password reset. Operators who want
    it permanently out of the way have a durable, respected way to do that:
    DISABLE it (or edit it) instead of deleting it, which is exactly what
    the toggle in ``api/static/guardrails.html`` does. The trade-off is
    documented here, in the UI's own copy, and in the module docstring
    rather than left for someone to rediscover from a restart.
    """
    rules = await _load_rules(config_service)
    already_seeded = any(
        isinstance(r, dict) and r.get("id") == DEFAULT_PRIVILEGED_ACCOUNTS_RULE_ID for r in rules
    )
    if already_seeded:
        return None

    rule = dict(DEFAULT_PRIVILEGED_ACCOUNTS_RULE)
    rule["action_types"] = list(DEFAULT_PRIVILEGED_ACCOUNTS_RULE["action_types"])
    rule["sam_account_names"] = list(DEFAULT_PRIVILEGED_ACCOUNTS_RULE["sam_account_names"])
    rule["categories"] = []
    # Read-modify-write on the single guardrails key, exactly like every
    # route in this module. Two API processes booting at the very same
    # instant could in principle both see "absent" and both append it; the
    # consequence is a duplicate copy of a BLOCK rule (over-blocking, the
    # safe direction), and the whole CRUD surface already shares this
    # last-writer-wins property. Not worth a lock at this scale -- noted
    # rather than hidden.
    rules.append(rule)
    await _save_rules(config_service, rules)
    return rule


def _escalate_needs_target(effect: Optional[str], min_priority: Optional[str]) -> bool:
    """Whether (effect, min_priority) would be an escalate rule with no
    target -- the one state the API refuses to persist (see
    ``agents/guardrails.py``'s module docstring, reading 1, and
    ``escalation_target``'s docstring)."""
    return effect == "escalate_priority" and min_priority is None


# ---------------------------------------------------------------------------
# Request bodies
# ---------------------------------------------------------------------------


def _non_blank_name(v: Optional[str]) -> Optional[str]:
    if v is None:
        return v
    stripped = v.strip()
    if not stripped:
        raise ValueError("name must not be blank")
    return stripped


def _non_blank_str_list(v: Optional[list]) -> Optional[list]:
    """A free-text list filter: every entry stripped, none of them blank.

    ``action_types``/``categories``/``min_priority`` are validated against
    ``core.models``'s real enums, which is the right thing for a closed set
    of values. ``sam_account_names`` has no closed set behind it -- they are
    AD account names, free text by nature -- so the strongest check available
    is the same one ``_non_blank_name`` applies to ``name``, per entry:
    surrounding whitespace is stripped (``" krbtgt "`` and ``"krbtgt"`` are
    the same account, and a stored stray space would be invisible in the UI)
    and a blank entry is refused rather than stored as an entry that can
    never match anything. Case is deliberately NOT normalized here: the
    stored value stays as the operator typed it (so the UI shows
    ``"Administrator"``), and ``agents/guardrails.py`` casefolds both sides
    at comparison time.
    """
    if v is None:
        return v
    cleaned: list[str] = []
    for item in v:
        stripped = item.strip()
        if not stripped:
            raise ValueError("sam_account_names entries must not be blank")
        cleaned.append(stripped)
    return cleaned


def _known_effect(v: Optional[str]) -> Optional[str]:
    if v is None:
        return v
    if v not in EFFECTS:
        raise ValueError(f"unknown effect '{v}'; must be one of {EFFECTS}")
    return v


class GuardrailCreate(BaseModel):
    """``POST /guardrails`` body. Any client-supplied ``id`` is ignored --
    extra fields are dropped by pydantic's default ``extra="ignore"``, and
    the server always generates its own id (see ``create_guardrail``)."""

    name: str
    action_types: list[ActionType] = Field(default_factory=list)
    categories: list[IncidentCategory] = Field(default_factory=list)
    sam_account_names: list[str] = Field(default_factory=list)
    # Ids of named entity lists (``core.entity_lists``) this rule protects:
    # accounts in any ``account_lists`` list, or IPs in any ``ip_lists`` list.
    # The matching (incl. normalization and CIDR membership) lives in
    # ``agents/guardrails.py``, against the live list contents.
    account_lists: list[str] = Field(default_factory=list)
    ip_lists: list[str] = Field(default_factory=list)
    min_priority: Optional[Priority] = None
    min_risk_score: Optional[int] = None
    effect: str

    _validate_name = field_validator("name")(_non_blank_name)
    _validate_accounts = field_validator("sam_account_names")(_non_blank_str_list)
    _validate_account_lists = field_validator("account_lists")(_non_blank_str_list)
    _validate_ip_lists = field_validator("ip_lists")(_non_blank_str_list)
    _validate_effect = field_validator("effect")(_known_effect)


class GuardrailPatch(BaseModel):
    """``PATCH /guardrails/{rule_id}`` body. Every field is optional --
    ``model_fields_set`` (via ``model_dump(exclude_unset=True)``) is what
    lets the handler tell "omitted, keep the current value" apart from
    "explicitly set to null, clear it" for ``min_priority``/
    ``min_risk_score``."""

    name: Optional[str] = None
    enabled: Optional[bool] = None
    action_types: Optional[list[ActionType]] = None
    categories: Optional[list[IncidentCategory]] = None
    sam_account_names: Optional[list[str]] = None
    account_lists: Optional[list[str]] = None
    ip_lists: Optional[list[str]] = None
    min_priority: Optional[Priority] = None
    min_risk_score: Optional[int] = None
    effect: Optional[str] = None

    _validate_name = field_validator("name")(_non_blank_name)
    _validate_accounts = field_validator("sam_account_names")(_non_blank_str_list)
    _validate_account_lists = field_validator("account_lists")(_non_blank_str_list)
    _validate_ip_lists = field_validator("ip_lists")(_non_blank_str_list)
    _validate_effect = field_validator("effect")(_known_effect)


def _serialize(
    *,
    rule_id: str,
    name: str,
    enabled: bool,
    action_types: list,
    categories: list,
    sam_account_names: Optional[list],
    account_lists: Optional[list],
    ip_lists: Optional[list],
    min_priority,
    min_risk_score: Optional[int],
    effect: str,
) -> dict:
    """The stored/returned rule shape -- plain strings, never enum members."""
    return {
        "id": rule_id,
        "name": name,
        "enabled": enabled,
        "action_types": [a.value if isinstance(a, ActionType) else a for a in action_types],
        "categories": [c.value if isinstance(c, IncidentCategory) else c for c in categories],
        # Free text, stored as the operator typed it -- the case-insensitive
        # comparison happens in ``agents/guardrails.py``, not here.
        "sam_account_names": [str(s) for s in (sam_account_names or [])],
        # Ids referencing named entity lists (membership resolved live).
        "account_lists": [str(s) for s in (account_lists or [])],
        "ip_lists": [str(s) for s in (ip_lists or [])],
        "min_priority": (
            min_priority.value if isinstance(min_priority, Priority) else min_priority
        ),
        "min_risk_score": min_risk_score,
        "effect": effect,
    }


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------


@router.get("/guardrails")
async def list_guardrails(request: Request) -> list[dict]:
    """Every stored guardrail rule, in the order they were created."""
    return await _load_rules(_config_service(request))


@router.post("/guardrails")
async def create_guardrail(body: GuardrailCreate, request: Request) -> dict:
    """Create a new guardrail rule. The id is always server-generated and
    the rule always starts ``enabled``."""
    if _escalate_needs_target(body.effect, body.min_priority):
        raise HTTPException(
            status_code=400,
            detail=(
                "An 'escalate_priority' rule needs a target min_priority "
                "to escalate to -- without one it would never do anything."
            ),
        )

    config_service = _config_service(request)
    rules = await _load_rules(config_service)

    rule = _serialize(
        rule_id=str(uuid.uuid4()),
        name=body.name,
        enabled=True,
        action_types=body.action_types,
        categories=body.categories,
        sam_account_names=body.sam_account_names,
        account_lists=body.account_lists,
        ip_lists=body.ip_lists,
        min_priority=body.min_priority,
        min_risk_score=body.min_risk_score,
        effect=body.effect,
    )
    rules.append(rule)
    await _save_rules(config_service, rules)
    return rule


@router.patch("/guardrails/{rule_id}")
async def patch_guardrail(rule_id: str, body: GuardrailPatch, request: Request) -> dict:
    """Edit any subset of a rule's fields. A field omitted from the body is
    left untouched; a field explicitly sent as ``null`` is cleared (only
    meaningful for the optional ``min_priority``/``min_risk_score``)."""
    config_service = _config_service(request)
    rules = await _load_rules(config_service)

    index = next((i for i, r in enumerate(rules) if r.get("id") == rule_id), None)
    if index is None:
        raise HTTPException(status_code=404, detail=f"No guardrail rule '{rule_id}'")

    existing = rules[index]
    updates = body.model_dump(exclude_unset=True)

    merged_effect = updates.get("effect", existing.get("effect"))
    if "min_priority" in updates:
        merged_min_priority = updates["min_priority"]
        if isinstance(merged_min_priority, Priority):
            merged_min_priority = merged_min_priority.value
    else:
        merged_min_priority = existing.get("min_priority")

    if _escalate_needs_target(merged_effect, merged_min_priority):
        raise HTTPException(
            status_code=400,
            detail=(
                "An 'escalate_priority' rule needs a target min_priority "
                "to escalate to -- without one it would never do anything."
            ),
        )

    merged = dict(existing)
    for field, value in updates.items():
        if field == "action_types":
            merged[field] = [a.value if isinstance(a, ActionType) else a for a in value]
        elif field == "categories":
            merged[field] = [c.value if isinstance(c, IncidentCategory) else c for c in value]
        elif field == "min_priority":
            merged[field] = merged_min_priority
        else:
            merged[field] = value

    rules[index] = merged
    await _save_rules(config_service, rules)
    return merged


@router.delete("/guardrails/{rule_id}")
async def delete_guardrail(rule_id: str, request: Request) -> dict:
    """Delete one rule. 404s if it doesn't exist."""
    config_service = _config_service(request)
    rules = await _load_rules(config_service)

    index = next((i for i, r in enumerate(rules) if r.get("id") == rule_id), None)
    if index is None:
        raise HTTPException(status_code=404, detail=f"No guardrail rule '{rule_id}'")

    removed = rules.pop(index)
    await _save_rules(config_service, rules)
    return {"id": removed.get("id"), "deleted": True}
