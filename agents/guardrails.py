"""Configurable, hot-applied action-level guardrails.

Before this module the platform had exactly ONE guardrail, hardcoded: a
``core.models.DESTRUCTIVE_ACTIONS`` action can never be auto-approved, no
matter what the planner says (enforced by ``agents/narrator_agent.py``'s
``_initial_status``). That rule is a permanent SAFETY FLOOR and stays
exactly where it is -- **this module is an ADDITIONAL layer on top of it,
never a replacement.** Nothing here can make an action less gated than the
floor already makes it.

A guardrail rule is a small JSON dict, stored as a list under the single
``ConfigService`` key ``"guardrails"``::

    {
      "id":             "<server-generated>",
      "name":           "Nunca deshabilitar cuentas privilegiadas",
      "enabled":        true,
      "action_types":   ["disable_user"],        # [] / absent = any
      "categories":     ["brute_force"],         # [] / absent = any
      "sam_account_names": ["krbtgt"],           # [] / absent = any
                                                 # (but see reading 3 below)
      "min_priority":   "high",                  # null = any (but see below)
      "min_risk_score": 90,                      # null = any
      "effect":         "block"                  # block | require_approval
                                                 #       | escalate_priority
    }

A rule MATCHES an action+incident when **every filter it actually carries**
matches; an absent or empty filter always matches. The enum values the
filters accept are ``core.models``'s own ``ActionType`` / ``IncidentCategory``
/ ``Priority`` values -- never a parallel list maintained here.
``sam_account_names`` is the one filter with NO closed enum behind it: it
matches the target account an identity action carries in
``action.params["sam_account_name"]`` (the field ``plugins/ad/action.py``
reads), and AD account names are free text, so it is a plain list of
strings compared EXACTLY and CASE-INSENSITIVELY (both sides ``casefold``ed
-- never substring/prefix: a rule protecting ``"admin"`` must not
accidentally veto an action on ``"admin.jdoe"``).

Effects, and where each one is enforced:

* ``"require_approval"`` -- ``agents/narrator_agent.py``'s ``_initial_status``
  forces the action's initial ``ExecutedAction.status`` to
  ``"pending_approval"`` even when the plan marked it ``automated=True,
  approval_required=False``. This is the generalization of the hardcoded
  destructive-action check to any action type.
* ``"escalate_priority"`` -- ``agents/narrator_agent.py`` raises the
  INCIDENT's ``priority`` to the rule's ``min_priority`` before the incident
  is persisted. Incident-level and applied once, from every matching
  escalate rule across all of the plan's actions (priority is not a
  per-action field).
* ``"block"`` -- ``agents/executor_agent.py``'s ``_dispatch_action_spec``
  refuses the action **before the plugin is even resolved**, so the
  plugin's ``execute()`` is never called. This is an ABSOLUTE veto: it
  applies to an action a human has already approved, deliberately, because
  a hard block is a safety rail an operator must not be able to override by
  clicking "approve" anyway. The only ways past it are disabling or editing
  the rule itself, via the guardrails UI.

Three deliberate readings of the rule shape, each of which would otherwise
be ambiguous:

1. **On an ``"escalate_priority"`` rule, ``min_priority`` is the TARGET, not
   a filter.** Applied as a filter it would make the effect dead code: a
   rule could then only fire on an incident already at or above the level it
   wants to raise it to, which is never a bump. ``min_priority`` is
   therefore skipped as a match condition for -- and only for -- that one
   effect (``rule_matches`` below). Its other filters still apply normally.
2. **A threshold filter is never satisfied by absent context.** An incident
   with ``risk_score=None`` (the field is ``Optional[int]``) does not match a
   ``min_risk_score`` rule, and an unknown priority does not match a
   ``min_priority`` rule. A threshold is evaluated against what is actually
   known rather than assumed in either direction. The realistic consequence
   is confined to ``ExecutorAgent``'s single-action payload mode (a dev/test
   contract that carries no incident body); the whole-incident mode that
   ``api/main.py``'s approve route actually uses re-reads the full incident
   from Redis and supplies real category/priority/risk_score.
3. **A filter that cannot be evaluated does not default to true either.** A
   rule carrying a non-empty ``sam_account_names`` does NOT match an action
   that has no ``sam_account_name`` param at all (a ``block_ip``/
   ``isolate_host`` action, or a ``disable_user`` whose planner never filled
   that field in): the filter is unevaluable there, and -- exactly as in
   reading 2 -- an unevaluable filter is read as NO MATCH rather than as a
   wildcard. The alternative (an absent param satisfies an account filter)
   would silently turn "block actions against krbtgt" into "block every
   action of these types", a far broader rule than the operator wrote.
   The flip side, stated plainly because it is the real residual risk: an
   account-scoped rule protects NOTHING on an action whose
   ``sam_account_name`` the planner failed to populate, so such a rule is a
   complement to -- never a substitute for -- the ``action_types`` filter
   and the ``DESTRUCTIVE_ACTIONS`` approval floor.

Everything here re-reads ``ConfigService`` on EVERY call and caches nothing
-- that is what makes a rule created in the UI apply to the next action with
no restart, the same philosophy as ``api/plugin_state.is_plugin_enabled``.
"""

from __future__ import annotations

from enum import Enum
from typing import Any, Iterable, Optional, Sequence

import structlog

from core.entity_lists import load_lists, load_lists_or_raise, value_in_any
from core.models import Priority

logger = structlog.get_logger(__name__)

# The single ``ConfigService`` key holding the whole rule list, as
# ``{"rules": [ ... ]}``. A dict (rather than a bare list) because
# ``ConfigService.set``'s column is a jsonb object and its signature is
# typed ``value: dict``; the wrapper also leaves room for a future
# schema-version field without a migration.
GUARDRAILS_KEY = "guardrails"
RULES_FIELD = "rules"

EFFECT_BLOCK = "block"
EFFECT_REQUIRE_APPROVAL = "require_approval"
EFFECT_ESCALATE_PRIORITY = "escalate_priority"
EFFECTS: tuple[str, ...] = (EFFECT_BLOCK, EFFECT_REQUIRE_APPROVAL, EFFECT_ESCALATE_PRIORITY)

# Priority ordering for ``min_priority`` ("this level or higher"), derived
# from ``core.models.Priority`` rather than re-spelled: critical > high >
# medium > low.
_PRIORITY_ORDER: tuple[Priority, ...] = (
    Priority.LOW,
    Priority.MEDIUM,
    Priority.HIGH,
    Priority.CRITICAL,
)
_PRIORITY_RANK: dict[str, int] = {p.value: rank for rank, p in enumerate(_PRIORITY_ORDER)}


def _value(raw: Any) -> Optional[str]:
    """The plain string value of an enum member / string, or ``None``.

    Call sites hand this module either real ``core.models`` enum members
    (``NarratorAgent`` holds an ``Incident`` instance) or the plain strings
    an incident's ``model_dump(mode="json")`` carries (``ExecutorAgent``
    works on dicts straight off the queue/Redis). Both must compare equal to
    a stored rule's JSON string.
    """
    if raw is None:
        return None
    if isinstance(raw, Enum):
        return str(raw.value)
    return str(raw)


def priority_rank(raw: Any) -> Optional[int]:
    """Ordinal rank of a priority value, or ``None`` if unknown/absent."""
    return _PRIORITY_RANK.get(_value(raw) or "")


def _int_or_none(raw: Any) -> Optional[int]:
    if raw is None or isinstance(raw, bool):
        return None
    try:
        return int(raw)
    except (TypeError, ValueError):
        return None


def _str_list(raw: Any) -> list[str]:
    """A rule filter list, normalized to plain strings (``[]`` when absent)."""
    if not isinstance(raw, (list, tuple, set)):
        return []
    return [v for v in (_value(item) for item in raw) if v]


def _normalized_account(raw: Any) -> Optional[str]:
    """An account name normalized for comparison, or ``None`` when absent.

    ONE normalization, used for both sides of the ``sam_account_names``
    comparison (the rule's stored values and the runtime
    ``params["sam_account_name"]``), so the two can never drift: strip
    surrounding whitespace, then ``casefold``. ``casefold`` rather than
    ``lower`` because it is the Unicode-correct case-insensitive comparison
    (and an AD sAMAccountName is not restricted to ASCII). An empty/
    whitespace-only value is ``None`` -- "no account", not "the empty
    account".
    """
    value = _value(raw)
    if value is None:
        return None
    normalized = value.strip().casefold()
    return normalized or None


def _account_list(raw: Any) -> list[str]:
    """A ``sam_account_names`` rule filter, normalized (``[]`` when absent)."""
    return [v for v in (_normalized_account(item) for item in _str_list(raw)) if v]


def rule_matches(
    rule: dict,
    *,
    action_type: Any,
    category: Any = None,
    priority: Any = None,
    risk_score: Any = None,
    sam_account_name: Any = None,
    ip_target: Any = None,
    lists_by_id: Optional[dict] = None,
) -> bool:
    """Whether *rule* applies to this action + incident context.

    ALL filters the rule carries must match; an absent/empty filter always
    matches. A rule that is not ``enabled`` never matches. See the module
    docstring for the three documented readings (escalate rules'
    ``min_priority`` is a target, not a filter; a threshold is never
    satisfied by absent context; nor is a ``sam_account_names`` filter
    satisfied by an action that carries no ``sam_account_name`` at all).

    *sam_account_name* is the target account the action carries in its
    params (``action.params["sam_account_name"]`` -- what
    ``plugins/ad/action.py`` reads), threaded in by the two enforcement
    points. ``None`` means the action has no such param.

    A rule missing the ``enabled`` key entirely (only reachable for a
    hand-edited stored value -- the API always writes it) is treated as
    ENABLED: for a safety feature, an ambiguous rule should err toward
    applying rather than toward silently not applying.
    """
    if not rule.get("enabled", True):
        return False

    effect = _value(rule.get("effect"))

    action_types = _str_list(rule.get("action_types"))
    if action_types and _value(action_type) not in action_types:
        return False

    categories = _str_list(rule.get("categories"))
    if categories and _value(category) not in categories:
        return False

    # Exact (never substring), case-insensitive, and -- per reading 3 of the
    # module docstring -- NOT satisfied by an action that carries no
    # sam_account_name at all.
    sam_account_names = _account_list(rule.get("sam_account_names"))
    if sam_account_names:
        target_account = _normalized_account(sam_account_name)
        if target_account is None or target_account not in sam_account_names:
            return False

    # Reading 1 (module docstring): on an escalate rule this field is the
    # target priority, so it is NOT a match condition there.
    if effect != EFFECT_ESCALATE_PRIORITY:
        min_rank = priority_rank(rule.get("min_priority"))
        if min_rank is not None:
            incident_rank = priority_rank(priority)
            if incident_rank is None or incident_rank < min_rank:
                return False

    min_risk = _int_or_none(rule.get("min_risk_score"))
    if min_risk is not None:
        incident_risk = _int_or_none(risk_score)
        if incident_risk is None or incident_risk < min_risk:
            return False

    # Protection lists (``core.entity_lists``). ``account_lists`` references
    # named account lists by id and matches when the action's target account
    # is a member of ANY of them; ``ip_lists`` does the same for the action's
    # target IP (exact or inside a list's CIDR). This is how a "no tocar"
    # list drives a ``block``/``require_approval`` rule: the operator curates
    # the list (static, or synced from an IdP group) once, and every rule
    # that references it follows the membership live. Per reading 3 of the
    # module docstring, a non-empty list filter is NOT satisfied by an action
    # that carries no account/IP at all, nor by a referenced list that no
    # longer exists.
    _lists = lists_by_id or {}
    account_lists = _str_list(rule.get("account_lists"))
    if account_lists:
        if sam_account_name is None or not value_in_any(_lists, account_lists, str(sam_account_name)):
            return False

    ip_lists = _str_list(rule.get("ip_lists"))
    if ip_lists:
        if ip_target is None or not value_in_any(_lists, ip_lists, str(ip_target)):
            return False

    return True


async def load_guardrails(config_service: Any) -> list[dict]:
    """Every stored guardrail rule, read live on each call.

    Returns ``[]`` -- never raises -- when there is no config service wired
    (dev/tests, same fallback as
    ``agents.plugin_lookup.resolve_enabled_plugins``), when nothing has been
    stored yet, when the stored value is unreadable/garbled, OR when the
    underlying read itself fails (eg. a transient Postgres hiccup). A
    guardrail system that crashes the pipeline it is supposed to protect
    would be a worse failure than one that is temporarily empty, and the
    fallback is logged.

    This fail-OPEN behaviour is deliberately confined to the two effects
    ``agents/narrator_agent.py`` evaluates via this function
    (``require_approval``/``escalate_priority``) -- a reviewer confirmed
    fail-open is defensible for those two (worst case: an action that
    should have needed approval runs automated, or an incident doesn't get
    escalated; both are recoverable and visible in the normal incident
    review flow). It is NOT used for the ``"block"`` effect's absolute
    veto -- see ``load_guardrails_or_raise`` and
    ``evaluate_guardrails_or_raise`` below, which
    ``agents/executor_agent.py``'s block check calls instead, specifically
    so a read failure cannot be silently read as "no block rule matched"
    and let an already-approved destructive action through.
    """
    if config_service is None:
        return []
    try:
        return await load_guardrails_or_raise(config_service)
    except Exception as exc:  # noqa: BLE001 -- never take the pipeline down
        logger.warning("guardrails_read_failed", error=str(exc))
        return []


async def load_guardrails_or_raise(config_service: Any) -> list[dict]:
    """Same contract as ``load_guardrails``, except a failure reading
    ``config_service`` is RAISED rather than swallowed into ``[]``.

    Still returns ``[]`` (never raises) for the "nothing configured yet" /
    "no config service wired" / "stored value is garbled" cases -- those
    are legitimately "no rules", not a read failure. Only an actual
    exception from ``config_service.get`` propagates. Exists for
    ``evaluate_guardrails_or_raise`` below; see its docstring for why a
    fail-OPEN fallback is wrong for the ``"block"`` effect specifically.
    """
    if config_service is None:
        return []
    stored = await config_service.get(GUARDRAILS_KEY, default=None)
    if not isinstance(stored, dict):
        if stored is not None:
            logger.warning("guardrails_stored_value_not_an_object", type=type(stored).__name__)
        return []
    rules = stored.get(RULES_FIELD)
    if not isinstance(rules, list):
        if rules is not None:
            logger.warning("guardrails_stored_rules_not_a_list", type=type(rules).__name__)
        return []
    return [r for r in rules if isinstance(r, dict)]


def _filter_matching(
    rules: list[dict],
    *,
    action_type: Any,
    category: Any,
    priority: Any,
    risk_score: Any,
    sam_account_name: Any,
    ip_target: Any,
    lists_by_id: Optional[dict],
    effects: Optional[Iterable[str]],
) -> list[dict]:
    """The subset of *rules* matching this action + incident context,
    optionally narrowed to *effects* -- shared by ``evaluate_guardrails``
    and ``evaluate_guardrails_or_raise``, which differ only in how they
    load *rules* (fail-open vs. fail-closed on a read error)."""
    wanted = set(effects) if effects is not None else None
    matched: list[dict] = []
    for rule in rules:
        if wanted is not None and _value(rule.get("effect")) not in wanted:
            continue
        if rule_matches(
            rule,
            action_type=action_type,
            category=category,
            priority=priority,
            risk_score=risk_score,
            sam_account_name=sam_account_name,
            ip_target=ip_target,
            lists_by_id=lists_by_id,
        ):
            matched.append(rule)
    return matched


async def evaluate_guardrails(
    config_service: Any,
    *,
    action_type: Any,
    category: Any = None,
    priority: Any = None,
    risk_score: Any = None,
    sam_account_name: Any = None,
    ip_target: Any = None,
    effects: Optional[Iterable[str]] = None,
) -> list[dict]:
    """Every ENABLED rule matching this action + incident context.

    Fail-OPEN on a read error (via ``load_guardrails``) -- see that
    function's docstring for why that is confined to the
    ``require_approval``/``escalate_priority`` effects
    ``agents/narrator_agent.py`` evaluates through this function.
    ``agents/executor_agent.py``'s ``"block"``-effect check uses
    ``evaluate_guardrails_or_raise`` instead.

    Args:
        config_service: A ``core.config_service.ConfigService`` or the
            structural equivalent (see
            ``api.plugin_state.ConfigServiceLike``). ``None`` means no
            guardrails are configurable in this process -> ``[]``.
        action_type: The action's ``ActionType`` (enum member or its value).
        category: The incident's ``IncidentCategory``, when known.
        priority: The incident's ``Priority``, when known.
        risk_score: The incident's ``risk_score``, when known.
        sam_account_name: The target account from the action's own params
            (``params["sam_account_name"]``), when the action has one.
        effects: Optional whitelist of effects to return, e.g.
            ``(EFFECT_BLOCK,)`` for ``ExecutorAgent``'s dispatch check.
            ``None`` returns matches of every effect.

    Returns:
        The matching rules, in stored order (the order the UI lists them in).
    """
    rules = await load_guardrails(config_service)
    lists_by_id = await _load_lists_safe(config_service)
    return _filter_matching(
        rules,
        action_type=action_type,
        category=category,
        priority=priority,
        risk_score=risk_score,
        sam_account_name=sam_account_name,
        ip_target=ip_target,
        lists_by_id=lists_by_id,
        effects=effects,
    )


async def _load_lists_safe(config_service: Any) -> dict:
    """Entity lists for the list-based rule filters, read live. Never raises:
    a list read failure falls back to ``{}`` (a rule referencing a list then
    simply does not match on that filter) -- consistent with
    ``load_guardrails``'s fail-open stance for the non-block effects. The
    block path re-reads via ``evaluate_guardrails_or_raise``, whose own
    ``load_guardrails_or_raise`` already fails CLOSED on the rules read."""
    try:
        return await load_lists(config_service)
    except Exception as exc:  # noqa: BLE001
        logger.warning("guardrail_lists_read_failed", error=str(exc))
        return {}


async def evaluate_guardrails_or_raise(
    config_service: Any,
    *,
    action_type: Any,
    category: Any = None,
    priority: Any = None,
    risk_score: Any = None,
    sam_account_name: Any = None,
    ip_target: Any = None,
    effects: Optional[Iterable[str]] = None,
) -> list[dict]:
    """Same contract as ``evaluate_guardrails``, except a
    ``config_service.get`` failure is RAISED instead of silently treated as
    "no rules matched".

    This is the one guardrail entry point that does NOT fail open, for the
    one effect that must not: ``agents/executor_agent.py``'s ``"block"``
    check is an ABSOLUTE veto over an action a human may have already
    approved. Reading that as "no block rule matched" during a transient
    config-store outage would let an approved destructive action execute
    precisely when the operator believes it is vetoed, with only a
    ``logger.warning`` as the trace. The caller is expected to treat a
    raised exception from this function as "refuse to dispatch" -- the
    same outcome as if a block rule had matched -- never as "proceed".

    ``require_approval``/``escalate_priority`` (evaluated by
    ``agents/narrator_agent.py`` via ``evaluate_guardrails``) keep the
    original fail-open behaviour -- confirmed defensible on review -- so
    this is an additional entry point, not a change to the first.
    """
    rules = await load_guardrails_or_raise(config_service)
    # Fail-CLOSED on the protection lists too: a list read error or a corrupt
    # row must raise (→ executor refuses to dispatch), not degrade to "{}" and
    # let a list-based block rule silently stop matching.
    lists_by_id = await load_lists_or_raise(config_service)
    return _filter_matching(
        rules,
        action_type=action_type,
        category=category,
        priority=priority,
        risk_score=risk_score,
        sam_account_name=sam_account_name,
        ip_target=ip_target,
        lists_by_id=lists_by_id,
        effects=effects,
    )


def rule_label(rule: dict) -> str:
    """Human-readable identification of a rule for an error message/log."""
    name = rule.get("name")
    if isinstance(name, str) and name.strip():
        return name.strip()
    return str(rule.get("id") or "regla sin nombre")


def blocked_message(rules: Sequence[dict]) -> str:
    """The ``error``/``result_message`` text for an action a rule vetoed."""
    return "blocked by guardrail: " + ", ".join(rule_label(r) for r in rules)


def escalation_target(rules: Iterable[dict], current_priority: Any) -> Optional[str]:
    """The priority *current_priority* should be raised to, or ``None``.

    Takes the HIGHEST ``min_priority`` among the matching
    ``escalate_priority`` *rules* and returns it only when it is strictly
    above the incident's current priority -- an escalate rule never
    downgrades. An escalate rule with no ``min_priority`` is meaningless
    (nothing to escalate to) and is skipped, with a warning: the API refuses
    to create one, so this is only reachable for a hand-edited stored value.
    """
    current_rank = priority_rank(current_priority)
    best_rank = current_rank if current_rank is not None else -1
    best_value: Optional[str] = None

    for rule in rules:
        if _value(rule.get("effect")) != EFFECT_ESCALATE_PRIORITY:
            continue
        target = _value(rule.get("min_priority"))
        target_rank = priority_rank(target)
        if target_rank is None:
            logger.warning("guardrail_escalate_rule_without_target_priority", rule=rule_label(rule))
            continue
        if target_rank > best_rank:
            best_rank = target_rank
            best_value = target

    return best_value
