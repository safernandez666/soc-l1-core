"""Tests for ``agents/plugin_lookup.build_action_provider_map`` (finding C1).

The ActionType -> provider_id mapping used to be a hardcoded, vendor-named
dict in ``core/models.py``, which meant a third action plugin could not be
added without editing a core module. It is now derived from the plugin
manifests at runtime; these tests pin that behaviour, including the
"adding a plugin changes nothing outside its own directory" constraint.
"""

from __future__ import annotations

from agents.plugin_lookup import build_action_provider_map
from core.models import ActionType


def test_map_is_built_from_the_real_plugin_manifests(fake_registry_with_wazuh_and_ad):
    mapping = build_action_provider_map(fake_registry_with_wazuh_and_ad)

    assert mapping[ActionType.BLOCK_IP.value] == "wazuh"
    assert mapping[ActionType.ISOLATE_HOST.value] == "wazuh"
    assert mapping[ActionType.DISABLE_USER.value] == "ad"
    assert mapping[ActionType.RESET_PASSWORD.value] == "ad"
    # Action types no installed plugin declares stay unmapped -- the planner
    # then emits provider_id=None, which the executor reports honestly.
    assert ActionType.NOTIFY.value not in mapping
    assert ActionType.QUARANTINE_FILE.value not in mapping


def test_empty_or_missing_registry_yields_an_empty_map():
    assert build_action_provider_map(None) == {}
    assert build_action_provider_map({}) == {}


def test_a_new_action_plugin_is_picked_up_with_no_core_or_agent_edits(
    fake_registry_with_wazuh_and_ad, make_loaded_plugin
):
    """The "zero multi-point edits" constraint, as an executable check.

    A third action plugin is added to the registry exactly the way
    ``load_registry`` would add one -- a manifest declaring its own
    ``action_types`` plus a module exposing ``action`` -- and its action
    type becomes routable without touching ``core/models.py``,
    ``agents/plugin_lookup.py``, the planner or the executor.
    """
    registry = dict(fake_registry_with_wazuh_and_ad)
    registry["pager"] = make_loaded_plugin(
        "pager", types=["action"], action_types=["notify", "escalate"]
    )

    mapping = build_action_provider_map(registry)
    assert mapping["notify"] == "pager"
    assert mapping["escalate"] == "pager"
    # The incumbents are untouched.
    assert mapping["block_ip"] == "wazuh"
    assert mapping["disable_user"] == "ad"


def test_declared_action_types_are_ignored_without_the_action_role(make_loaded_plugin):
    """An ``action_types`` list on a plugin with no ``action`` role could
    never be dispatched to (``ExecutorAgent`` only indexes ``action``
    objects), so it must not shadow a plugin that can actually run it.
    """
    registry = {
        "liar": make_loaded_plugin("liar", types=["enricher"], action_types=["block_ip"]),
        "real": make_loaded_plugin("real", types=["action"], action_types=["block_ip"]),
    }
    assert build_action_provider_map(registry) == {"block_ip": "real"}


def test_conflicting_declarations_resolve_deterministically(make_loaded_plugin):
    """Two action plugins claiming one action type: lowest id wins, stably."""
    registry = {
        "zeta": make_loaded_plugin("zeta", types=["action"], action_types=["block_ip"]),
        "alpha": make_loaded_plugin("alpha", types=["action"], action_types=["block_ip"]),
    }
    assert build_action_provider_map(registry)["block_ip"] == "alpha"
