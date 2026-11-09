"""Tests for ``agents/plugin_lookup.build_action_provider_map`` (finding C1).

The ActionType -> provider_id mapping used to be a hardcoded, vendor-named
dict in ``core/models.py``, which meant a third action plugin could not be
added without editing a core module. It is now derived from the plugin
manifests at runtime; these tests pin that behaviour, including the
"adding a plugin changes nothing outside its own directory" constraint.
"""

from __future__ import annotations

import pytest

from agents.plugin_lookup import apply_config, build_action_provider_map, resolve_enabled_plugins
from api.plugin_state import set_plugin_enabled
from core.models import ActionType


def test_map_is_built_from_the_real_plugin_manifests(fake_registry_with_wazuh_and_ad):
    mapping = build_action_provider_map(fake_registry_with_wazuh_and_ad)

    # block_ip is declared by both wazuh and fortinet: with no enabled-state
    # filter and no preference, the lowest plugin id wins (see the conflict
    # rule); restricted to the enabled plugins it goes back to wazuh.
    assert mapping[ActionType.BLOCK_IP.value] == "fortinet"
    assert build_action_provider_map(
        fake_registry_with_wazuh_and_ad, enabled_ids={"wazuh", "ad"}
    )[ActionType.BLOCK_IP.value] == "wazuh"
    # isolate_host is declared by both edr and wazuh: lowest id (edr) wins with
    # no preference; restricted to the enabled plugins without edr it goes to wazuh.
    assert mapping[ActionType.ISOLATE_HOST.value] == "edr"
    assert build_action_provider_map(
        fake_registry_with_wazuh_and_ad, enabled_ids={"wazuh", "ad"}
    )[ActionType.ISOLATE_HOST.value] == "wazuh"
    assert mapping[ActionType.DISABLE_USER.value] == "ad"
    assert mapping[ActionType.RESET_PASSWORD.value] == "ad"
    # notify/escalate are now backed by the notifications plugin.
    assert mapping[ActionType.NOTIFY.value] == "notify"
    assert mapping[ActionType.ESCALATE.value] == "notify"
    # Action types no installed plugin declares stay unmapped -- the planner
    # then emits provider_id=None, which the executor reports honestly.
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

    mapping = build_action_provider_map(registry, enabled_ids={"wazuh", "ad", "pager"})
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


# ---------------------------------------------------------------------------
# Regression: re-review of finding C2's fix found that resolving a plugin's
# config via ``api.plugin_state.effective_config`` (manifest defaults merged
# with the operator's override) before pushing it into ``reconfigure`` made
# ``plugins.base.pick_config`` unable to tell "the operator never touched
# this field" apart from "the operator explicitly set it to the manifest's
# placeholder default" -- so with NO operator override stored at all, every
# reconfigurable plugin got silently flipped from its environment-derived
# state to the manifest's literal defaults (e.g. Wazuh TLS verification
# forced off, AD repointed at the RFC 5737 placeholder IP). These tests
# exercise the REAL ``plugins/wazuh/action.py`` object through the exact
# path ``agents/executor_agent.py`` and ``agents/enrichment_agent.py`` use --
# ``resolve_enabled_plugins`` + ``apply_config`` -- to confirm the fix (using
# ``api.plugin_state.operator_override`` instead) actually closes it.
# ---------------------------------------------------------------------------


def _wazuh_config_schema() -> dict:
    """A trimmed stand-in for the real ``wazuh`` manifest's ``config_schema``.

    ``verify_ssl``'s manifest default is ``False`` -- same as the real
    plugin.yaml -- which is the exact field the regression flipped.
    """
    return {
        "type": "object",
        "properties": {
            "url": {"type": "string", "default": ""},
            "user": {"type": "string", "default": ""},
            "password": {"type": "string", "default": "", "secret": True},
            "ar_block_agents": {"type": "string", "default": "000"},
            "ar_isolate_command": {"type": "string", "default": ""},
            "verify_ssl": {"type": "boolean", "default": False},
        },
    }


@pytest.mark.asyncio
async def test_no_operator_override_keeps_the_plugins_environment_derived_config(
    fake_config_service, make_loaded_plugin
):
    """The exact scenario the re-review found: no operator override stored
    at all, and an environment-derived ``current`` that differs from the
    manifest's own default. It must survive ``reconfigure`` untouched.
    """
    from plugins.wazuh.action import WazuhActionPlugin, WazuhActiveResponse

    # Stands in for "WAZUH_API_VERIFY_SSL=true was set in the environment
    # when this plugin's module-level instance was built" -- the opposite
    # of the manifest's own ``verify_ssl: false`` default.
    env_derived_client = WazuhActiveResponse(
        api_url="https://env-manager:55000",
        username="env-user",
        password="env-pass",
        verify_ssl=True,
    )
    plugin = WazuhActionPlugin(client=env_derived_client)
    assert plugin._client.verify_ssl is True

    registry = {
        "wazuh": make_loaded_plugin(
            "wazuh",
            types=["action"],
            action_types=["block_ip"],
            config_schema=_wazuh_config_schema(),
            action=plugin,
        )
    }
    await set_plugin_enabled(fake_config_service, "wazuh", True)
    # No ``plugin_config:wazuh`` key ever written -- the operator has
    # touched nothing.

    resolved = await resolve_enabled_plugins(registry, fake_config_service, "action")
    assert len(resolved) == 1
    apply_config(resolved[0].obj, resolved[0].config)

    assert plugin._client.verify_ssl is True, (
        "verify_ssl must stay environment-derived (True); the regression "
        "silently flipped it to the manifest's placeholder default (False)"
    )
    assert plugin._client.api_url == "https://env-manager:55000"


@pytest.mark.asyncio
async def test_operator_override_still_wins_over_environment_and_manifest_default(
    fake_config_service, make_loaded_plugin
):
    """The complementary case: when the operator DOES set an override, it
    wins over both the environment-derived current value and the
    manifest's own default.
    """
    from plugins.wazuh.action import WazuhActionPlugin, WazuhActiveResponse

    env_derived_client = WazuhActiveResponse(
        api_url="https://env-manager:55000",
        username="env-user",
        password="env-pass",
        verify_ssl=False,  # matches the manifest default -- the override below is unambiguous
    )
    plugin = WazuhActionPlugin(client=env_derived_client)

    registry = {
        "wazuh": make_loaded_plugin(
            "wazuh",
            types=["action"],
            action_types=["block_ip"],
            config_schema=_wazuh_config_schema(),
            action=plugin,
        )
    }
    await set_plugin_enabled(fake_config_service, "wazuh", True)
    await fake_config_service.set(
        "plugin_config:wazuh", {"url": "https://ui-manager:55000", "verify_ssl": True}
    )

    resolved = await resolve_enabled_plugins(registry, fake_config_service, "action")
    apply_config(resolved[0].obj, resolved[0].config)

    assert plugin._client.verify_ssl is True
    assert plugin._client.api_url == "https://ui-manager:55000"


# ---------------------------------------------------------------------------
# Enabled-only candidates + operator preference (added with the Fortinet
# plugin, which declares block_ip like Wazuh does).
# ---------------------------------------------------------------------------


def test_disabled_plugins_are_never_selected_even_with_the_lowest_id(make_loaded_plugin):
    registry = {
        "fortinet": make_loaded_plugin("fortinet", types=["action"], action_types=["block_ip"]),
        "wazuh": make_loaded_plugin("wazuh", types=["action"], action_types=["block_ip", "isolate_host"]),
    }
    mapping = build_action_provider_map(registry, enabled_ids={"wazuh"})
    assert mapping == {"block_ip": "wazuh", "isolate_host": "wazuh"}
    assert build_action_provider_map(registry, enabled_ids=set()) == {}


def test_operator_preference_wins_when_its_plugin_is_a_candidate(make_loaded_plugin):
    registry = {
        "fortinet": make_loaded_plugin("fortinet", types=["action"], action_types=["block_ip"]),
        "wazuh": make_loaded_plugin("wazuh", types=["action"], action_types=["block_ip"]),
    }
    both = {"fortinet", "wazuh"}
    assert build_action_provider_map(registry, enabled_ids=both)["block_ip"] == "fortinet"  # lowest id
    assert build_action_provider_map(registry, enabled_ids=both, preferences={"block_ip": "wazuh"})["block_ip"] == "wazuh"
    # A preference for a plugin that is disabled (or doesn't declare the type) is ignored, not honoured blindly.
    assert build_action_provider_map(registry, enabled_ids={"wazuh"}, preferences={"block_ip": "fortinet"})["block_ip"] == "wazuh"


@pytest.mark.asyncio
async def test_resolve_action_providers_reads_enabled_state_and_preference(
    make_loaded_plugin, fake_config_service
):
    from agents.plugin_lookup import resolve_action_providers
    from api.plugin_state import set_action_preference

    registry = {
        "fortinet": make_loaded_plugin("fortinet", types=["action"], action_types=["block_ip"]),
        "wazuh": make_loaded_plugin("wazuh", types=["action"], action_types=["block_ip"]),
    }
    assert await resolve_action_providers(registry, fake_config_service) == {}  # nothing enabled yet
    await set_plugin_enabled(fake_config_service, "wazuh", True)
    assert (await resolve_action_providers(registry, fake_config_service))["block_ip"] == "wazuh"
    await set_plugin_enabled(fake_config_service, "fortinet", True)
    await set_action_preference(fake_config_service, "block_ip", "fortinet")
    assert (await resolve_action_providers(registry, fake_config_service))["block_ip"] == "fortinet"
    # No config service at all (dev/tests): every registered plugin counts.
    assert (await resolve_action_providers(registry, None))["block_ip"] == "fortinet"
