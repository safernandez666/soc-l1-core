"""Tests for the AD/LDAP plugin (enricher, action).

Mirrors the base ``soc-l1`` repo's ``tests/test_ldap_tools.py`` mocking
pattern: ``ldap3.MOCK_SYNC`` stands in for a real AD, with the plugin's
``_connection()`` context manager monkeypatched to yield the mock
connection instead of opening a real socket.
"""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from ldap3 import MOCK_SYNC, OFFLINE_AD_2012_R2, Connection, Server

from plugins.ad import ldap_client

BASE_DN = "DC=example,DC=local"
ADMIN_DN = "CN=admin,DC=example,DC=local"
ADMIN_PASSWORD = "test-password-OK"


@pytest.fixture
def cfg() -> ldap_client.LdapConfig:
    return ldap_client.LdapConfig(
        host="fake-server",
        port=389,
        base_dn=BASE_DN,
        bind_dn=ADMIN_DN,
        bind_password=ADMIN_PASSWORD,
        use_starttls=False,  # mock no soporta StartTLS
    )


@pytest.fixture
def mock_conn(monkeypatch: pytest.MonkeyPatch) -> Iterator[Connection]:
    """Reemplaza el context manager _connection() con una mock connection
    que tiene 1 admin (para bind) + 1 user de prueba (svc-soar)."""
    server = Server("fake-server", get_info=OFFLINE_AD_2012_R2)
    conn = Connection(server, user=ADMIN_DN, password=ADMIN_PASSWORD, client_strategy=MOCK_SYNC)

    # Admin (para bindear)
    conn.strategy.add_entry(
        ADMIN_DN,
        {
            "objectClass": ["top", "person", "user"],
            "sAMAccountName": "admin",
            "userAccountControl": 512,
            "userPassword": ADMIN_PASSWORD,
        },
    )
    # Usuario target
    test_user_dn = "CN=svc-soar,OU=Services,OU=Tech,OU=Example Corp,DC=example,DC=local"
    conn.strategy.add_entry(
        test_user_dn,
        {
            "objectClass": ["top", "person", "user"],
            "sAMAccountName": "svc-soar",
            "displayName": "Wazuh Service Account",
            "mail": "svc-soar@example.com",
            "department": "IT Security",
            "title": "Service Account",
            "memberOf": [
                "CN=Domain Users,CN=Users,DC=example,DC=local",
                "CN=Servicios,OU=Groups,DC=example,DC=local",
            ],
            "userAccountControl": 512,  # NORMAL_ACCOUNT (enabled)
            "badPwdCount": 0,
            "lockoutTime": 0,
            "pwdLastSet": 133600000000000000,  # algún filetime válido
        },
    )

    conn.bind()

    # Hookear el context manager: nuestras tools van a usar ESTA conn
    from contextlib import contextmanager

    @contextmanager
    def fake_connection(_cfg: ldap_client.LdapConfig):
        yield conn

    monkeypatch.setattr(ldap_client, "_connection", fake_connection)
    yield conn
    conn.unbind()


def test_disable_user_returns_ok_false_when_user_missing(
    cfg: ldap_client.LdapConfig, mock_conn: Connection
) -> None:
    result = ldap_client.disable_user(cfg, "nonexistent_user")
    assert result.ok is False
    assert result.message == "user not found"


def test_force_password_change_returns_ok_false_when_user_missing(
    cfg: ldap_client.LdapConfig, mock_conn: Connection
) -> None:
    result = ldap_client.force_password_change(cfg, "nonexistent_user")
    assert result.ok is False
    assert result.message == "user not found"


def test_search_user_returns_none_when_user_missing(
    cfg: ldap_client.LdapConfig, mock_conn: Connection
) -> None:
    assert ldap_client.search_user(cfg, "nonexistent_user") is None


def test_search_user_finds_real_entry(
    cfg: ldap_client.LdapConfig, mock_conn: Connection
) -> None:
    user = ldap_client.search_user(cfg, "svc-soar")
    assert user is not None
    assert user.sam == "svc-soar"
    assert user.display_name == "Wazuh Service Account"
    assert user.mail == "svc-soar@example.com"
    assert user.department == "IT Security"
    assert user.account_enabled is True
    assert user.locked_out is False
    assert user.user_account_control == 512
    assert len(user.member_of) == 2


def test_disable_user_sets_uac_bit(
    cfg: ldap_client.LdapConfig, mock_conn: Connection
) -> None:
    result = ldap_client.disable_user(cfg, "svc-soar")
    assert result.ok is True
    assert result.action == "disable_user"
    assert result.target_sam == "svc-soar"
    assert result.target_dn is not None and "svc-soar" in result.target_dn

    # Verify post-disable state
    user = ldap_client.search_user(cfg, "svc-soar")
    assert user is not None
    assert user.account_enabled is False
    assert user.user_account_control & 0x2  # ACCOUNT_DISABLE bit


def test_force_password_change_sets_pwdlastset_zero(
    cfg: ldap_client.LdapConfig, mock_conn: Connection
) -> None:
    # Verify prior state
    user_before = ldap_client.search_user(cfg, "svc-soar")
    assert user_before is not None
    assert user_before.pwd_last_set is not None  # had a value

    # Perform action
    result = ldap_client.force_password_change(cfg, "svc-soar")
    assert result.ok is True
    assert result.action == "force_password_change"
    assert result.target_dn is not None

    # Verify post state: pwdLastSet=0 -> ldap3 maps it to None in our mapper
    user_after = ldap_client.search_user(cfg, "svc-soar")
    assert user_after is not None
    assert user_after.pwd_last_set is None


# ===== Review Focus item 3 (binding): action adapter against a missing user =====


@pytest.mark.asyncio
async def test_action_execute_disable_user_missing_returns_ok_false_no_raise(
    cfg: ldap_client.LdapConfig, mock_conn: Connection
) -> None:
    from plugins.ad.action import ADActionPlugin

    action = ADActionPlugin(cfg=cfg)
    result = await action.execute(
        {"action_type": "disable_user", "params": {"sam_account_name": "ghost"}},
        dry_run=False,
    )
    assert result["ok"] is False
    assert result["status"] == "failed"
    assert result["message"] == "user not found"


@pytest.mark.asyncio
async def test_action_execute_force_password_change_missing_returns_ok_false_no_raise(
    cfg: ldap_client.LdapConfig, mock_conn: Connection
) -> None:
    from plugins.ad.action import ADActionPlugin

    action = ADActionPlugin(cfg=cfg)
    result = await action.execute(
        {"action_type": "force_password_change", "params": {"sam_account_name": "ghost"}},
        dry_run=False,
    )
    assert result["ok"] is False
    assert result["status"] == "failed"
    assert result["message"] == "user not found"


@pytest.mark.asyncio
async def test_action_execute_dry_run_does_not_touch_ldap(cfg: ldap_client.LdapConfig) -> None:
    """dry_run must short-circuit before any LDAP call -- no mock_conn fixture
    wired here on purpose, so a real connection attempt would fail loudly."""
    from plugins.ad.action import ADActionPlugin

    action = ADActionPlugin(cfg=cfg)
    result = await action.execute(
        {"action_type": "disable_user", "params": {"sam_account_name": "svc-soar"}},
        dry_run=True,
    )
    assert result["status"] == "simulated"


@pytest.mark.asyncio
async def test_enricher_enrich_returns_ad_user_for_known_sam(
    cfg: ldap_client.LdapConfig, mock_conn: Connection
) -> None:
    from plugins.ad.enricher import ADEnricherPlugin

    enricher = ADEnricherPlugin(cfg=cfg)
    result = await enricher.enrich({"sam": "svc-soar"})
    assert result["ad_user"] is not None
    assert result["ad_user"].sam == "svc-soar"


@pytest.mark.asyncio
async def test_enricher_enrich_returns_none_for_missing_sam(
    cfg: ldap_client.LdapConfig, mock_conn: Connection
) -> None:
    from plugins.ad.enricher import ADEnricherPlugin

    enricher = ADEnricherPlugin(cfg=cfg)
    result = await enricher.enrich({"sam": "ghost"})
    assert result["ad_user"] is None


def test_module_exposes_enricher_and_action_matching_protocols() -> None:
    """Structural check mirroring what ``plugins.registry.load_registry``
    does: the module exposes ``enricher``/``action`` with the right async
    method names (hasattr, not isinstance -- see plugins/base.py)."""
    import plugins.ad as ad_module

    assert hasattr(ad_module, "enricher")
    assert hasattr(ad_module.enricher, "enrich")
    assert hasattr(ad_module, "action")
    assert hasattr(ad_module.action, "execute")
