"""LDAP/AD client -- search, disable user, force password change.

Ported verbatim (logic unchanged) from the base ``soc-l1`` repo's
``src/tools/ldap.py``, which is already vendor-neutral by construction (the
"AD" plugins in client forks like ``soc-albanesi``/``BancoFormosa`` actually
wrap Entra ID/cloud, not this on-prem LDAP scope -- see task-4-brief.md).

``ADUser`` and ``LdapActionResult`` are ported from the base repo's
``src/models.py`` (unchanged fields). ``LdapConfig`` is ported from the base
repo's ``src/config.py``, trimmed to exactly the fields this task's brief
lists as consumed (``host``, ``port``, ``bind_dn``, ``bind_password``,
``base_dn``, ``use_starttls``, ``timeout``), plus ``validate_tls`` added by
final-review finding I6 -- the base repo's version also
layers env-var / credentials-file resolution (``pydantic-settings``
``BaseSettings`` with a ``model_validator`` reading
``LDAP_BIND_PASSWORD_B64`` or ``/root/.ad_wazuh_credentials``). That
resolution is deployment plumbing specific to the base repo's single-tenant
service, not part of the ported LDAP tool logic itself, and this plugin's
values come from the marketplace's ``config_schema`` instead -- so it is
left out here as a deliberate deviation (see task-4-report.md).

Para los tests usamos ldap3.MOCK_SYNC en lugar de un AD real.
"""

from __future__ import annotations

import ssl
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Iterator

from ldap3 import (
    ALL,
    MODIFY_REPLACE,
    SIMPLE,
    SUBTREE,
    Connection,
    Server,
    Tls,
)
from ldap3.core.exceptions import LDAPException
from ldap3.utils.conv import escape_filter_chars
from pydantic import BaseModel, ConfigDict, Field

# ===== Config =====


class LdapConfig(BaseModel):
    """Connection settings for an on-prem AD/LDAP server.

    Fields match the base repo's ``src/config.py`` ``LdapConfig`` (see
    module docstring for the deliberate trim).
    """

    model_config = ConfigDict(extra="forbid")

    host: str = Field(default="192.0.2.10")  # RFC 5737 documentation IP
    port: int = Field(default=389)
    bind_dn: str = Field(default="")
    bind_password: str = Field(default="")
    base_dn: str = Field(default="DC=example,DC=local")
    use_starttls: bool = Field(default=True)
    # Whether the directory's certificate is verified during STARTTLS
    # (finding I6). Defaults to True (``ssl.CERT_REQUIRED``): an unverified
    # TLS session protects the bind password from a passive observer but not
    # from an active one, which is the threat a domain-admin-capable service
    # account's credentials actually face. Turn it off explicitly -- and
    # only -- for a lab directory with a self-signed CA.
    validate_tls: bool = Field(default=True)
    timeout: int = Field(default=10)


# ===== Models =====


class ADUser(BaseModel):
    """Snapshot de un usuario en AD post-search."""

    model_config = ConfigDict(extra="forbid")
    dn: str
    sam: str
    display_name: str | None = None
    mail: str | None = None
    department: str | None = None
    title: str | None = None
    manager: str | None = None
    member_of: list[str] = Field(default_factory=list)
    account_enabled: bool
    locked_out: bool
    last_logon: str | None = None
    bad_pwd_count: int = 0
    pwd_last_set: str | None = None
    user_account_control: int


class LdapActionResult(BaseModel):
    """Resultado de una operación de modificación en AD."""

    model_config = ConfigDict(extra="forbid")
    ok: bool
    action: str
    target_sam: str
    target_dn: str | None = None
    message: str | None = None


# ===== Tools =====

# AD userAccountControl bit flags relevantes
UAC_ACCOUNT_DISABLE = 0x0002
UAC_LOCKOUT = 0x0010

# Atributos que pedimos al search de usuario
USER_ATTRS = [
    "distinguishedName",
    "sAMAccountName",
    "displayName",
    "mail",
    "department",
    "title",
    "manager",
    "memberOf",
    "userAccountControl",
    "lockoutTime",
    "lastLogonTimestamp",
    "badPwdCount",
    "pwdLastSet",
]


def _user_filter(sam_account_name: str) -> str:
    """Build the ``sAMAccountName`` search filter, safely (finding I6).

    ``sam_account_name`` reaches here from an incident's ``user`` field --
    on an internet-facing portal, a string an attacker typed. Interpolated
    raw it is an LDAP filter injection: ``*`` matches every account, and
    ``)(objectClass=*`` rewrites the filter's structure outright. ``ldap3``'s
    own ``escape_filter_chars`` escapes the RFC 4515 special characters.

    Used by all three search sites below so no future one can forget it.
    """
    return f"(&(objectClass=user)(sAMAccountName={escape_filter_chars(sam_account_name or '')}))"


@contextmanager
def _connection(cfg: LdapConfig) -> Iterator[Connection]:
    """Context manager: abre conexión, hace STARTTLS si corresponde, bind, cierra."""
    tls = (
        Tls(validate=ssl.CERT_REQUIRED if cfg.validate_tls else ssl.CERT_NONE)
        if cfg.use_starttls
        else None
    )
    server = Server(cfg.host, port=cfg.port, use_ssl=False, get_info=ALL, tls=tls, connect_timeout=cfg.timeout)
    conn = Connection(
        server,
        user=cfg.bind_dn,
        password=cfg.bind_password,
        authentication=SIMPLE,
        auto_bind=False,
        receive_timeout=cfg.timeout,
    )
    try:
        conn.open()
        if cfg.use_starttls:
            if not conn.start_tls():
                raise LDAPException(f"STARTTLS failed: {conn.result}")
        if not conn.bind():
            raise LDAPException(f"Bind failed: {conn.result}")
        yield conn
    finally:
        try:
            conn.unbind()
        except Exception:
            pass


def _ad_filetime_to_iso(raw_value) -> str | None:
    """AD guarda timestamps como uint64 con epoch 1601-01-01 (100ns ticks).
    Cero / epoch significa "nunca" o "force change at next logon" -> devolvemos None.
    """
    if raw_value is None or raw_value == 0:
        return None
    if isinstance(raw_value, datetime):
        # ldap3 deserializa filetime=0 como datetime(1601,1,1) -> tratarlo como None
        if raw_value.year == 1601:
            return None
        return raw_value.isoformat()
    try:
        ticks = int(raw_value)
        if ticks == 0:
            return None
        # AD epoch a Unix epoch
        secs = ticks / 10_000_000 - 11644473600
        return datetime.fromtimestamp(secs, tz=timezone.utc).isoformat()
    except (TypeError, ValueError):
        return None


def _entry_to_aduser(entry) -> ADUser:
    """Mapea un entry de ldap3 a ADUser."""
    attrs = entry.entry_attributes_as_dict
    uac = int((attrs.get("userAccountControl") or [0])[0])
    lockout_time = (attrs.get("lockoutTime") or [0])[0]
    locked_out = bool(uac & UAC_LOCKOUT) or (
        isinstance(lockout_time, int) and lockout_time > 0
    )
    member_of = attrs.get("memberOf") or []
    return ADUser(
        dn=entry.entry_dn,
        sam=(attrs.get("sAMAccountName") or [""])[0],
        display_name=(attrs.get("displayName") or [None])[0],
        mail=(attrs.get("mail") or [None])[0],
        department=(attrs.get("department") or [None])[0],
        title=(attrs.get("title") or [None])[0],
        manager=(attrs.get("manager") or [None])[0],
        member_of=list(member_of),
        account_enabled=not bool(uac & UAC_ACCOUNT_DISABLE),
        locked_out=locked_out,
        last_logon=_ad_filetime_to_iso((attrs.get("lastLogonTimestamp") or [None])[0]),
        bad_pwd_count=int((attrs.get("badPwdCount") or [0])[0] or 0),
        pwd_last_set=_ad_filetime_to_iso((attrs.get("pwdLastSet") or [None])[0]),
        user_account_control=uac,
    )


def search_user(cfg: LdapConfig, sam_account_name: str) -> ADUser | None:
    """Busca un usuario por sAMAccountName. Devuelve None si no existe."""
    with _connection(cfg) as conn:
        conn.search(
            search_base=cfg.base_dn,
            search_filter=_user_filter(sam_account_name),
            search_scope=SUBTREE,
            attributes=USER_ATTRS,
            size_limit=1,
        )
        if not conn.entries:
            return None
        return _entry_to_aduser(conn.entries[0])


def list_group_members(cfg: LdapConfig, group: str) -> list[str]:
    """sAMAccountNames of the members of *group*, resolved transitively.

    *group* is a group's CN (``Domain Admins``) or its full DN. Nested groups
    are included via AD's ``LDAP_MATCHING_RULE_IN_CHAIN`` (1.2.840.113556.1.4.1941):
    a user in a group that is a member of the target group is a member too --
    which is how admin groups actually nest. Raises on a bind/search failure so
    the sync records an honest error.
    """
    with _connection(cfg) as conn:
        group_dn = group.strip()
        if "=" not in group_dn:  # a CN, not a DN -> resolve it under base_dn
            conn.search(
                search_base=cfg.base_dn,
                search_filter=f"(&(objectClass=group)(cn={escape_filter_chars(group_dn)}))",
                search_scope=SUBTREE,
                attributes=["distinguishedName"],
                size_limit=1,
            )
            if not conn.entries:
                raise LDAPException(f"grupo no encontrado: {group}")
            group_dn = str(conn.entries[0].entry_dn)

        members: list[str] = []
        conn.search(
            search_base=cfg.base_dn,
            search_filter=(
                "(&(objectClass=user)"
                f"(memberOf:1.2.840.113556.1.4.1941:={escape_filter_chars(group_dn)}))"
            ),
            search_scope=SUBTREE,
            attributes=["sAMAccountName"],
        )
        for entry in conn.entries:
            sam = getattr(entry, "sAMAccountName", None)
            value = str(sam.value if hasattr(sam, "value") else sam or "").strip()
            if value:
                members.append(value)
    return members


def disable_user(cfg: LdapConfig, sam_account_name: str) -> LdapActionResult:
    """Setea el bit ACCOUNTDISABLE (0x2) en userAccountControl."""
    with _connection(cfg) as conn:
        conn.search(
            search_base=cfg.base_dn,
            search_filter=_user_filter(sam_account_name),
            search_scope=SUBTREE,
            attributes=["distinguishedName", "userAccountControl"],
            size_limit=1,
        )
        if not conn.entries:
            return LdapActionResult(
                ok=False,
                action="disable_user",
                target_sam=sam_account_name,
                message="user not found",
            )
        entry = conn.entries[0]
        current_uac = int(entry.entry_attributes_as_dict.get("userAccountControl", [512])[0])
        new_uac = current_uac | UAC_ACCOUNT_DISABLE
        ok = conn.modify(entry.entry_dn, {"userAccountControl": [(MODIFY_REPLACE, [new_uac])]})
        return LdapActionResult(
            ok=ok,
            action="disable_user",
            target_sam=sam_account_name,
            target_dn=entry.entry_dn,
            message=None if ok else str(conn.result),
        )


def force_password_change(cfg: LdapConfig, sam_account_name: str) -> LdapActionResult:
    """Setea pwdLastSet=0 -> usuario debe cambiar pw en próximo logon."""
    with _connection(cfg) as conn:
        conn.search(
            search_base=cfg.base_dn,
            search_filter=_user_filter(sam_account_name),
            search_scope=SUBTREE,
            attributes=["distinguishedName"],
            size_limit=1,
        )
        if not conn.entries:
            return LdapActionResult(
                ok=False,
                action="force_password_change",
                target_sam=sam_account_name,
                message="user not found",
            )
        dn = conn.entries[0].entry_dn
        ok = conn.modify(dn, {"pwdLastSet": [(MODIFY_REPLACE, [0])]})
        return LdapActionResult(
            ok=ok,
            action="force_password_change",
            target_sam=sam_account_name,
            target_dn=dn,
            message=None if ok else str(conn.result),
        )
