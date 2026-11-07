"""Provider presets for the authentication settings page -- DATA, not code.

``core/auth.py`` is deliberately vendor-free (a test greps it for provider
hostnames): the manager takes an issuer and endpoints and knows nothing
about who issued them. What an operator wants, though, is to pick "Entra
ID" and type a tenant id. These presets bridge the two: ``apply_preset``
fills the endpoint/scope/claim fields a provider is known to use when the
configuration left them empty. The real source of the endpoints is still
the provider's discovery document (``core.auth.discover_oidc``, run by
``POST /settings/auth/test``); the preset is what makes the first attempt
work before discovery, and what the UI shows as hints.
"""

from __future__ import annotations

OIDC_PROVIDERS: dict[str, dict] = {
    "entra": {
        "label": "Microsoft Entra ID",
        "issuer_hint": "https://login.microsoftonline.com/<tenant-id>/v2.0",
        "authorize": "https://login.microsoftonline.com/{tenant}/oauth2/v2.0/authorize",
        "token": "https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token",
        "groups_claim": "groups",
        "scopes": "openid profile email",
        "help": "Registrá una aplicación en Entra ID, agregá el claim de grupos (groups) al id_token y usá los Object IDs de los grupos en el mapeo.",
    },
    "okta": {
        "label": "Okta",
        "issuer_hint": "https://<org>.okta.com (o https://<org>.okta.com/oauth2/default)",
        "authorize": "{issuer}/oauth2/v1/authorize",
        "token": "{issuer}/oauth2/v1/token",
        "groups_claim": "groups",
        "scopes": "openid profile email groups",
        "help": "Creá una app OIDC (Web) en Okta, habilitá el scope groups con un claim 'groups' en el id_token y mapeá los nombres de grupo.",
    },
    "adfs": {
        "label": "Active Directory (ADFS)",
        "issuer_hint": "https://adfs.<empresa>/adfs",
        "authorize": "{issuer}/oauth2/authorize",
        "token": "{issuer}/oauth2/token",
        "groups_claim": "groups",
        "scopes": "openid profile email allatclaims",
        "help": "Registrá un Application Group (Server application + Web API) en ADFS y emití los grupos (Token-Groups) como claim 'groups'.",
    },
    "generic": {
        "label": "Otro proveedor OpenID Connect",
        "issuer_hint": "https://<idp>/realms/<realm>",
        "authorize": "",
        "token": "",
        "groups_claim": "groups",
        "scopes": "openid profile email",
        "help": "Cualquier proveedor OpenID Connect con discovery (Keycloak, Authentik, Auth0...).",
    },
}


def apply_preset(cfg: dict) -> dict:
    """Return *cfg* with the empty OIDC fields filled from its provider preset."""
    preset = OIDC_PROVIDERS.get(str(cfg.get("oidc_provider") or "generic").lower())
    if not preset:
        return cfg
    out = dict(cfg)
    if not out.get("oidc_authorize_url"):
        out["oidc_authorize_url"] = preset["authorize"]
    if not out.get("oidc_token_url"):
        out["oidc_token_url"] = preset["token"]
    if not out.get("oidc_scopes"):
        out["oidc_scopes"] = preset["scopes"]
    if not out.get("oidc_groups_claim"):
        out["oidc_groups_claim"] = preset["groups_claim"]
    return out


def providers_for_ui() -> dict[str, dict]:
    return {k: {"label": v["label"], "issuer_hint": v["issuer_hint"], "help": v["help"]} for k, v in OIDC_PROVIDERS.items()}
