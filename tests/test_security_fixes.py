"""Regression tests for the security-audit fixes (2026-11-09)."""

from __future__ import annotations

import pytest

from core.auth import merge_config
from core.cases import _MAX_CASE_INCIDENTS, correlate_incident
from core.entity_lists import LISTS_KEY, load_lists_or_raise


# --------------------------------------------------------------------------- #
# H2 — the redaction mask must never overwrite a stored secret
# --------------------------------------------------------------------------- #
def test_merge_config_ignores_masked_secret_but_applies_real_change():
    base = {"session_secret": "REAL-SECRET", "oidc_client_secret": "OLD-CS"}
    out = merge_config(base, {"session_secret": "********", "oidc_client_secret": "new-cs"})
    assert out["session_secret"] == "REAL-SECRET"   # mask ignored -> stored kept
    assert out["oidc_client_secret"] == "new-cs"    # a genuine new value still applies


# --------------------------------------------------------------------------- #
# H3 — list load for the block guardrail path fails CLOSED
# --------------------------------------------------------------------------- #
@pytest.mark.asyncio
async def test_load_lists_or_raise_raises_on_corrupt_and_on_error(fake_config_service):
    fake_config_service.store[LISTS_KEY] = ["not", "a", "dict"]
    with pytest.raises(Exception):
        await load_lists_or_raise(fake_config_service)

    class _Boom:
        async def get(self, *a, **k):
            raise RuntimeError("config store down")
    with pytest.raises(RuntimeError):
        await load_lists_or_raise(_Boom())

    assert await load_lists_or_raise(None) == {}  # no service -> no lists, fine


@pytest.mark.asyncio
async def test_block_path_fails_closed_when_lists_corrupt(fake_config_service):
    from agents.guardrails import evaluate_guardrails_or_raise
    fake_config_service.store[LISTS_KEY] = "corrupt-not-a-dict"
    with pytest.raises(Exception):
        await evaluate_guardrails_or_raise(
            fake_config_service, action_type="block_ip", effects=("block",)
        )


# --------------------------------------------------------------------------- #
# M7 — a case's stored blob is bounded
# --------------------------------------------------------------------------- #
@pytest.mark.asyncio
async def test_case_incident_ids_are_capped(fake_cache):
    cid = None
    for i in range(_MAX_CASE_INCIDENTS + 25):
        cid = await correlate_incident(fake_cache, {"id": f"INC-{i}", "source_ip": "203.0.113.7"}, 24 * 3600)
    case = await fake_cache.get_json(f"case:{cid}")
    assert len(case["incident_ids"]) == _MAX_CASE_INCIDENTS
    # the most recent incident is retained (tail kept)
    assert f"INC-{_MAX_CASE_INCIDENTS + 24}" in case["incident_ids"]


# --------------------------------------------------------------------------- #
# H1 — OIDC id_token is fully validated (signature + iss/aud/exp/nonce)
# --------------------------------------------------------------------------- #
@pytest.mark.asyncio
async def test_oidc_id_token_validation(monkeypatch):
    import json as _json
    import time as _time

    import jwt
    from cryptography.hazmat.primitives.asymmetric import rsa

    from core.auth import AuthManager

    ISS = "https://idp.example.test"
    CID = "client-123"
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = _json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()))
    jwk.update({"kid": "k1", "alg": "RS256", "use": "sig"})

    mgr = AuthManager(config={"auth_mode": "oidc", "oidc_issuer": ISS, "oidc_client_id": CID})

    async def fake_disc(self):
        return {"issuer": ISS, "jwks_uri": "https://idp/jwks"}

    async def fake_jwks(self, force=False):
        return {"keys": [jwk]}

    monkeypatch.setattr(AuthManager, "_discovery", fake_disc)
    monkeypatch.setattr(AuthManager, "_get_jwks", fake_jwks)

    def tok(**over):
        payload = {"iss": ISS, "aud": CID, "exp": _time.time() + 300, "iat": _time.time(),
                   "nonce": "N", "groups": ["g1"]}
        payload.update(over)
        return jwt.encode(payload, key, algorithm="RS256", headers={"kid": "k1"})

    # A correctly signed, in-contract token validates.
    claims = await mgr._validate_id_token(tok(), "N")
    assert claims["groups"] == ["g1"]

    # Each tampered dimension is rejected.
    for bad in (
        lambda: mgr._validate_id_token(tok(), "WRONG-NONCE"),
        lambda: mgr._validate_id_token(tok(aud="other-client"), "N"),
        lambda: mgr._validate_id_token(tok(iss="https://evil.test"), "N"),
        lambda: mgr._validate_id_token(tok(exp=_time.time() - 10), "N"),
    ):
        with pytest.raises(Exception):
            await bad()

    # A token signed by a DIFFERENT key (forged signature) is rejected.
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    forged = jwt.encode({"iss": ISS, "aud": CID, "exp": _time.time() + 300, "iat": _time.time(), "nonce": "N"},
                        other, algorithm="RS256", headers={"kid": "k1"})
    with pytest.raises(Exception):
        await mgr._validate_id_token(forged, "N")
