"""core.geo_countries.resolve -- ISO-2 code / full name -> map fields."""

from __future__ import annotations

from core.geo_countries import resolve


def test_resolve_from_iso2_code():
    assert resolve("RU") == {"country": "Rusia", "country_code": "RU", "lat": 61.5, "lon": 105.3}
    # Lowercase is accepted and normalized.
    assert resolve("ar")["country_code"] == "AR"


def test_resolve_from_full_name_spanish_and_english():
    assert resolve("Russia")["country_code"] == "RU"
    assert resolve("Estados Unidos")["country_code"] == "US"
    assert resolve("United States of America")["country_code"] == "US"


def test_resolve_unknown_country_keeps_label_without_geo():
    out = resolve("Narnia")
    assert out == {"country": "Narnia", "country_code": None, "lat": None, "lon": None}


def test_resolve_blank_is_none():
    assert resolve("") is None
    assert resolve(None) is None
