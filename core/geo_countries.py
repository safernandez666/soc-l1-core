"""ISO-2 country centroids + name resolution, for the attack-origins map.

Threat-intel enrichers report the source IP's country in different shapes:
AbuseIPDB and VirusTotal return an ISO-2 code (``"RU"``), OTX returns a full
name (``"Russia"``). ``resolve()`` normalizes either into the fields the
dashboard map needs: a stable display ``country`` name, its ``country_code``
(ISO-2), and a representative ``lat``/``lon``.

The lat/lon are COUNTRY CENTROIDS -- a representative point for placing one
map marker per country, NOT a per-incident geolocation (we never claim to
know the attacker's city). The map is country-level by design.

This is a static reference table (no network, no GeoIP database), covering
the countries that realistically originate internet attacks against a SOC,
with a conservative fallback: an unknown value yields ``country`` set to
what the enricher said and no code/lat/lon, so the row still shows up in the
"por país" list, just without a flag or a map marker.
"""

from __future__ import annotations

from typing import Optional

# ISO-2 -> (Spanish display name, latitude, longitude centroid).
COUNTRY_CENTROIDS: dict[str, tuple[str, float, float]] = {
    "AR": ("Argentina", -38.4, -63.6),
    "AU": ("Australia", -25.3, 133.8),
    "AT": ("Austria", 47.5, 14.6),
    "BD": ("Bangladés", 23.7, 90.4),
    "BE": ("Bélgica", 50.5, 4.5),
    "BR": ("Brasil", -14.2, -51.9),
    "BG": ("Bulgaria", 42.7, 25.5),
    "CA": ("Canadá", 56.1, -106.3),
    "CL": ("Chile", -35.7, -71.5),
    "CN": ("China", 35.9, 104.2),
    "CO": ("Colombia", 4.6, -74.3),
    "CR": ("Costa Rica", 9.7, -83.8),
    "HR": ("Croacia", 45.1, 15.2),
    "CZ": ("Chequia", 49.8, 15.5),
    "DK": ("Dinamarca", 56.3, 9.5),
    "EC": ("Ecuador", -1.8, -78.2),
    "EG": ("Egipto", 26.8, 30.8),
    "SV": ("El Salvador", 13.8, -88.9),
    "EE": ("Estonia", 58.6, 25.0),
    "FI": ("Finlandia", 61.9, 25.7),
    "FR": ("Francia", 46.2, 2.2),
    "DE": ("Alemania", 51.2, 10.5),
    "GR": ("Grecia", 39.1, 21.8),
    "HK": ("Hong Kong", 22.3, 114.2),
    "HU": ("Hungría", 47.2, 19.5),
    "IN": ("India", 20.6, 79.0),
    "ID": ("Indonesia", -0.8, 113.9),
    "IR": ("Irán", 32.4, 53.7),
    "IQ": ("Irak", 33.2, 43.7),
    "IE": ("Irlanda", 53.4, -8.2),
    "IL": ("Israel", 31.0, 34.9),
    "IT": ("Italia", 41.9, 12.6),
    "JP": ("Japón", 36.2, 138.3),
    "JO": ("Jordania", 30.6, 36.2),
    "KZ": ("Kazajistán", 48.0, 66.9),
    "KE": ("Kenia", -0.0, 37.9),
    "KR": ("Corea del Sur", 35.9, 127.8),
    "KP": ("Corea del Norte", 40.3, 127.5),
    "KW": ("Kuwait", 29.3, 47.5),
    "LV": ("Letonia", 56.9, 24.6),
    "LB": ("Líbano", 33.9, 35.9),
    "LT": ("Lituania", 55.2, 23.9),
    "LU": ("Luxemburgo", 49.8, 6.1),
    "MY": ("Malasia", 4.2, 101.9),
    "MX": ("México", 23.6, -102.5),
    "MD": ("Moldavia", 47.4, 28.4),
    "MA": ("Marruecos", 31.8, -7.1),
    "NL": ("Países Bajos", 52.1, 5.3),
    "NZ": ("Nueva Zelanda", -40.9, 174.9),
    "NG": ("Nigeria", 9.1, 8.7),
    "NO": ("Noruega", 60.5, 8.5),
    "PK": ("Pakistán", 30.4, 69.3),
    "PA": ("Panamá", 8.5, -80.8),
    "PY": ("Paraguay", -23.4, -58.4),
    "PE": ("Perú", -9.2, -75.0),
    "PH": ("Filipinas", 12.9, 121.8),
    "PL": ("Polonia", 51.9, 19.1),
    "PT": ("Portugal", 39.4, -8.2),
    "QA": ("Catar", 25.4, 51.2),
    "RO": ("Rumanía", 45.9, 24.97),
    "RU": ("Rusia", 61.5, 105.3),
    "SA": ("Arabia Saudita", 23.9, 45.1),
    "RS": ("Serbia", 44.0, 21.0),
    "SG": ("Singapur", 1.35, 103.8),
    "SK": ("Eslovaquia", 48.7, 19.7),
    "SI": ("Eslovenia", 46.2, 15.0),
    "ZA": ("Sudáfrica", -30.6, 22.9),
    "ES": ("España", 40.5, -3.7),
    "SE": ("Suecia", 60.1, 18.6),
    "CH": ("Suiza", 46.8, 8.2),
    "TW": ("Taiwán", 23.7, 121.0),
    "TH": ("Tailandia", 15.9, 101.0),
    "TR": ("Turquía", 39.0, 35.2),
    "UA": ("Ucrania", 48.4, 31.2),
    "AE": ("Emiratos Árabes Unidos", 23.4, 53.8),
    "GB": ("Reino Unido", 55.4, -3.4),
    "US": ("Estados Unidos", 37.1, -95.7),
    "UY": ("Uruguay", -32.5, -55.8),
    "UZ": ("Uzbekistán", 41.4, 64.6),
    "VE": ("Venezuela", 6.4, -66.6),
    "VN": ("Vietnam", 14.1, 108.3),
}

# Reverse index: a lowercased name (Spanish + common English spellings) ->
# ISO-2, so a full-name result (OTX) resolves to the same row.
_NAME_TO_CODE: dict[str, str] = {}
for _code, (_name, _lat, _lon) in COUNTRY_CENTROIDS.items():
    _NAME_TO_CODE[_name.lower()] = _code
# A handful of English / alternate spellings worth catching explicitly.
_NAME_TO_CODE.update(
    {
        "united states": "US",
        "united states of america": "US",
        "usa": "US",
        "russia": "RU",
        "russian federation": "RU",
        "china": "CN",
        "germany": "DE",
        "france": "FR",
        "spain": "ES",
        "brazil": "BR",
        "united kingdom": "GB",
        "great britain": "GB",
        "netherlands": "NL",
        "south korea": "KR",
        "korea, republic of": "KR",
        "north korea": "KP",
        "iran": "IR",
        "iran, islamic republic of": "IR",
        "viet nam": "VN",
        "vietnam": "VN",
        "czech republic": "CZ",
        "czechia": "CZ",
        "turkey": "TR",
        "türkiye": "TR",
        "ukraine": "UA",
        "india": "IN",
        "indonesia": "ID",
        "japan": "JP",
        "mexico": "MX",
        "italy": "IT",
        "poland": "PL",
        "romania": "RO",
        "singapore": "SG",
        "hong kong": "HK",
        "taiwan": "TW",
        "united arab emirates": "AE",
        "saudi arabia": "SA",
        "south africa": "ZA",
        "argentina": "AR",
    }
)


def resolve(country_value: Optional[str]) -> Optional[dict]:
    """Normalize an enricher's country (ISO-2 code OR full name) into
    ``{"country", "country_code", "lat", "lon"}``, or ``None`` if blank.

    An unknown value is still returned (as ``country`` with no code/lat/lon)
    so it shows in the per-country list -- we degrade, we don't drop.
    """
    text = str(country_value or "").strip()
    if not text:
        return None

    code: Optional[str] = None
    if len(text) == 2 and text.isalpha():
        code = text.upper()
    else:
        code = _NAME_TO_CODE.get(text.lower())

    entry = COUNTRY_CENTROIDS.get(code) if code else None
    if entry is None:
        # Known shape, unknown country: keep the raw label, no geo.
        return {"country": text, "country_code": code, "lat": None, "lon": None}

    name, lat, lon = entry
    return {"country": name, "country_code": code, "lat": lat, "lon": lon}
