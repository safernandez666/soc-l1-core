"""
EnrichmentAgent -- Enriches an incident with context from every enabled
plugin that declares itself an ``enricher``.

Fresh, generic implementation (NOT a port): the source fork's
``agents/enrichment/enrichment_agent.py`` hardcodes instantiation of
specific vendor clients (AbuseIPDB, VirusTotal, Entra ID). This agent has no
knowledge of any specific vendor -- it iterates the plugin registry (as
produced by Task 2's ``plugins.registry.load_registry()``) and calls
``await plugin.module.enricher.enrich(payload)`` for every ENABLED plugin
whose manifest declares the ``enricher`` type. Adding a new enricher plugin
requires zero changes here.

Calls the plugin enrichers with a plain dict (not a
``core.models.Incident`` instance): the plugin enrichers duck-type their
``incident`` argument against plain dicts (see ``plugins/base.py``'s
``EnricherPlugin``), which is also exactly the shape the payload has when it
arrives off the queue.

Final-review fixes applied here:

- **C2**: the registry is filtered to currently-enabled plugins, and each
  plugin is handed its effective configuration (manifest defaults + the
  operator's marketplace override) before every call. Both checks run per
  incident, so disabling a plugin or fixing its credentials takes effect on
  the next incident rather than on the next process restart.
- **C3**: enrichment is no longer write-only. The raw per-plugin results now
  land on ``Incident.enrichment`` (a real model field, so
  ``Incident(**payload)`` downstream stops silently dropping them), an
  AD-shaped result is mapped onto the typed ``user_context`` /
  ``account_resolution`` fields the planner and the LLM prompt builder
  actually read, and ``enrichment_sources`` now means "this plugin returned
  data" instead of merely "this plugin didn't raise".
"""

from __future__ import annotations

from dataclasses import asdict, is_dataclass
from typing import Any, Optional

from pydantic import BaseModel

from agents.plugin_lookup import apply_config, resolve_enabled_plugins
from core.base_agent import BaseAgent
from core.cache import RedisClient
from core.constants import QUEUE_ENRICHMENT, QUEUE_NARRATION
from core.message_broker import BrokerClient
from core.cases import correlate_incident
from core.correlation_settings import load_correlation_settings
from core.entities import record_incident_entities
from core.geo_countries import resolve as geo_resolve
from core.models import ACCOUNT_RESOLUTION_EXACT, ACCOUNT_RESOLUTION_NOT_FOUND

# The key an enricher uses for a resolved directory account. This is a
# *shape* contract, not a plugin id: any enricher that returns an
# ``{"ad_user": <account or None>}`` result gets its account mapped onto the
# incident's typed ``user_context``. Keying off the shape rather than off
# ``plugin_id == "ad"`` is what keeps this agent vendor-agnostic -- a second
# directory plugin returning the same key is picked up with no change here.
DIRECTORY_RESULT_KEY = "ad_user"


def _jsonable(value: Any) -> Any:
    """Convert plugin output into something JSON-serializable.

    Plugin enrichers return their own rich objects (``plugins/ad`` returns a
    pydantic ``ADUser``, ``plugins/wazuh`` a ``UserActivity`` dataclass).
    Those have to survive ``Incident.model_dump(mode="json")`` and a trip
    through RabbitMQ, so they are flattened here, at the boundary, rather
    than every consumer having to cope with either form.
    """
    if isinstance(value, BaseModel):
        return value.model_dump(mode="json")
    if is_dataclass(value) and not isinstance(value, type):
        return _jsonable(asdict(value))
    if isinstance(value, dict):
        return {key: _jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(item) for item in value]
    return value


def _has_data(result: Any) -> bool:
    """Whether a plugin's result actually carries enrichment data.

    The predicate behind ``enrichment_sources`` (C3): a dict with at least
    one non-``None`` value. ``{"ad_user": None}`` -- the AD enricher's "the
    directory does not know this account" answer -- is a successful lookup
    that found nothing, which is NOT a source of enrichment, and listing it
    as one made ``enrichment_sources`` mean "didn't raise". Anything that is
    not a dict (a plugin breaking the ``EnricherPlugin`` contract) also
    counts as no data.
    """
    if not isinstance(result, dict):
        return False
    return any(value is not None for value in result.values())


def _user_context_from_account(account: Any) -> dict:
    """Map a directory account object onto ``core.models.UserContext`` fields.

    A direct, minimal field mapping -- deliberately NOT an account
    resolution engine (explicitly out of scope; see
    ``core/models.py``'s ``ACCOUNT_RESOLUTION_*`` comments for what a real
    one would have to do). Read defensively with ``getattr``/``.get``
    because *account* may be a model instance or an already-flattened dict.

    ``upn``: ``UserContext.upn`` is required, and an on-prem AD account has
    no UPN attribute in the subset this plugin reads -- its ``mail`` is the
    closest equivalent, falling back to the bare ``sAMAccountName``.
    ``mfa_enabled``/``is_privileged`` are left at their model defaults:
    neither is derivable from these attributes without guessing (group-name
    pattern matching for privilege would be exactly the kind of
    vendor-specific heuristic this phase is keeping out).
    """

    def field(name: str, default: Any = None) -> Any:
        if isinstance(account, dict):
            return account.get(name, default)
        return getattr(account, name, default)

    mapped = {
        "upn": str(field("mail") or field("sam") or ""),
        "display_name": field("display_name"),
        "department": field("department"),
        "job_title": field("title"),
        "manager": field("manager"),
        "groups": list(field("member_of") or []),
    }
    return {key: value for key, value in mapped.items() if value not in (None, [])}


class EnrichmentAgent(BaseAgent):
    """Pipeline stage 2 -- enrichment, driven entirely by the plugin registry."""

    name = "enrichment"
    input_queue = QUEUE_ENRICHMENT
    output_queue = QUEUE_NARRATION

    def __init__(
        self,
        broker: BrokerClient,
        cache: RedisClient,
        registry: dict,
        config_service: Optional[object] = None,
        config: Optional[dict] = None,
    ) -> None:
        super().__init__(broker, cache, config)
        self.registry = registry or {}
        # Resolves each plugin's enabled state and effective config. None =
        # no config service wired (dev/tests): every registered plugin runs
        # with its import-time configuration. See
        # ``agents.plugin_lookup.resolve_enabled_plugins``.
        self.config_service = config_service

    async def process(self, payload: dict) -> Optional[dict]:
        """Enrich *payload* with every enabled enricher plugin's output.

        Each enricher plugin that fails is logged and skipped (fail-soft):
        one misbehaving plugin must not take down enrichment for every other
        plugin, nor for the incident itself.
        """
        sources: list[str] = []
        enrichment: dict = {}
        merged = dict(payload)

        # Live, per-incident resolution (C2) -- not a snapshot taken when
        # this agent started.
        plugins = await resolve_enabled_plugins(self.registry, self.config_service, "enricher")

        for plugin_id, enricher, plugin_config in plugins:
            apply_config(enricher, plugin_config)
            try:
                result = await enricher.enrich(payload)
            except Exception as exc:  # noqa: BLE001 -- one plugin's failure is not fatal
                self.logger.warning("enrichment_plugin_failed", plugin=plugin_id, error=str(exc))
                continue

            if isinstance(result, dict):
                enrichment[plugin_id] = _jsonable(result)

            if _has_data(result):
                sources.append(plugin_id)
                self.logger.info("enrichment_plugin_applied", plugin=plugin_id)
            else:
                self.logger.info("enrichment_plugin_found_nothing", plugin=plugin_id)

            self._apply_directory_result(merged, result)
            self._apply_threat_intel_result(merged, result)
            self._apply_geo_result(merged, result)

        merged["enrichment_sources"] = sources
        merged["enrichment"] = enrichment

        incident_id = merged.get("id", "unknown")

        # Entity store (contexto histórico): now that IP/user/host and the
        # reputation snapshot are resolved, remember this sighting so the
        # incident detail can show "¿ya vimos esta IP?". Fail-soft -- a store
        # error must never hold up the pipeline.
        try:
            await record_incident_entities(self.cache, merged)
        except Exception as exc:  # noqa: BLE001
            self.logger.warning("entity_record_failed", incident_id=incident_id, error=str(exc))

        # Correlate into a Case (incidents sharing an IP/account within the
        # window fold together). Fail-soft -- a correlation error must not hold
        # up the incident.
        try:
            corr = await load_correlation_settings(self.config_service)
            case_id = await correlate_incident(self.cache, merged, corr["window_hours"] * 3600)
            if case_id:
                self.logger.info("incident_correlated", incident_id=incident_id, case_id=case_id)
        except Exception as exc:  # noqa: BLE001
            self.logger.warning("correlation_failed", incident_id=incident_id, error=str(exc))

        await self.update_stage(incident_id, "narration")

        self.logger.info(
            "enrichment_complete",
            incident_id=incident_id,
            sources=sources,
            account_resolution=merged.get("account_resolution"),
        )

        return merged

    # ------------------------------------------------------------------
    # Typed-field mapping (C3)
    # ------------------------------------------------------------------

    def _apply_directory_result(self, merged: dict, result: Any) -> None:
        """Fold a directory-shaped enricher result into the typed fields.

        ``user_context`` and ``account_resolution`` are read by
        ``agents/narrator_planner.py`` and ``core/llm_client.py``'s prompt
        builder, but nothing in the pipeline populated them -- so the
        planner's identity branches were unreachable and the prompt's
        ACCOUNT RESOLUTION section never appeared. This closes that for the
        one enricher shape that resolves an account.

        Leaves ``account_resolution`` at the incident's existing value
        (``not_checked`` by default) when no directory enricher ran at all.
        """
        if not isinstance(result, dict) or DIRECTORY_RESULT_KEY not in result:
            return

        account = result.get(DIRECTORY_RESULT_KEY)
        if account is not None:
            merged["user_context"] = _user_context_from_account(account)
            merged["account_resolution"] = ACCOUNT_RESOLUTION_EXACT
            return

        # The lookup ran and came back empty. That only says something about
        # the account when there WAS an account to look up: with no `user`
        # on the incident, nothing was searched for, so the resolution stays
        # whatever it was ("not_checked").
        if str(merged.get("user") or "").strip():
            merged["account_resolution"] = ACCOUNT_RESOLUTION_NOT_FOUND

    def _apply_threat_intel_result(self, merged: dict, result: Any) -> None:
        """Fold an IP-reputation enricher result into ``threat_intel``.

        Several reputation sources (AbuseIPDB, VirusTotal, GreyNoise, OTX)
        may run on one incident. Their verdicts are aggregated into the one
        ``core.models.ThreatIntel`` the narrator and planner read: malicious
        if ANY source says so, confidence is the highest reported, threat
        types are the union, and each source's raw payload is kept under
        ``details[<source>]``. A result that carries no verdict (nothing
        checked: private IP, no key) is ignored here.
        """
        if not isinstance(result, dict) or "is_malicious" not in result:
            return
        source = str(result.get("source") or "threat-intel")
        existing = merged.get("threat_intel") if isinstance(merged.get("threat_intel"), dict) else {}
        details = dict(existing.get("details") or {})
        sources = sorted(set(details.get("sources") or []) | {source})
        details[source] = result.get("details") or {
            k: v for k, v in result.items() if k not in ("details", "source", "indicator")
        }
        details["sources"] = sources
        types = sorted(set(existing.get("threat_types") or []) | set(result.get("threat_types") or []))
        merged["threat_intel"] = {
            "source": " + ".join(sources),
            "is_malicious": bool(existing.get("is_malicious")) or bool(result.get("is_malicious")),
            "confidence_score": max(int(existing.get("confidence_score") or 0), int(result.get("confidence_score") or 0)),
            "threat_types": types,
            "details": details,
        }

    def _apply_geo_result(self, merged: dict, result: Any) -> None:
        """Fold a reputation enricher's reported source-IP country into
        ``source_geo`` (``core.models.GeoData``), so the dashboard's
        attack-origins map has data to draw.

        Several reputation sources carry the country of the looked-up IP
        under ``details.country`` -- AbuseIPDB/VirusTotal as an ISO-2 code,
        OTX as a full name. ``core.geo_countries.resolve`` normalizes either
        into ``{country, country_code, lat, lon}`` (lat/lon are country
        centroids -- a representative marker, not a per-incident geolocation).

        Conservative on purpose: only a real country field populates this,
        never a guess from the IP itself; the first source that resolves to a
        known country wins, so a later source cannot overwrite a good row with
        a blank one. A result with no country is ignored here.
        """
        if not isinstance(result, dict):
            return
        details = result.get("details") if isinstance(result.get("details"), dict) else {}
        geo = geo_resolve(details.get("country"))
        if geo is None or not geo.get("country_code"):
            return
        existing = merged.get("source_geo") if isinstance(merged.get("source_geo"), dict) else None
        if existing and existing.get("country_code"):
            return  # first resolving source wins
        isp = details.get("isp")
        merged["source_geo"] = {
            "country": geo["country"],
            "country_code": geo["country_code"],
            "lat": geo.get("lat"),
            "lon": geo.get("lon"),
            "isp": isp if isinstance(isp, str) and isp.strip() else None,
        }
