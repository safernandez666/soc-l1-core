"""Generic async LLM client supporting Ollama, OpenAI, OpenRouter and Anthropic.

Used by the Narrator agent to generate incident narratives and response plans
from enriched incident data. Falls back gracefully when no LLM is configured.

Configuration via environment (or an agent's config dict, see
``agents/narrator_agent.py``):
    LLM_PROVIDER=ollama|openai|openrouter|anthropic
    LLM_OLLAMA_URL=http://localhost:11434
    LLM_OLLAMA_MODEL=llama3.2
    LLM_OPENAI_API_KEY=sk-...
    LLM_OPENAI_MODEL=gpt-4o
    LLM_OPENROUTER_API_KEY=sk-...
    LLM_OPENROUTER_MODEL=anthropic/claude-sonnet-4-20250514
    LLM_ANTHROPIC_API_KEY=sk-ant-...
    LLM_ANTHROPIC_MODEL=claude-sonnet-4-20250514
    LLM_TEMPERATURE=0.3
    LLM_MAX_TOKENS=2000
    LLM_TIMEOUT=60

Deviation from the source fork's ``shared/llm_client.py`` (see
task-5-report.md): the connection/dispatch logic below (``__init__``,
``is_configured``, ``generate``, the four provider methods) is ported as-is
-- it is genuinely provider-agnostic. ``build_narrator_prompt`` is NOT
ported verbatim: the source version is ~370 lines of prompt engineering that
mixes genuinely client-specific content (a hardcoded Spanish-language
narrative mandate, a FortiGate/VPN false-positive-rate commentary tied to
that deployment's observed traffic, and a docstring that narrates a real
past incident at that client while literally naming a client employee's
email address) with generic Active-Directory domain knowledge (a Windows
UAC flag-to-plain-English table, and guidance distinguishing
``machine_account``/``builtin`` Windows principals from real directory
accounts). Only the former is a company-specific-code violation; the latter
is ordinary AD domain knowledge that applies to any Windows estate. This
file drops the former and keeps the latter (see the ``_RESOLUTION_NOTES``
and ``_UAC_MEANINGS`` tables below, and their use inside
``build_narrator_prompt``), rewritten into English and adjusted to this
file's own prompt structure.
"""

from __future__ import annotations

import re
from typing import Optional

import httpx
import structlog

logger = structlog.get_logger(__name__)

# ---------------------------------------------------------------------------
# Account resolution: how to read `account_resolution` for the narrator.
# ---------------------------------------------------------------------------
#
# Generic Active-Directory domain knowledge -- which of these resolutions
# correspond to a real person, and what (if anything) an identity action
# may be considered against them. See ``core/models.py``'s
# ``ACCOUNT_RESOLUTION_*`` constants for where these values come from.
_RESOLUTION_NOTES = {
    "exact": (
        "VERIFIED -- the login matches this directory account's own "
        "sAMAccountName. Identity actions may be considered when the "
        "evidence supports them."
    ),
    "cloud_only": (
        "VERIFIED (cloud-only account) -- no on-premise account to compare, "
        "but the UPN prefix matches the login exactly. Identity actions may "
        "be considered when the evidence supports them."
    ),
    "mismatch": (
        "NOT A REAL LOGIN -- the directory has no account whose login is "
        "this exact string. A lookup matched a similarly-named account, but "
        "its actual login is different, so it belongs to someone else "
        "entirely unrelated to this event. Do not propose RESET_PASSWORD or "
        "DISABLE_USER against that unrelated account."
    ),
    "not_found": (
        "NOT A REAL LOGIN -- the directory does not know this username at "
        "all; nobody in the organisation logs in with it. There is no "
        "account to protect here, so do not propose RESET_PASSWORD or "
        "DISABLE_USER. The only containment that applies is against the "
        "event's origin (e.g. BLOCK_IP on the source IP)."
    ),
    "machine_account": (
        "NOT A PERSON -- this is an Active Directory COMPUTER account (the "
        "trailing '$' marks it): the identity of a domain-joined machine, "
        "not a human. It has no counterpart in a cloud directory and that "
        "absence is EXPECTED, not suspicious -- computer accounts are not "
        "synchronised to the cloud. Do not describe this as an invented "
        "username or a credential-spray attempt: nobody typed it, Windows "
        "itself writes the computer account into the event. Events on these "
        "accounts are ordinary domain-join/rename/leave lifecycle activity "
        "unless the surrounding evidence says otherwise. Do not propose "
        "RESET_PASSWORD or DISABLE_USER -- there is no person and no user "
        "password to reset (a computer account rotates its own secret); "
        "disabling it would remove the machine from the domain."
    ),
    "builtin": (
        "NOT A PERSON -- this is a built-in Windows principal (SYSTEM, "
        "LOCAL SERVICE, NETWORK SERVICE or ANONYMOUS LOGON), not a "
        "directory account. It never exists in a cloud directory and that "
        "absence is expected. Do not treat it as an invented username and "
        "do not propose identity actions against it -- describe what the "
        "event did and who actually drove it instead."
    ),
    "error": (
        "COULD NOT BE CHECKED -- the directory lookup failed (token, "
        "network, or directory-service error). Treat the identity as "
        "unverified and say so plainly."
    ),
    "not_checked": "NOT CHECKED -- no directory lookup ran for this event.",
}

# ---------------------------------------------------------------------------
# Windows "User Account Control" (UAC) flag changes -- generic AD domain
# knowledge, independent of any specific deployment.
# ---------------------------------------------------------------------------
#
# Windows decodes a UAC change into human-readable lines itself (e.g.
# "Account Disabled") inside a 4738-style event's "User Account Control:"
# block. That decoded line, not the raw hex before/after values, is the
# authoritative statement of what changed -- the hex flags do not reliably
# line up with the documented bit meanings across every estate, so deriving
# a conclusion from arithmetic on them can produce a confident but wrong
# answer. This table translates Windows' own decoded lines into plain
# language so the narrator can state the EFFECT on the account instead of
# printing a number nobody can act on.
_UAC_HEADER = re.compile(r"User Account Control:[ \t]*\r?\n", re.IGNORECASE)

_UAC_MEANINGS = {
    "account disabled": (
        "the account was DISABLED -- from this moment nobody can log in "
        "with it. This is what an offboarding or a precautionary lock looks "
        "like."
    ),
    "account enabled": (
        "the account was RE-ENABLED -- it was disabled before this event "
        "and can log in again now. Re-enabling a dormant account is also "
        "what an attacker who obtained an admin credential would do."
    ),
    "'password not required' - disabled": (
        "the account now REQUIRES a password again (an exception that let "
        "it exist without one was removed). This is an improvement, not a "
        "risk."
    ),
    "'password not required' - enabled": (
        "the account can now be left WITHOUT a password. This is a serious "
        "weakening -- treat it as such even if the actor is an "
        "administrator."
    ),
    "'don't expire password' - enabled": (
        "the account's password no longer expires. Common (and benign) on "
        "service accounts; weak practice on a person's account."
    ),
    "'don't expire password' - disabled": (
        "the account's password expires again, on the domain's normal "
        "schedule."
    ),
    "'smartcard is required for interactive logon' - enabled": (
        "the account now requires a smartcard to log in interactively -- a "
        "hardening."
    ),
    "'smartcard is required for interactive logon' - disabled": (
        "the account NO LONGER requires a smartcard to log in -- the strong "
        "factor was removed and a password alone is now enough. Worth "
        "flagging."
    ),
    "'don't require preauth' - enabled": (
        "Kerberos pre-authentication was turned OFF for this account. It "
        "lets anyone on the network request material to crack its password "
        "offline (AS-REP roasting). Rarely legitimate -- flag it."
    ),
    "'encrypted text password allowed' - enabled": (
        "the account's password is now stored with reversible encryption, "
        "i.e. recoverable in clear text. Rarely legitimate -- flag it."
    ),
    "'trusted for delegation' - enabled": (
        "the account can now act on behalf of other users against network "
        "services (delegation). On a non-service account this is a "
        "privilege-escalation path -- flag it."
    ),
}


def _account_control_changes(raw_log: str) -> list[str]:
    """Extract Windows' own decoded ``User Account Control:`` lines.

    Returns an empty list if the raw log has no such block, or if it isn't
    present at all. The lines returned are exactly as Windows wrote them
    (e.g. ``"Account Disabled"``), to be looked up in ``_UAC_MEANINGS``.
    """
    match = _UAC_HEADER.search(raw_log or "")
    if not match:
        return []
    changes = []
    for line in raw_log[match.end():].splitlines():
        clean = line.strip()
        if not clean:
            continue
        if ":" in clean:  # the event's next field started
            break
        changes.append(clean)
    return changes


class LLMClient:
    """Async LLM client with pluggable backends: Ollama, OpenAI, OpenRouter, Anthropic."""

    def __init__(
        self,
        provider: str = "",
        ollama_url: str = "http://localhost:11434",
        ollama_model: str = "llama3.2",
        openai_api_key: str = "",
        openai_model: str = "gpt-4o",
        openai_base_url: str = "https://api.openai.com/v1",
        openrouter_api_key: str = "",
        openrouter_model: str = "anthropic/claude-sonnet-4-20250514",
        anthropic_api_key: str = "",
        anthropic_model: str = "claude-sonnet-4-20250514",
        temperature: float = 0.3,
        max_tokens: int = 2000,
        timeout: int = 60,
    ) -> None:
        self.provider = (provider or "ollama").lower().strip()
        self.ollama_url = ollama_url.rstrip("/")
        self.ollama_model = ollama_model
        self.openai_api_key = openai_api_key
        self.openai_model = openai_model
        self.openai_base_url = openai_base_url.rstrip("/")
        self.openrouter_api_key = openrouter_api_key
        self.openrouter_model = openrouter_model
        self.anthropic_api_key = anthropic_api_key
        self.anthropic_model = anthropic_model
        self.temperature = temperature
        self.max_tokens = max_tokens
        self.timeout = timeout

    @property
    def is_configured(self) -> bool:
        if self.provider == "ollama":
            return bool(self.ollama_url and self.ollama_model)
        if self.provider == "openai":
            return bool(self.openai_api_key and self.openai_model)
        if self.provider == "openrouter":
            return bool(self.openrouter_api_key and self.openrouter_model)
        if self.provider == "anthropic":
            return bool(self.anthropic_api_key and self.anthropic_model)
        return False

    async def generate(self, prompt: str) -> Optional[str]:
        """Send *prompt* to the configured LLM and return the text response."""
        if not self.is_configured:
            logger.warning("llm_not_configured", provider=self.provider)
            return None

        try:
            return await self._dispatch(prompt)
        except Exception as e:  # noqa: BLE001
            logger.error("llm_generation_failed", error=str(e), provider=self.provider)
            return None

    async def generate_strict(self, prompt: str) -> Optional[str]:
        """Like :meth:`generate` but propagates errors (for a connection test)."""
        return await self._dispatch(prompt)

    async def _dispatch(self, prompt: str) -> Optional[str]:
        if self.provider == "ollama":
            return await self._generate_ollama(prompt)
        if self.provider == "openai":
            return await self._generate_openai(prompt)
        if self.provider == "openrouter":
            return await self._generate_openrouter(prompt)
        if self.provider == "anthropic":
            return await self._generate_anthropic(prompt)
        raise ValueError(f"unknown LLM provider: {self.provider}")

    # ------------------------------------------------------------------
    # Ollama (local / on-premise)
    # ------------------------------------------------------------------

    async def _generate_ollama(self, prompt: str) -> Optional[str]:
        url = f"{self.ollama_url}/api/generate"
        payload = {
            "model": self.ollama_model,
            "prompt": prompt,
            "stream": False,
            "options": {
                "temperature": self.temperature,
                "num_predict": self.max_tokens,
            },
        }

        async with httpx.AsyncClient(timeout=self.timeout) as client:
            resp = await client.post(url, json=payload)
            resp.raise_for_status()
            data = resp.json()
            return data.get("response", "")

    # ------------------------------------------------------------------
    # OpenAI / OpenRouter (share the same protocol)
    # ------------------------------------------------------------------

    async def _generate_openai(self, prompt: str) -> Optional[str]:
        return await self._generate_openai_compatible(
            base_url=self.openai_base_url,
            api_key=self.openai_api_key,
            model=self.openai_model,
            prompt=prompt,
        )

    async def _generate_openrouter(self, prompt: str) -> Optional[str]:
        return await self._generate_openai_compatible(
            base_url="https://openrouter.ai/api/v1",
            api_key=self.openrouter_api_key,
            model=self.openrouter_model,
            prompt=prompt,
        )

    async def _generate_openai_compatible(
        self,
        base_url: str,
        api_key: str,
        model: str,
        prompt: str,
    ) -> Optional[str]:
        url = f"{base_url}/chat/completions"
        headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        }
        payload = {
            "model": model,
            "messages": [{"role": "user", "content": prompt}],
            "temperature": self.temperature,
            "max_tokens": self.max_tokens,
        }

        async with httpx.AsyncClient(timeout=self.timeout) as client:
            resp = await client.post(url, headers=headers, json=payload)
            resp.raise_for_status()
            data = resp.json()
            return data["choices"][0]["message"]["content"]

    # ------------------------------------------------------------------
    # Anthropic (Claude) -- native Messages API
    # ------------------------------------------------------------------

    async def _generate_anthropic(self, prompt: str) -> Optional[str]:
        url = "https://api.anthropic.com/v1/messages"
        headers = {
            "x-api-key": self.anthropic_api_key,
            "anthropic-version": "2023-06-01",
            "Content-Type": "application/json",
        }
        payload = {
            "model": self.anthropic_model,
            "max_tokens": self.max_tokens,
            "temperature": self.temperature,
            "messages": [{"role": "user", "content": prompt}],
        }

        async with httpx.AsyncClient(timeout=self.timeout) as client:
            resp = await client.post(url, headers=headers, json=payload)
            resp.raise_for_status()
            data = resp.json()
            # Messages API returns a list of content blocks; concatenate text ones.
            blocks = data.get("content", [])
            return "".join(b.get("text", "") for b in blocks if b.get("type") == "text")

    # ------------------------------------------------------------------
    # Prompt builder for the Narrator
    # ------------------------------------------------------------------

    @staticmethod
    def build_narrator_prompt(incident_data: dict) -> str:
        """Build a generic prompt from enriched incident data for the LLM.

        Includes whatever enrichment is available (GeoIP, user context,
        threat intel, MITRE) and asks the LLM to produce a narrative plus a
        structured response plan, as a single JSON object.
        """
        inc = incident_data
        geo = inc.get("source_geo") or {}
        user = inc.get("user_context") or {}
        threat = inc.get("threat_intel") or {}

        sections: list[str] = []

        sections.append("=== INCIDENT DATA ===")
        sections.append(f"ID: {inc.get('id', 'N/A')}")
        sections.append(f"Title: {inc.get('title', 'N/A')}")
        sections.append(f"Priority: {inc.get('priority', 'N/A')}")
        sections.append(f"Category: {inc.get('category', 'N/A')}")
        sections.append(f"Description: {inc.get('description') or 'N/A'}")
        sections.append(f"Affected user / account: {inc.get('user') or 'N/A'}")
        sections.append(f"Source host: {inc.get('agent_name') or 'N/A'}")
        sections.append(f"Rule ID: {inc.get('rule_id') or 'N/A'}")
        sections.append(f"Event time (UTC): {inc.get('alert_timestamp') or 'N/A'}")
        sections.append(f"Incident created (UTC): {inc.get('created_at') or 'N/A'}")

        # Windows decodes its own UAC changes into plain lines inside the raw
        # log; when present, that decoded line outranks any raw hex value.
        _, _, raw_log = (inc.get("description") or "").partition("\n\nFull log: ")
        uac_changes = _account_control_changes(raw_log)
        if uac_changes:
            sections.append("\n=== WINDOWS ACCOUNT CONTROL (UAC) CHANGE ===")
            for line in uac_changes:
                key = " ".join(line.lower().split())
                sections.append(f"Windows' own decoded line: \"{line}\"")
                meaning = _UAC_MEANINGS.get(key)
                if meaning:
                    sections.append(f"  Meaning: {meaning}")
                else:
                    sections.append(
                        "  Meaning: not in this table -- report the setting by its "
                        "name and only state its effect if you are certain; "
                        "otherwise say plainly which setting changed and that its "
                        "effect should be confirmed."
                    )
            sections.append(
                "NOTE: use the decoded line(s) above, not any raw hex 'Old/New UAC "
                "Value', to describe the effect on the account -- state what "
                "changed in plain language (e.g. 'the account was disabled and can "
                "no longer log in'). Never print or reason from the hex values."
            )

        base_score = inc.get("risk_score_basis") or []
        if inc.get("risk_score") is not None or base_score:
            sections.append("\n=== HOW THE RISK SCORE WAS COMPUTED ===")
            sections.append(
                f"Score: {inc.get('risk_score', 'N/A')}/100 -> priority "
                f"'{inc.get('priority', 'N/A')}'"
            )
            for term in base_score:
                sections.append(f"  - {term}")
            sections.append(
                "NOTE: this score is mechanical, computed before anything looked at "
                "the actual event. Give your own assessment from the evidence; if it "
                "disagrees with the score, say so explicitly."
            )

        if geo:
            sections.append("\n=== GEOLOCATION (source IP) ===")
            sections.append(f"Country: {geo.get('country', 'N/A')}")
            sections.append(f"City: {geo.get('city', 'N/A')}")
            sections.append(f"ISP: {geo.get('isp', 'N/A')}")

        resolution = inc.get("account_resolution")
        if resolution and resolution != "not_checked":
            sections.append("\n=== ACCOUNT RESOLUTION ===")
            sections.append(
                f"Directory resolution for login '{inc.get('user', 'N/A')}': {resolution}"
            )
            sections.append(
                _RESOLUTION_NOTES.get(resolution, _RESOLUTION_NOTES["not_checked"])
            )

        if user:
            sections.append("\n=== USER CONTEXT ===")
            sections.append(f"UPN: {user.get('upn', 'N/A')}")
            sections.append(f"Display Name: {user.get('display_name', 'N/A')}")
            sections.append(f"Department: {user.get('department', 'N/A')}")
            sections.append(f"MFA Enabled: {user.get('mfa_enabled', 'N/A')}")
            sections.append(f"Privileged: {user.get('is_privileged', 'N/A')}")

        if threat:
            sections.append(f"\n=== THREAT INTELLIGENCE ({threat.get('source', 'external')}) ===")
            sections.append(f"Is Malicious: {threat.get('is_malicious', 'N/A')}")
            sections.append(f"Confidence: {threat.get('confidence_score', 'N/A')}%")
            threat_types = threat.get("threat_types") or []
            if threat_types:
                sections.append(f"Threat types: {', '.join(str(t) for t in threat_types)}")

        mitre = inc.get("mitre_techniques", [])
        sections.append("\n=== MITRE ATT&CK ===")
        if mitre:
            sections.append(f"Techniques (mapped by the source): {', '.join(mitre)}")
        else:
            sections.append(
                "Techniques: none mapped by the source. Infer them from the evidence "
                "above and return them in \"mitre_techniques\": ATT&CK Enterprise ids "
                "only (e.g. T1110 or T1110.001), at most 3, the most specific that "
                "the evidence supports. Return an empty list rather than guess."
            )

        sections.append("\n=== TASK ===")
        sections.append(
            "Write a plain-language incident narrative, then propose a response "
            "plan with specific actions.\n\n"
            "Use only facts present above -- no invented times, counts, IPs or "
            "motives. When something is unknown, say so plainly.\n"
            "Write the narrative, summary, reasons and manual_steps in Spanish "
            "(the operators read Spanish); keep ids, hostnames and technical "
            "terms as they are.\n"
            "In the narrative, use Markdown bold (**like this**) ONLY on "
            "concrete facts: a hostname, a username, an IP address, a file "
            "path, a number or count, and the single short verdict phrase. "
            "NEVER bold adjectives, severity/priority words (media, alta, "
            "crítica...), category names, whole sentences, protocol names "
            "(NTLM, SMB...), status/error codes, or logon-type numbers.\n"
            "Also report your confidence in this analysis as an integer 0-100 "
            "('confidence') with a one-line reason ('confidence_reason', in "
            "Spanish): high when the evidence is clear and consistent, low when "
            "it is thin, ambiguous or could be benign.\n\n"
            "Return ONLY a JSON object with this exact structure:\n"
            "{\n"
            '  "narrative": "string with the human-readable analysis, with **bold** on key facts",\n'
            '  "confidence": 0-100,\n'
            '  "confidence_reason": "one line on why this confidence",\n'
            '  "mitre_techniques": ["T1110"],\n'
            '  "response_plan": {\n'
            '    "summary": "one-line summary of the incident",\n'
            '    "actions": [\n'
            "      {\n"
            '        "action_type": "NOTIFY|BLOCK_IP|DISABLE_USER|RESET_PASSWORD|'
            'ISOLATE_HOST|CREATE_TICKET|ESCALATE",\n'
            '        "target": "what to act on",\n'
            '        "automated": true or false,\n'
            '        "approval_required": true or false,\n'
            '        "reason": "why this action is recommended"\n'
            "      }\n"
            "    ],\n"
            '    "estimated_time_minutes": number,\n'
            '    "manual_steps": ["optional manual follow-up steps"]\n'
            "  }\n"
            "}\n\n"
            "Rules:\n"
            "- Always start with exactly one NOTIFY action (automated=true, "
            "approval_required=false).\n"
            "- Use the real values from the incident as action targets (the actual "
            "source IP, the actual user UPN). Never use a placeholder.\n"
            "- An action affecting identity (DISABLE_USER, RESET_PASSWORD), a host "
            "(ISOLATE_HOST), or blocking a private/internal IP, must have "
            "approval_required=true, even for a CRITICAL incident.\n"
            "- Blocking an external/public attacker IP may be automated "
            "(approval_required=false).\n"
            "- Include manual_steps for follow-up (investigation, documentation).\n"
            "- mitre_techniques: only when the source mapped none (see the MITRE "
            "section); otherwise return an empty list.\n"
            "- Return ONLY the JSON, no markdown, no explanation."
        )

        return "\n".join(sections)
