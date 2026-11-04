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
ported verbatim: the source version is ~370 lines of client-specific prompt
engineering -- a hardcoded Spanish-language narrative mandate, a
client-specific FortiGate/VPN containment playbook, a Windows UAC
hex-to-meaning table tuned to that estate, and several docstrings that
narrate real past incidents at that client (one literally names a client
employee's email address). That fails this task's "no company-specific code
in what you port" constraint even though the ruling that scoped this task
only flagged a narrower issue (one email address in ``shared/models.py``).
Rewritten below as a generic, English-language prompt builder that keeps the
same incident-data sections and the same narrative+response_plan JSON
contract, without the client-specific business rules.
"""

from __future__ import annotations

from typing import Optional

import httpx
import structlog

logger = structlog.get_logger(__name__)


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
                "NOTE: when the resolution indicates the login does not correspond "
                "to a real account (e.g. 'not_found' or 'mismatch'), do not propose "
                "identity actions (DISABLE_USER, RESET_PASSWORD) against it -- there "
                "is no account to protect, only the event's origin can be contained."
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

        mitre = inc.get("mitre_techniques", [])
        sections.append("\n=== MITRE ATT&CK ===")
        sections.append(f"Techniques: {', '.join(mitre) if mitre else 'None mapped'}")

        sections.append("\n=== TASK ===")
        sections.append(
            "Write a plain-language incident narrative, then propose a response "
            "plan with specific actions.\n\n"
            "Use only facts present above -- no invented times, counts, IPs or "
            "motives. When something is unknown, say so plainly.\n\n"
            "Return ONLY a JSON object with this exact structure:\n"
            "{\n"
            '  "narrative": "string with the human-readable analysis",\n'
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
            "- Return ONLY the JSON, no markdown, no explanation."
        )

        return "\n".join(sections)
