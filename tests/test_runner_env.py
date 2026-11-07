"""``agents.runner._env_config``: what the agents container reads from the
environment.

docker-compose exports every variable it declares, as "" when the operator
left it blank in ``.env``. A blank must count as *not set*, or it would
override the agent's own default (an empty model name turns the LLM off even
with a key present; an empty temperature would crash ``float()``)."""

from __future__ import annotations

import pytest

from agents.runner import _env_config


def test_blank_llm_variables_do_not_override_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LLM_PROVIDER", "anthropic")
    monkeypatch.setenv("LLM_ANTHROPIC_API_KEY", "  secret  ")
    monkeypatch.setenv("LLM_ANTHROPIC_MODEL", "")
    monkeypatch.setenv("LLM_TEMPERATURE", "   ")
    monkeypatch.setenv("LLM_OPENAI_API_KEY", "")
    cfg = _env_config()
    assert cfg["llm_provider"] == "anthropic"
    assert cfg["llm_anthropic_api_key"] == "secret"
    assert "llm_anthropic_model" not in cfg
    assert "llm_temperature" not in cfg
    assert "llm_openai_api_key" not in cfg


def test_every_llm_setting_reaches_the_agents(monkeypatch: pytest.MonkeyPatch) -> None:
    """Regression: the product compose used to forward only LLM_PROVIDER, so
    a key in .env never reached the narrator and it stayed heuristic."""
    expected = {
        "LLM_PROVIDER": "openrouter",
        "LLM_OPENROUTER_API_KEY": "k",
        "LLM_OPENROUTER_MODEL": "vendor/model",
        "LLM_OPENAI_BASE_URL": "https://gateway.example/v1",
        "LLM_ANTHROPIC_MODEL": "m",
        "LLM_OLLAMA_URL": "http://ollama:11434",
        "LLM_MAX_TOKENS": "900",
        "LLM_TIMEOUT": "30",
    }
    for name, value in expected.items():
        monkeypatch.setenv(name, value)
    cfg = _env_config()
    for name, value in expected.items():
        assert cfg[name.lower()] == value, name
