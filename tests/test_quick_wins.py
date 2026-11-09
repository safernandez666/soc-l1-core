"""Quick wins (``api/quick_wins.py``): the improvement list is grounded in the
live source/plugin state and recomputed every call, with a deterministic
fallback when no model is configured."""

from __future__ import annotations


def test_quick_wins_are_grounded_in_the_enabled_sources(api_test_client):
    d = api_test_client.get("/quick-wins").json()
    # No model in tests -> the summary comes from the ranking rule, not the LLM.
    assert d["mode"] == "heuristic" and isinstance(d["summary"], str)
    ids = {w["id"] for w in d["wins"]}
    # A bare app has nothing enabled, so these gaps surface.
    assert {"notify", "llm", "reputation", "directory"} <= ids
    # Sorted by impact (high before medium before low).
    rank = {"high": 0, "medium": 1, "low": 2}
    impacts = [rank[w["impact"]] for w in d["wins"]]
    assert impacts == sorted(impacts)
    # Every win carries an actionable link.
    assert all(w["link"].startswith("/static/") and w["link_label"] for w in d["wins"])


def test_enabling_a_source_removes_its_quick_win(api_test_client, enable_plugin):
    before = {w["id"] for w in api_test_client.get("/quick-wins").json()["wins"]}
    assert "notify" in before
    enable_plugin("notify")
    after = {w["id"] for w in api_test_client.get("/quick-wins").json()["wins"]}
    # Enabling the source makes its improvement disappear -- the analysis is live.
    assert "notify" not in after
