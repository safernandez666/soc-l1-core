"""Technique ids are the only MITRE values the platform counts."""

from __future__ import annotations

from core.mitre_ids import is_technique_id, normalize_technique_ids, parent_technique
from plugins.wazuh.connector import _extract_mitre


def test_only_ids_are_techniques():
    assert is_technique_id("T1110") and is_technique_id("t1565.001")
    assert not is_technique_id("Impact") and not is_technique_id("Stored Data Manipulation") and not is_technique_id("TA0040")
    assert parent_technique("T1565.001") == "T1565" and parent_technique("T1110") == "T1110"
    assert normalize_technique_ids(["Impact", "T1565.001", "t1565.001", None, "T1070.004", ""]) == ["T1565.001", "T1070.004"]
    assert normalize_technique_ids("T1110") == []


def test_fingerprint_merges_the_same_kind_of_event_and_separates_different_ones():
    from core.mitre_ids import incident_fingerprint

    base = {"category": "anomaly", "title": "[anomaly] Host-based anomaly detection event (rootcheck)."}
    a = incident_fingerprint({**base, "description": "Alert from lab-linux: rootcheck.\n\nFull log: File '/dev/.lxc/proc/partitions' present on /dev. Possible hidden file."})
    b = incident_fingerprint({**base, "description": "Alert from wazuh: rootcheck.\n\nFull log: File '/dev/.lxc-boot-id' present on /dev. Possible hidden file."})
    c = incident_fingerprint({**base, "description": "Alert from lab-linux: rootcheck.\n\nFull log: Process '4242' hidden from /proc. Possible kernel level rootkit."})
    d = incident_fingerprint({**base, "category": "suspicious_activity"})
    assert a == b            # same event, different file and host
    assert a != c and a != d # a different finding, a different category


def test_wazuh_connector_tags_ids_not_tactic_or_technique_names():
    """Regression: the lab had 'Impact' counted 504 times as a technique."""
    payload = {"rule": {"mitre": {
        "id": ["T1565.001", "T1485"],
        "tactic": ["Impact"],
        "technique": ["Stored Data Manipulation", "Data Destruction"],
    }}}
    assert _extract_mitre(payload) == ["T1565.001", "T1485"]
    assert _extract_mitre({"rule": {"mitre": {"id": "T1110"}}}) == ["T1110"]
    assert _extract_mitre({"rule": {"mitre": {"technique": [{"id": "T1190", "name": "Exploit"}]}}}) == ["T1190"]
    assert _extract_mitre({"rule": {}}) == [] and _extract_mitre({}) == []
