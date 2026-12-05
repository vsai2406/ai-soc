from types import SimpleNamespace
from uuid import uuid4

from app.attack_mapping import map_alerts


def test_mapping_links_techniques_to_concrete_alert_evidence() -> None:
    brute_force_alert = SimpleNamespace(
        id=uuid4(),
        rule_id="AUTH-FAIL-001",
        rule_name="Repeated authentication failures",
    )
    remote_access_alert = SimpleNamespace(
        id=uuid4(),
        rule_id="AUTH-SUCCESS-002",
        rule_name="Successful remote logon",
    )

    mappings = map_alerts([brute_force_alert, remote_access_alert])

    assert {mapping.technique_id for mapping in mappings} == {"T1110.001", "T1021"}
    evidence_by_technique = {
        mapping.technique_id: mapping.evidence_alert_ids for mapping in mappings
    }
    assert evidence_by_technique["T1110.001"] == [brute_force_alert.id]
    assert evidence_by_technique["T1021"] == [remote_access_alert.id]


def test_mapping_does_not_guess_from_generic_process_activity() -> None:
    generic_alert = SimpleNamespace(
        id=uuid4(),
        rule_id="PROC-ANOMALY-003",
        rule_name="Unusual process activity",
    )

    assert map_alerts([generic_alert]) == []
