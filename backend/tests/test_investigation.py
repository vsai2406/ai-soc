import asyncio
from datetime import datetime, timezone
from types import SimpleNamespace
from uuid import uuid4

import pytest

from app.investigation import (
    InvalidInvestigationOutput,
    _valid_ip_literals,
    investigate,
    validate_investigation,
)
from app.retrieval import retrieve_context
from app.schemas import (
    AttackTechnique,
    InvestigationResult,
)


def _alert() -> SimpleNamespace:
    return SimpleNamespace(
        id=uuid4(),
        timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc),
        source="simulated-wazuh",
        host="win-srv-01.lab",
        user="svc-backup",
        src_ip="198.51.100.24",
        dst_ip="192.0.2.10",
        rule_id="AUTH-FAIL-001",
        rule_name="Repeated authentication failures",
        severity="high",
        raw_event={"message": "Repeated authentication failures"},
    )


def _technique() -> AttackTechnique:
    return AttackTechnique(
        technique_id="T1110.001",
        technique_name="Password Guessing",
        tactic="Credential Access",
        rationale="Repeated authentication failures.",
        evidence_alert_ids=[],
        reference_url="https://attack.mitre.org/techniques/T1110/001/",
    )


def _result(alert_id) -> InvestigationResult:
    return InvestigationResult(
        summary="Repeated failures require account-owner validation.",
        likely_attack_stage="Credential access may be attempted.",
        technique_reasoning=[
            {
                "technique_id": "T1110.001",
                "reasoning": "The alert records repeated authentication failures.",
                "evidence_alert_ids": [alert_id],
            }
        ],
        response_steps=[
            {
                "phase": "investigation",
                "recommendation": "Validate the account activity with its owner.",
                "evidence_alert_ids": [alert_id],
            }
        ],
        confidence="medium",
        evidence_citations=[
            {
                "alert_id": alert_id,
                "excerpt": "Repeated authentication failures",
            }
        ],
    )


def test_rag_retrieves_relevant_authentication_runbook() -> None:
    documents = retrieve_context("repeated authentication failures remote logon")

    assert documents
    assert documents[0].name == "runbooks/authentication-and-remote-access.md"


def test_ip_guard_recognizes_ipv4_and_compressed_ipv6() -> None:
    assert _valid_ip_literals("src=198.51.100.24 dst=2001:db8::1") == {
        "198.51.100.24",
        "2001:db8::1",
    }


def test_investigation_output_must_cite_real_alerts_and_exact_evidence() -> None:
    alert = _alert()
    result = _result(alert.id)

    validate_investigation(result, [alert], [_technique()])

    invented_ip = result.model_copy(
        update={"summary": "Contact 203.0.113.75 immediately."}
    )
    with pytest.raises(InvalidInvestigationOutput, match="IP"):
        validate_investigation(invented_ip, [alert], [_technique()])

    invented_citation = InvestigationResult.model_validate(
        {
            **result.model_dump(),
            "evidence_citations": [
                {
                    "alert_id": alert.id,
                    "excerpt": "This phrase does not exist in the event",
                }
            ]
        }
    )
    with pytest.raises(InvalidInvestigationOutput, match="excerpt"):
        validate_investigation(invented_citation, [alert], [_technique()])


def test_investigate_validates_provider_json_before_returning(monkeypatch) -> None:
    alert = _alert()
    expected = _result(alert.id).model_dump_json()
    monkeypatch.setattr(
        "app.investigation._provider_response",
        lambda _system, _user: expected,
    )

    result = asyncio.run(investigate([alert], [_technique()]))

    assert result.confidence == "medium"
    assert result.evidence_citations[0].alert_id == alert.id
