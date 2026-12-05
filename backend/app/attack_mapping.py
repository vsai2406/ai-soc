from dataclasses import dataclass
from typing import Sequence
from uuid import UUID

from app.models import Alert
from app.schemas import AttackTechnique


@dataclass(frozen=True)
class MappingRule:
    technique_id: str
    technique_name: str
    tactic: str
    indicators: tuple[str, ...]
    rationale: str


RULES = (
    MappingRule(
        technique_id="T1110.001",
        technique_name="Password Guessing",
        tactic="Credential Access",
        indicators=("auth-fail", "authentication failure", "failed logon", "password guessing"),
        rationale="The alert rule identifies repeated or failed authentication attempts.",
    ),
    MappingRule(
        technique_id="T1021",
        technique_name="Remote Services",
        tactic="Lateral Movement",
        indicators=(
            "remote desktop",
            "rdp",
            "remote logon",
            "remote login",
            "remote services",
        ),
        rationale="The alert identifies remote access to another system.",
    ),
    MappingRule(
        technique_id="T1059",
        technique_name="Command and Scripting Interpreter",
        tactic="Execution",
        indicators=("powershell", "command interpreter", "shell command", "script execution"),
        rationale="The alert identifies command or script interpreter activity.",
    ),
    MappingRule(
        technique_id="T1046",
        technique_name="Network Service Discovery",
        tactic="Discovery",
        indicators=("port scan", "service scan", "network service discovery"),
        rationale="The alert identifies scanning for network services.",
    ),
)


def map_alerts(alerts: Sequence[Alert]) -> list[AttackTechnique]:
    matches: dict[str, tuple[MappingRule, set[UUID]]] = {}
    for alert in alerts:
        searchable = f"{alert.rule_id} {alert.rule_name}".casefold()
        for rule in RULES:
            if any(indicator in searchable for indicator in rule.indicators):
                if rule.technique_id not in matches:
                    matches[rule.technique_id] = (rule, set())
                matches[rule.technique_id][1].add(alert.id)

    return [
        AttackTechnique(
            technique_id=rule.technique_id,
            technique_name=rule.technique_name,
            tactic=rule.tactic,
            rationale=rule.rationale,
            evidence_alert_ids=sorted(evidence, key=str),
            reference_url=(
                f"https://attack.mitre.org/techniques/{rule.technique_id.replace('.', '/')}/"
            ),
        )
        for rule, evidence in sorted(matches.values(), key=lambda item: item[0].technique_id)
    ]
