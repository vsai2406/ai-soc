from app.models import Alert, Incident
from app.schemas import ResponseSuggestion


def build_response_suggestions(incident: Incident) -> list[ResponseSuggestion]:
    alerts: list[Alert] = incident.alerts
    evidence_ids = [alert.id for alert in alerts]
    suggestions = [
        ResponseSuggestion(
            category="investigation",
            title="Preserve and review incident evidence",
            rationale=(
                "Keep the original alert records and correlate them with "
                "authentication and endpoint telemetry for the incident window."
            ),
            evidence_alert_ids=evidence_ids,
            requires_human_approval=True,
        )
    ]

    users = sorted({alert.user for alert in alerts if alert.user})
    if users:
        suggestions.append(
            ResponseSuggestion(
                category="identity",
                title="Validate the account activity",
                rationale=(
                    f"Confirm whether activity for {', '.join(users)} was expected. "
                    "If unrecognized, follow the approved credential-response process."
                ),
                evidence_alert_ids=[
                    alert.id for alert in alerts if alert.user in users
                ],
                requires_human_approval=True,
            )
        )

    hosts = sorted({alert.host for alert in alerts if alert.host})
    if incident.highest_severity in {"high", "critical"} and hosts:
        suggestions.append(
            ResponseSuggestion(
                category="containment",
                title="Assess whether host containment is warranted",
                rationale=(
                    f"Review endpoint telemetry for {', '.join(hosts)} and use "
                    "the organization’s approved isolation workflow only if verified."
                ),
                evidence_alert_ids=[
                    alert.id for alert in alerts if alert.host in hosts
                ],
                requires_human_approval=True,
            )
        )

    source_ips = sorted({alert.src_ip for alert in alerts if alert.src_ip})
    if source_ips:
        suggestions.append(
            ResponseSuggestion(
                category="network",
                title="Verify source network activity",
                rationale=(
                    f"Check {', '.join(source_ips)} against local network telemetry. "
                    "Any blocking decision requires analyst verification and approval."
                ),
                evidence_alert_ids=[
                    alert.id for alert in alerts if alert.src_ip in source_ips
                ],
                requires_human_approval=True,
            )
        )
    return suggestions
