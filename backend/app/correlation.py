from datetime import datetime, timedelta, timezone

from app.schemas import AlertCreate, Severity

CORRELATION_WINDOW = timedelta(minutes=15)
SEVERITY_POINTS = {
    Severity.LOW: 15,
    Severity.MEDIUM: 35,
    Severity.HIGH: 60,
    Severity.CRITICAL: 80,
}


def entity_key(alert: AlertCreate) -> str:
    for kind in ("host", "user", "src_ip", "dst_ip"):
        value = getattr(alert, kind)
        if value:
            return f"{kind}:{value.casefold()}"
    return f"rule:{alert.rule_id.casefold()}"


def incident_is_in_window(
    opened_at: datetime,
    updated_at: datetime,
    alert_timestamp: datetime,
) -> bool:
    if opened_at.tzinfo is None:
        opened_at = opened_at.replace(tzinfo=timezone.utc)
    if updated_at.tzinfo is None:
        updated_at = updated_at.replace(tzinfo=timezone.utc)
    if alert_timestamp.tzinfo is None:
        alert_timestamp = alert_timestamp.replace(tzinfo=timezone.utc)
    return (
        opened_at <= alert_timestamp + CORRELATION_WINDOW
        and updated_at >= alert_timestamp - CORRELATION_WINDOW
    )


def score_incident(severities: list[Severity]) -> tuple[int, list[str]]:
    if not severities:
        return 0, ["No alerts have been associated with this incident."]

    highest = max(severities, key=SEVERITY_POINTS.__getitem__)
    base_score = SEVERITY_POINTS[highest]
    repeat_bonus = min(20, max(0, len(severities) - 1) * 5)
    score = min(100, base_score + repeat_bonus)
    reasons = [
        f"Highest alert severity is {highest.value} (+{base_score}).",
    ]
    if repeat_bonus:
        reasons.append(
            f"{len(severities)} correlated alerts add a repeat-frequency bonus "
            f"(+{repeat_bonus})."
        )
    return score, reasons
