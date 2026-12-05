from datetime import datetime, timezone
from typing import Any
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.adapters import AdapterName, AdapterPayloadError, normalize_event
from app.attack_mapping import map_alerts
from app.correlation import (
    CORRELATION_WINDOW,
    entity_key,
    incident_is_in_window,
    score_incident,
)
from app.database import get_session
from app.enrichment import (
    AssetContext,
    IncidentEnrichment,
    enrichment_service,
)
from app.investigation import (
    InvalidInvestigationOutput,
    ProviderUnavailable,
    investigate,
)
from app.models import Alert, Incident
from app.models import AnalystFeedback
from app.response import build_response_suggestions
from app.schemas import (
    AnalystFeedbackCreate,
    AnalystFeedbackRead,
    AlertAccepted,
    AlertCreate,
    AlertRead,
    AttackMapping,
    IncidentDetail,
    InvestigationResult,
    IncidentSummary,
    ResponseSuggestions,
    Severity,
)

router = APIRouter(prefix="/api")


def _utc_datetime(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


async def _persist_alert(
    payload: AlertCreate,
    session: AsyncSession,
) -> AlertAccepted:
    key = entity_key(payload)
    candidates = await session.scalars(
        select(Incident)
        .where(
            Incident.entity_key == key,
            Incident.updated_at >= payload.timestamp - CORRELATION_WINDOW,
            Incident.opened_at <= payload.timestamp + CORRELATION_WINDOW,
        )
        .order_by(Incident.updated_at.desc())
    )
    incident = next(
        (
            candidate
            for candidate in candidates
            if incident_is_in_window(
                candidate.opened_at,
                candidate.updated_at,
                payload.timestamp,
            )
        ),
        None,
    )
    grouped = incident is not None
    if incident is None:
        incident = Incident(
            opened_at=payload.timestamp,
            updated_at=payload.timestamp,
            entity_key=key,
            alert_count=0,
            highest_severity=payload.severity.value,
            risk_score=0,
            risk_reasons=[],
        )
        session.add(incident)
        await session.flush()

    alert = Alert(
        incident_id=incident.id,
        timestamp=payload.timestamp,
        source=payload.source,
        host=payload.host,
        user=payload.user,
        src_ip=payload.src_ip,
        dst_ip=payload.dst_ip,
        rule_id=payload.rule_id,
        rule_name=payload.rule_name,
        raw_event=payload.raw_event,
        severity=payload.severity.value,
    )
    session.add(alert)
    await session.flush()
    await session.refresh(incident, attribute_names=["alerts"])

    incident.alert_count = len(incident.alerts)
    incident.opened_at = min(
        _utc_datetime(incident.opened_at),
        _utc_datetime(payload.timestamp),
    )
    incident.updated_at = max(
        _utc_datetime(incident.updated_at),
        _utc_datetime(payload.timestamp),
    )
    incident.highest_severity = _highest_severity(incident.alerts).value
    incident.risk_score, incident.risk_reasons = score_incident(
        [Severity(item.severity) for item in incident.alerts]
    )
    await session.commit()
    return AlertAccepted(
        alert_id=alert.id,
        incident_id=incident.id,
        risk_score=incident.risk_score,
        grouped=grouped,
    )


def _highest_severity(alerts: list[Alert]) -> Severity:
    order = {
        Severity.LOW: 0,
        Severity.MEDIUM: 1,
        Severity.HIGH: 2,
        Severity.CRITICAL: 3,
    }
    return max((Severity(alert.severity) for alert in alerts), key=order.__getitem__)


def _summary(incident: Incident) -> IncidentSummary:
    return IncidentSummary(
        id=incident.id,
        opened_at=incident.opened_at,
        updated_at=incident.updated_at,
        entity_key=incident.entity_key,
        alert_count=incident.alert_count,
        highest_severity=Severity(incident.highest_severity),
        risk_score=incident.risk_score,
        risk_reasons=incident.risk_reasons,
    )


@router.post(
    "/alerts",
    response_model=AlertAccepted,
    status_code=status.HTTP_201_CREATED,
)
async def ingest_alert(
    payload: AlertCreate,
    session: AsyncSession = Depends(get_session),
) -> AlertAccepted:
    return await _persist_alert(payload, session)


@router.post(
    "/ingest/{source}",
    response_model=AlertAccepted,
    status_code=status.HTTP_201_CREATED,
)
async def ingest_source_event(
    source: AdapterName,
    event: dict[str, Any],
    session: AsyncSession = Depends(get_session),
) -> AlertAccepted:
    try:
        payload = normalize_event(source, event)
    except AdapterPayloadError as error:
        raise HTTPException(status_code=422, detail=str(error)) from error
    return await _persist_alert(payload, session)


@router.get("/incidents", response_model=list[IncidentSummary])
async def list_incidents(
    session: AsyncSession = Depends(get_session),
) -> list[IncidentSummary]:
    incidents = await session.scalars(
        select(Incident).order_by(
            Incident.risk_score.desc(),
            Incident.updated_at.desc(),
        )
    )
    return [_summary(incident) for incident in incidents]


@router.get("/alerts", response_model=list[AlertRead])
async def list_alerts(
    limit: int = Query(default=200, ge=1, le=500),
    session: AsyncSession = Depends(get_session),
) -> list[AlertRead]:
    alerts = await session.scalars(
        select(Alert)
        .order_by(Alert.timestamp.desc())
        .limit(limit)
    )
    return [AlertRead.model_validate(alert) for alert in alerts]


@router.get("/assets", response_model=list[AssetContext])
async def list_assets() -> list[AssetContext]:
    return enrichment_service.asset_inventory()


@router.get("/incidents/{incident_id}", response_model=IncidentDetail)
async def get_incident(
    incident_id: UUID,
    session: AsyncSession = Depends(get_session),
) -> IncidentDetail:
    incident = await session.scalar(
        select(Incident)
        .options(selectinload(Incident.alerts))
        .where(Incident.id == incident_id)
    )
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    summary = _summary(incident)
    alerts = sorted(incident.alerts, key=lambda item: item.timestamp)
    return IncidentDetail(
        **summary.model_dump(),
        alerts=[AlertRead.model_validate(alert) for alert in alerts],
    )


@router.get(
    "/incidents/{incident_id}/attack-mapping",
    response_model=AttackMapping,
)
async def get_attack_mapping(
    incident_id: UUID,
    session: AsyncSession = Depends(get_session),
) -> AttackMapping:
    incident = await session.scalar(
        select(Incident)
        .options(selectinload(Incident.alerts))
        .where(Incident.id == incident_id)
    )
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    return AttackMapping(techniques=map_alerts(incident.alerts))


@router.get(
    "/incidents/{incident_id}/investigation",
    response_model=InvestigationResult,
)
async def get_investigation(
    incident_id: UUID,
    session: AsyncSession = Depends(get_session),
) -> InvestigationResult:
    incident = await session.scalar(
        select(Incident)
        .options(selectinload(Incident.alerts))
        .where(Incident.id == incident_id)
    )
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    techniques = map_alerts(incident.alerts)
    try:
        return await investigate(incident.alerts, techniques)
    except ProviderUnavailable as error:
        raise HTTPException(status_code=503, detail=str(error)) from error
    except InvalidInvestigationOutput as error:
        raise HTTPException(status_code=502, detail=str(error)) from error


@router.get(
    "/incidents/{incident_id}/enrichment",
    response_model=IncidentEnrichment,
)
async def get_incident_enrichment(
    incident_id: UUID,
    session: AsyncSession = Depends(get_session),
) -> IncidentEnrichment:
    incident = await session.scalar(
        select(Incident)
        .options(selectinload(Incident.alerts))
        .where(Incident.id == incident_id)
    )
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    hosts = {alert.host for alert in incident.alerts if alert.host}
    ips = {
        value
        for alert in incident.alerts
        for value in (alert.src_ip, alert.dst_ip)
        if value
    }
    try:
        return enrichment_service.enrich_incident(hosts, ips)
    except ValueError as error:
        raise HTTPException(status_code=422, detail=str(error)) from error


@router.get(
    "/incidents/{incident_id}/response-suggestions",
    response_model=ResponseSuggestions,
)
async def get_response_suggestions(
    incident_id: UUID,
    session: AsyncSession = Depends(get_session),
) -> ResponseSuggestions:
    incident = await session.scalar(
        select(Incident)
        .options(selectinload(Incident.alerts))
        .where(Incident.id == incident_id)
    )
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    return ResponseSuggestions(
        suggestions=build_response_suggestions(incident)
    )


@router.post(
    "/incidents/{incident_id}/feedback",
    response_model=AnalystFeedbackRead,
    status_code=status.HTTP_201_CREATED,
)
async def submit_feedback(
    incident_id: UUID,
    payload: AnalystFeedbackCreate,
    session: AsyncSession = Depends(get_session),
) -> AnalystFeedbackRead:
    incident = await session.get(Incident, incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    feedback = AnalystFeedback(
        incident_id=incident_id,
        is_true_positive=payload.is_true_positive,
        notes=payload.notes,
    )
    session.add(feedback)
    await session.commit()
    await session.refresh(feedback)
    return AnalystFeedbackRead.model_validate(feedback, from_attributes=True)


@router.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}
