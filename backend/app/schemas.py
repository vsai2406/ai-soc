from datetime import datetime, timezone
from enum import StrEnum
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class Severity(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class AlertCreate(BaseModel):
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    source: str = Field(min_length=1, max_length=80)
    host: str | None = Field(default=None, max_length=255)
    user: str | None = Field(default=None, max_length=255)
    src_ip: str | None = Field(default=None, max_length=64)
    dst_ip: str | None = Field(default=None, max_length=64)
    rule_id: str = Field(min_length=1, max_length=128)
    rule_name: str = Field(min_length=1, max_length=500)
    raw_event: dict[str, Any] = Field(default_factory=dict)
    severity: Severity


class AlertRead(AlertCreate):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    incident_id: UUID


class IncidentSummary(BaseModel):
    id: UUID
    opened_at: datetime
    updated_at: datetime
    entity_key: str
    alert_count: int
    highest_severity: Severity
    risk_score: int
    risk_reasons: list[str]


class IncidentDetail(IncidentSummary):
    alerts: list[AlertRead]


class AttackTechnique(BaseModel):
    technique_id: str
    technique_name: str
    tactic: str
    rationale: str
    evidence_alert_ids: list[UUID]
    reference_url: str


class AttackMapping(BaseModel):
    techniques: list[AttackTechnique]


class AnalystFeedbackCreate(BaseModel):
    is_true_positive: bool
    notes: str | None = Field(default=None, max_length=2000)


class AnalystFeedbackRead(BaseModel):
    id: UUID
    incident_id: UUID
    is_true_positive: bool
    notes: str | None
    created_at: datetime


class ResponseSuggestion(BaseModel):
    category: Literal["investigation", "identity", "containment", "network"]
    title: str
    rationale: str
    evidence_alert_ids: list[UUID]
    requires_human_approval: Literal[True]


class ResponseSuggestions(BaseModel):
    suggestions: list[ResponseSuggestion]


class EvidenceCitation(BaseModel):
    alert_id: UUID
    excerpt: str = Field(min_length=1, max_length=500)


class TechniqueReasoning(BaseModel):
    technique_id: str
    reasoning: str = Field(min_length=1, max_length=1200)
    evidence_alert_ids: list[UUID] = Field(min_length=1)


class InvestigationStep(BaseModel):
    phase: Literal["investigation", "containment", "eradication", "recovery"]
    recommendation: str = Field(min_length=1, max_length=1200)
    evidence_alert_ids: list[UUID] = Field(min_length=1)


class InvestigationResult(BaseModel):
    summary: str = Field(min_length=1, max_length=2000)
    likely_attack_stage: str = Field(min_length=1, max_length=500)
    technique_reasoning: list[TechniqueReasoning]
    response_steps: list[InvestigationStep]
    confidence: Literal["low", "medium", "high"]
    evidence_citations: list[EvidenceCitation] = Field(min_length=1)


class AlertAccepted(BaseModel):
    alert_id: UUID
    incident_id: UUID
    risk_score: int
    grouped: bool
