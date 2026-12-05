from datetime import datetime, timedelta, timezone

from app.correlation import (
    CORRELATION_WINDOW,
    entity_key,
    incident_is_in_window,
    score_incident,
)
from app.schemas import AlertCreate, Severity


import asyncio

from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.api import router
from app.database import get_session
from app.models import Base


def test_entity_key_uses_first_available_entity_case_insensitively() -> None:
    alert = AlertCreate(
        source="demo",
        host="WS-01",
        user="analyst",
        rule_id="R1",
        rule_name="test event",
        severity=Severity.HIGH,
    )

    assert entity_key(alert) == "host:ws-01"


def test_unrelated_alerts_fall_back_to_rule_key() -> None:
    alert = AlertCreate(
        source="demo",
        rule_id="Rule-X",
        rule_name="test event",
        severity=Severity.LOW,
    )

    assert entity_key(alert) == "rule:rule-x"


def test_time_window_accepts_boundary_and_rejects_outside() -> None:
    timestamp = datetime(2026, 1, 1, tzinfo=timezone.utc)

    assert incident_is_in_window(
        timestamp,
        timestamp,
        timestamp + CORRELATION_WINDOW,
    )
    assert not incident_is_in_window(
        timestamp,
        timestamp,
        timestamp + CORRELATION_WINDOW + timedelta(seconds=1),
    )


def test_score_is_explainable_and_caps_repeat_bonus() -> None:
    score, reasons = score_incident(
        [Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.LOW, Severity.LOW]
    )

    assert score == 80
    assert reasons == [
        "Highest alert severity is high (+60).",
        "5 correlated alerts add a repeat-frequency bonus (+20).",
    ]


def test_score_for_empty_incident_is_explicit() -> None:
    assert score_incident([]) == (
        0,
        ["No alerts have been associated with this incident."],
    )


def test_ingestion_groups_alerts_and_returns_persisted_evidence(tmp_path) -> None:
    async def exercise_api() -> None:
        engine = create_async_engine(
            f"sqlite+aiosqlite:///{tmp_path / 'soc-test.db'}"
        )
        async with engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)
        session_factory = async_sessionmaker(engine, expire_on_commit=False)

        async def override_session():
            async with session_factory() as session:
                yield session

        app = FastAPI()
        app.include_router(router)
        app.dependency_overrides[get_session] = override_session
        first_timestamp = datetime(2026, 1, 1, tzinfo=timezone.utc)
        async with AsyncClient(
            transport=ASGITransport(app=app),
            base_url="http://test",
        ) as client:
            first = await client.post(
                "/api/alerts",
                json={
                    "timestamp": first_timestamp.isoformat(),
                    "source": "simulated-wazuh",
                    "host": "win-srv-01.lab",
                    "rule_id": "AUTH-FAIL-001",
                    "rule_name": "Repeated authentication failures",
                    "severity": "medium",
                    "raw_event": {"count": 12},
                },
            )
            second = await client.post(
                "/api/alerts",
                json={
                    "timestamp": (first_timestamp + timedelta(minutes=1)).isoformat(),
                    "source": "simulated-wazuh",
                    "host": "win-srv-01.lab",
                    "rule_id": "AUTH-SUCCESS-002",
                    "rule_name": "Successful remote logon",
                    "severity": "high",
                    "raw_event": {"event_type": "remote_logon"},
                },
            )

            assert first.status_code == 201
            assert second.status_code == 201
            assert second.json()["grouped"] is True
            assert second.json()["incident_id"] == first.json()["incident_id"]
            assert second.json()["risk_score"] == 65

            detail = await client.get(
                f"/api/incidents/{first.json()['incident_id']}"
            )
            assert detail.status_code == 200
            assert detail.json()["alert_count"] == 2
            assert [alert["rule_id"] for alert in detail.json()["alerts"]] == [
                "AUTH-FAIL-001",
                "AUTH-SUCCESS-002",
            ]

            alerts = await client.get("/api/alerts", params={"limit": 1})
            assert alerts.status_code == 200
            assert len(alerts.json()) == 1
            assert alerts.json()[0]["rule_id"] == "AUTH-SUCCESS-002"

            assets = await client.get("/api/assets")
            assert assets.status_code == 200
            assert [asset["host"] for asset in assets.json()] == [
                "win-srv-01.lab",
                "workstation-17.lab",
            ]
        await engine.dispose()

    asyncio.run(exercise_api())
