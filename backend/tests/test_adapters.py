import asyncio
from datetime import datetime, timedelta, timezone

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.adapters import AdapterPayloadError, normalize_event
from app.api import router
from app.database import get_session
from app.models import Base
from app.schemas import Severity


def test_wazuh_adapter_normalizes_agent_rule_and_severity() -> None:
    alert = normalize_event(
        "wazuh",
        {
            "timestamp": "2026-01-01T00:00:00Z",
            "agent": {"name": "WS-01"},
            "data": {"srcip": "198.51.100.24", "srcuser": "analyst"},
            "rule": {
                "id": 5710,
                "description": "Repeated authentication failures",
                "level": 10,
            },
        },
    )

    assert alert.source == "wazuh"
    assert alert.host == "WS-01"
    assert alert.src_ip == "198.51.100.24"
    assert alert.user == "analyst"
    assert alert.severity == Severity.HIGH


def test_suricata_adapter_normalizes_eve_alert() -> None:
    alert = normalize_event(
        "suricata",
        {
            "timestamp": "2026-01-01T00:00:00Z",
            "src_ip": "198.51.100.24",
            "dest_ip": "192.0.2.10",
            "alert": {
                "signature_id": 900001,
                "signature": "Synthetic suspicious network event",
                "severity": 1,
            },
        },
    )

    assert alert.source == "suricata"
    assert alert.dst_ip == "192.0.2.10"
    assert alert.rule_id == "900001"
    assert alert.severity == Severity.HIGH


def test_elasticsearch_adapter_accepts_wrapped_ecs_document() -> None:
    alert = normalize_event(
        "elasticsearch",
        {
            "_index": "alerts",
            "_source": {
                "@timestamp": "2026-01-01T00:00:00Z",
                "host": {"name": "WS-01"},
                "event": {
                    "code": "4625",
                    "action": "logon-failure",
                    "severity": "medium",
                },
                "rule": {"name": "Failed logon"},
                "source": {"ip": "198.51.100.24"},
            },
        },
    )

    assert alert.source == "elasticsearch"
    assert alert.host == "WS-01"
    assert alert.rule_id == "4625"
    assert alert.rule_name == "Failed logon"
    assert alert.severity == Severity.MEDIUM


@pytest.mark.parametrize("severity", [True, 1.5, -1])
def test_wazuh_adapter_rejects_invalid_severity(severity: object) -> None:
    with pytest.raises(AdapterPayloadError):
        normalize_event(
            "wazuh",
            {
                "timestamp": "2026-01-01T00:00:00Z",
                "rule": {
                    "id": "test",
                    "description": "Test alert",
                    "level": severity,
                },
            },
        )


def test_adapter_endpoint_normalizes_and_correlates_events(tmp_path) -> None:
    async def exercise_api() -> None:
        engine = create_async_engine(
            f"sqlite+aiosqlite:///{tmp_path / 'adapter-test.db'}"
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
        timestamp = datetime(2026, 1, 1, tzinfo=timezone.utc)
        async with AsyncClient(
            transport=ASGITransport(app=app),
            base_url="http://test",
        ) as client:
            invalid = await client.post(
                "/api/ingest/suricata",
                json={"timestamp": timestamp.isoformat()},
            )
            assert invalid.status_code == 422

            first = await client.post(
                "/api/ingest/suricata",
                json={
                    "timestamp": timestamp.isoformat(),
                    "src_ip": "198.51.100.24",
                    "dest_ip": "192.0.2.10",
                    "alert": {
                        "signature_id": 900001,
                        "signature": "Synthetic network alert",
                        "severity": 1,
                    },
                },
            )
            second = await client.post(
                "/api/ingest/suricata",
                json={
                    "timestamp": (timestamp + timedelta(minutes=1)).isoformat(),
                    "src_ip": "198.51.100.24",
                    "dest_ip": "192.0.2.10",
                    "alert": {
                        "signature_id": 900002,
                        "signature": "Synthetic follow-up alert",
                        "severity": 3,
                    },
                },
            )
            assert first.status_code == 201
            assert second.status_code == 201
            assert second.json()["grouped"] is True
            assert second.json()["incident_id"] == first.json()["incident_id"]

            detail = await client.get(
                f"/api/incidents/{first.json()['incident_id']}"
            )
            assert detail.status_code == 200
            assert detail.json()["alert_count"] == 2
            assert all(
                alert["source"] == "suricata"
                for alert in detail.json()["alerts"]
            )
        await engine.dispose()

    asyncio.run(exercise_api())
