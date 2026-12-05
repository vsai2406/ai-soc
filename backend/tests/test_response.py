import asyncio
from datetime import datetime, timezone
from uuid import UUID

from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.api import router
from app.database import get_session
from app.models import AnalystFeedback, Base


def test_suggestions_require_approval_and_feedback_is_persisted(tmp_path) -> None:
    async def exercise_api() -> None:
        engine = create_async_engine(
            f"sqlite+aiosqlite:///{tmp_path / 'feedback-test.db'}"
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
        async with AsyncClient(
            transport=ASGITransport(app=app),
            base_url="http://test",
        ) as client:
            ingested = await client.post(
                "/api/alerts",
                json={
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "source": "simulated-wazuh",
                    "host": "win-srv-01.lab",
                    "user": "svc-backup",
                    "src_ip": "198.51.100.24",
                    "rule_id": "AUTH-FAIL-001",
                    "rule_name": "Repeated authentication failures",
                    "severity": "critical",
                },
            )
            incident_id = ingested.json()["incident_id"]

            suggestions = await client.get(
                f"/api/incidents/{incident_id}/response-suggestions"
            )
            assert suggestions.status_code == 200
            assert suggestions.json()["suggestions"]
            assert all(
                item["requires_human_approval"] is True
                for item in suggestions.json()["suggestions"]
            )
            assert all(
                item["evidence_alert_ids"]
                for item in suggestions.json()["suggestions"]
            )

            feedback = await client.post(
                f"/api/incidents/{incident_id}/feedback",
                json={
                    "is_true_positive": True,
                    "notes": "Validated against the simulated event sequence.",
                },
            )
            assert feedback.status_code == 201
            assert feedback.json()["incident_id"] == incident_id
            assert feedback.json()["is_true_positive"] is True
            async with session_factory() as session:
                stored = await session.scalar(
                    select(AnalystFeedback).where(
                        AnalystFeedback.id == UUID(feedback.json()["id"])
                    )
                )
                assert stored is not None
                assert stored.notes == "Validated against the simulated event sequence."
        await engine.dispose()

    asyncio.run(exercise_api())
