import os
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api import router
from app.database import create_tables, engine


@asynccontextmanager
async def lifespan(_: FastAPI):
    await create_tables()
    yield
    await engine.dispose()


app = FastAPI(
    title="AI SOC API",
    version="0.1.0",
    description="Defensive simulated-alert triage MVP.",
    lifespan=lifespan,
)
origins = [
    origin.strip()
    for origin in os.getenv("CORS_ORIGINS", "http://localhost:5173").split(",")
    if origin.strip()
]
app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)
app.include_router(router)
