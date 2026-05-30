"""FastAPI application entry point for the URL Intelligence Engine."""

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.config import get_settings
from app.routers.analyze import router as analyze_router
from app.routers.health import router as health_router
from app.services.database import DatabaseService
from app.services.http_client import close_http_client, get_http_client


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Manage application startup and shutdown lifecycle."""
    # Startup: initialize shared resources
    await get_http_client()

    settings = get_settings()
    db = DatabaseService(
        mongo_url=settings.mongodb_url,
        db_name=settings.mongodb_db_name,
    )
    await db.ensure_indexes()

    yield

    # Shutdown: release shared resources
    await close_http_client()


app = FastAPI(
    title="URL Intelligence Engine",
    description="Deep URL analysis through specialized engines producing risk scores and detailed reports.",
    version="1.0.0",
    lifespan=lifespan,
)

# CORS middleware — allow all origins for development (restrict in production)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Include routers
app.include_router(analyze_router)
app.include_router(health_router)
