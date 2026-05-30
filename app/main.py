"""FastAPI application entry point for the URL Intelligence Engine."""

import logging
import time
import uuid
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address

from app.config import get_settings
from app.routers.analyze import router as analyze_router
from app.routers.health import router as health_router
from app.services.database import DatabaseService
from app.services.http_client import close_http_client, get_http_client

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("url_intelligence")

# Rate limiter — 5 requests/minute on /analyze for public deployment
limiter = Limiter(key_func=get_remote_address)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Manage application startup and shutdown lifecycle."""
    # Startup: initialize shared resources
    logger.info("Starting URL Intelligence Engine...")
    await get_http_client()

    settings = get_settings()
    db = DatabaseService(
        mongo_url=settings.mongodb_url,
        db_name=settings.mongodb_db_name,
    )
    await db.ensure_indexes()
    logger.info("Startup complete. MongoDB indexes ensured.")

    yield

    # Shutdown: release shared resources
    await close_http_client()
    logger.info("Shutdown complete.")


app = FastAPI(
    title="URL Intelligence Engine",
    description="Deep URL analysis through specialized engines producing risk scores and detailed reports.",
    version="1.0.0",
    lifespan=lifespan,
)

# Attach rate limiter to app
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# CORS middleware — allow all origins for development (restrict in production)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def request_logging_middleware(request: Request, call_next):
    """Log every request with request_id, method, path, and response time."""
    request_id = str(uuid.uuid4())[:8]
    start_time = time.time()

    # Attach request_id to request state for downstream use
    request.state.request_id = request_id

    response = await call_next(request)

    elapsed_ms = int((time.time() - start_time) * 1000)
    logger.info(
        f"[{request_id}] {request.method} {request.url.path} "
        f"-> {response.status_code} ({elapsed_ms}ms)"
    )

    # Add request_id header to response for tracing
    response.headers["X-Request-ID"] = request_id
    return response


# Include routers
app.include_router(analyze_router)
app.include_router(health_router)
