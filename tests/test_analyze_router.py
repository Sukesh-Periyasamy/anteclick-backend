"""Unit tests for the POST /analyze endpoint in app/routers/analyze.py."""

from unittest.mock import AsyncMock, patch
from uuid import UUID

import pytest
from httpx import ASGITransport, AsyncClient
from fastapi import FastAPI

from app.models.response import AnalyzeResponse
from app.routers.analyze import router, get_cache, get_db, get_orchestrator


@pytest.fixture
def app():
    """Create a FastAPI app with the analyze router for testing."""
    test_app = FastAPI()
    test_app.include_router(router)
    return test_app


@pytest.fixture
def mock_cache():
    """Mock CacheService."""
    cache = AsyncMock()
    cache.get = AsyncMock(return_value=None)
    cache.set = AsyncMock()
    return cache


@pytest.fixture
def mock_db():
    """Mock DatabaseService."""
    db = AsyncMock()
    db.create_report = AsyncMock(return_value={"analysis_id": "test-id", "status": "processing"})
    db.get_report = AsyncMock(return_value=None)
    return db


@pytest.fixture
def mock_orchestrator():
    """Mock AnalysisOrchestrator."""
    orchestrator = AsyncMock()
    orchestrator.full_pipeline = AsyncMock()
    return orchestrator


@pytest.fixture
def client(app, mock_cache, mock_db, mock_orchestrator):
    """Override dependencies and return an async test client."""
    app.dependency_overrides[get_cache] = lambda: mock_cache
    app.dependency_overrides[get_db] = lambda: mock_db
    app.dependency_overrides[get_orchestrator] = lambda: mock_orchestrator
    return app


@pytest.mark.asyncio
async def test_analyze_valid_url_returns_processing(client, mock_cache, mock_db):
    """POST /analyze with a valid URL returns analysis_id and status='processing'."""
    mock_cache.get.return_value = None

    async with AsyncClient(
        transport=ASGITransport(app=client), base_url="http://test"
    ) as ac:
        response = await ac.post("/analyze", json={"url": "https://example.com"})

    assert response.status_code == 200
    data = response.json()
    assert "analysis_id" in data
    assert data["status"] == "processing"
    # Verify the analysis_id is a valid UUID4
    UUID(data["analysis_id"], version=4)


@pytest.mark.asyncio
async def test_analyze_creates_db_record(client, mock_cache, mock_db):
    """POST /analyze creates a database record via create_report."""
    mock_cache.get.return_value = None

    async with AsyncClient(
        transport=ASGITransport(app=client), base_url="http://test"
    ) as ac:
        response = await ac.post("/analyze", json={"url": "https://example.com"})

    assert response.status_code == 200
    mock_db.create_report.assert_called_once()
    call_args = mock_db.create_report.call_args
    # First arg is analysis_id (UUID string), second is the URL
    assert call_args[0][1] == "https://example.com/"


@pytest.mark.asyncio
async def test_analyze_launches_background_pipeline(client, mock_cache, mock_db, mock_orchestrator):
    """POST /analyze launches full_pipeline as a background task."""
    mock_cache.get.return_value = None

    async with AsyncClient(
        transport=ASGITransport(app=client), base_url="http://test"
    ) as ac:
        response = await ac.post("/analyze", json={"url": "https://example.com"})

    assert response.status_code == 200
    # BackgroundTasks in test mode will execute the task inline
    mock_orchestrator.full_pipeline.assert_called_once()
    call_args = mock_orchestrator.full_pipeline.call_args
    assert call_args[0][1] == "https://example.com/"


@pytest.mark.asyncio
async def test_analyze_returns_cached_result_on_cache_hit(client, mock_cache, mock_db):
    """POST /analyze returns cached result immediately when cache has a hit."""
    cached_report = {
        "analysis_id": "cached-id-123",
        "status": "complete",
        "risk_score": 25,
        "cached": True,
    }
    mock_cache.get.return_value = cached_report

    async with AsyncClient(
        transport=ASGITransport(app=client), base_url="http://test"
    ) as ac:
        response = await ac.post("/analyze", json={"url": "https://example.com"})

    assert response.status_code == 200
    data = response.json()
    assert data["analysis_id"] == "cached-id-123"
    assert data["status"] == "complete"
    # DB should NOT be called on cache hit
    mock_db.create_report.assert_not_called()


@pytest.mark.asyncio
async def test_analyze_checks_cache_before_creating_record(client, mock_cache, mock_db):
    """POST /analyze checks cache before creating a DB record."""
    mock_cache.get.return_value = None

    async with AsyncClient(
        transport=ASGITransport(app=client), base_url="http://test"
    ) as ac:
        await ac.post("/analyze", json={"url": "https://example.com"})

    # Cache should be checked
    mock_cache.get.assert_called_once()


@pytest.mark.asyncio
async def test_analyze_invalid_url_returns_422(client):
    """POST /analyze with an invalid URL returns 422 validation error."""
    async with AsyncClient(
        transport=ASGITransport(app=client), base_url="http://test"
    ) as ac:
        response = await ac.post("/analyze", json={"url": "not-a-valid-url"})

    assert response.status_code == 422
