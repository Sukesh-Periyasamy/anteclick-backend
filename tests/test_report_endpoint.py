"""Unit tests for the GET /report/{analysis_id} endpoint in app/routers/analyze.py."""

from datetime import datetime, timezone
from unittest.mock import AsyncMock

import pytest
from httpx import ASGITransport, AsyncClient
from fastapi import FastAPI

from app.routers.analyze import router, get_db


@pytest.fixture
def app():
    """Create a FastAPI app with the analyze router for testing."""
    test_app = FastAPI()
    test_app.include_router(router)
    return test_app


@pytest.fixture
def mock_db():
    """Mock DatabaseService."""
    db = AsyncMock()
    db.get_report = AsyncMock(return_value=None)
    return db


@pytest.fixture
def client(app, mock_db):
    """Override dependencies and return an async test client."""
    app.dependency_overrides[get_db] = lambda: mock_db
    return app


def _make_report(analysis_id: str, status: str = "processing", **kwargs) -> dict:
    """Helper to create a report dict matching the DB document shape."""
    report = {
        "analysis_id": analysis_id,
        "url": "https://example.com",
        "status": status,
        "risk_score": None,
        "risk_level": None,
        "scan_time_ms": None,
        "cached": False,
        "created_at": datetime.now(timezone.utc),
        "whois": None,
        "dns": None,
        "ssl": None,
        "ip": None,
        "geo": None,
        "security": None,
        "content": None,
        "redirects": None,
        "domain_similarity": None,
        "reputation": None,
        "ai_summary": None,
    }
    report.update(kwargs)
    return report


@pytest.mark.asyncio
async def test_get_report_valid_id_returns_report(client, mock_db):
    """GET /report/{analysis_id} with a valid ID returns the report."""
    report = _make_report("abc-123", status="processing")
    mock_db.get_report.return_value = report

    async with AsyncClient(
        transport=ASGITransport(app=client), base_url="http://test"
    ) as ac:
        response = await ac.get("/report/abc-123")

    assert response.status_code == 200
    data = response.json()
    assert data["analysis_id"] == "abc-123"
    assert data["url"] == "https://example.com"
    assert data["status"] == "processing"
    mock_db.get_report.assert_called_once_with("abc-123")


@pytest.mark.asyncio
async def test_get_report_nonexistent_id_returns_404(client, mock_db):
    """GET /report/{analysis_id} with a non-existent ID returns 404."""
    mock_db.get_report.return_value = None

    async with AsyncClient(
        transport=ASGITransport(app=client), base_url="http://test"
    ) as ac:
        response = await ac.get("/report/nonexistent-id")

    assert response.status_code == 404
    data = response.json()
    assert data["detail"] == "Analysis not found"
    mock_db.get_report.assert_called_once_with("nonexistent-id")


@pytest.mark.asyncio
async def test_get_report_status_processing(client, mock_db):
    """GET /report returns status='processing' for a newly created report."""
    report = _make_report("proc-id", status="processing")
    mock_db.get_report.return_value = report

    async with AsyncClient(
        transport=ASGITransport(app=client), base_url="http://test"
    ) as ac:
        response = await ac.get("/report/proc-id")

    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "processing"
    assert data["risk_score"] is None
    assert data["risk_level"] is None


@pytest.mark.asyncio
async def test_get_report_status_partial(client, mock_db):
    """GET /report returns status='partial' after Stage 1 completes."""
    report = _make_report(
        "partial-id",
        status="partial",
        risk_score=45,
        risk_level="Warning",
        scan_time_ms=1200,
        dns={"records": {"A": ["93.184.216.34"]}},
        ssl={"issuer": "DigiCert", "days_remaining": 120},
    )
    mock_db.get_report.return_value = report

    async with AsyncClient(
        transport=ASGITransport(app=client), base_url="http://test"
    ) as ac:
        response = await ac.get("/report/partial-id")

    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "partial"
    assert data["risk_score"] == 45
    assert data["risk_level"] == "Warning"
    assert data["scan_time_ms"] == 1200
    assert data["dns"] == {"records": {"A": ["93.184.216.34"]}}
    assert data["ssl"] == {"issuer": "DigiCert", "days_remaining": 120}


@pytest.mark.asyncio
async def test_get_report_status_complete(client, mock_db):
    """GET /report returns status='complete' after full pipeline finishes."""
    report = _make_report(
        "complete-id",
        status="complete",
        risk_score=15,
        risk_level="Safe",
        scan_time_ms=2500,
        reputation={"virustotal": {"malicious": 0}},
        ai_summary="This URL appears safe with no suspicious indicators.",
    )
    mock_db.get_report.return_value = report

    async with AsyncClient(
        transport=ASGITransport(app=client), base_url="http://test"
    ) as ac:
        response = await ac.get("/report/complete-id")

    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "complete"
    assert data["risk_score"] == 15
    assert data["risk_level"] == "Safe"
    assert data["reputation"] == {"virustotal": {"malicious": 0}}
    assert data["ai_summary"] == "This URL appears safe with no suspicious indicators."


@pytest.mark.asyncio
async def test_get_report_includes_created_at(client, mock_db):
    """GET /report includes the created_at timestamp in the response."""
    now = datetime(2024, 6, 15, 12, 0, 0, tzinfo=timezone.utc)
    report = _make_report("ts-id", status="processing", created_at=now)
    mock_db.get_report.return_value = report

    async with AsyncClient(
        transport=ASGITransport(app=client), base_url="http://test"
    ) as ac:
        response = await ac.get("/report/ts-id")

    assert response.status_code == 200
    data = response.json()
    assert "created_at" in data
    assert "2024-06-15" in data["created_at"]
