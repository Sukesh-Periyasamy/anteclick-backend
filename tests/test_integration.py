"""Integration tests for the URL Intelligence Engine API.

Tests cover:
- POST /analyze with valid URL (Task 45)
- POST /analyze with invalid URL (Task 46)
- GET /report with valid analysis_id (Task 47)
- GET /report with non-existent ID (Task 48)
- Cache hit behavior (Task 49)
- Sequential pipeline ordering (Task 50)
- Engine failure resilience (Task 51)

Uses httpx.AsyncClient with ASGITransport to test the FastAPI app directly.
All external dependencies (MongoDB, Redis) are mocked.
"""

import time
import uuid
from datetime import datetime, timezone
from unittest.mock import AsyncMock, patch

import pytest
from httpx import ASGITransport, AsyncClient
from fastapi import FastAPI

from app.engines.base import BaseEngine
from app.models.response import AnalyzeResponse, ReportResponse
from app.routers.analyze import router, get_cache, get_db, get_orchestrator
from app.services.orchestrator import AnalysisOrchestrator


# ---------------------------------------------------------------------------
# Helpers / Fakes
# ---------------------------------------------------------------------------


class FakeEngine(BaseEngine):
    """A fake engine that returns a fixed result dict."""

    def __init__(self, name: str, result: dict | None = None, delay: float = 0.0):
        super().__init__(name=name, timeout=5.0)
        self._result = result or {"data": f"{name}_result"}
        self._delay = delay

    async def analyze(self, url: str, parsed_url: dict, client):
        if self._delay:
            import asyncio
            await asyncio.sleep(self._delay)
        return self._result


class FailingEngine(BaseEngine):
    """A fake engine that always raises an exception."""

    def __init__(self, name: str):
        super().__init__(name=name, timeout=5.0)

    async def analyze(self, url: str, parsed_url: dict, client):
        raise RuntimeError(f"{self.name} exploded")


class FakeDatabase:
    """In-memory fake database service."""

    def __init__(self):
        self.reports: dict[str, dict] = {}

    async def create_report(self, analysis_id: str, url: str) -> dict:
        doc = {
            "analysis_id": analysis_id,
            "url": url,
            "status": "processing",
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
            "errors": {},
        }
        self.reports[analysis_id] = doc
        return doc

    async def get_report(self, analysis_id: str) -> dict | None:
        return self.reports.get(analysis_id)

    async def update_report(self, analysis_id: str, update: dict):
        if analysis_id in self.reports:
            self.reports[analysis_id].update(update)

    async def ensure_indexes(self):
        pass


class FakeCache:
    """In-memory fake cache service."""

    def __init__(self):
        self.store: dict[str, dict] = {}

    async def get(self, url: str) -> dict | None:
        return self.store.get(url)

    async def set(self, url: str, report: dict) -> None:
        self.store[url] = report

    async def close(self):
        pass


class FakeScorer:
    """Fake scorer returning a fixed score."""

    def calculate(self, report: dict) -> int:
        return 25

    def classify(self, score: int) -> str:
        if score <= 30:
            return "Safe"
        elif score <= 60:
            return "Warning"
        return "Dangerous"


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def fake_db():
    return FakeDatabase()


@pytest.fixture
def fake_cache():
    return FakeCache()


@pytest.fixture
def fake_orchestrator(fake_db, fake_cache):
    """Create a real orchestrator with fake engines and services."""
    stage1_engines = [
        FakeEngine("domain_intel", {"registrar": "GoDaddy"}),
        FakeEngine("dns_intel", {"a_records": ["1.2.3.4"]}),
        FakeEngine("ssl_analysis", {"issuer": "Let's Encrypt"}),
        FakeEngine("ip_intel", {"asn": "AS1234"}),
        FakeEngine("geo_location", {"country": "US"}),
        FakeEngine("web_scraper", {"title": "Example"}),
        FakeEngine("tech_detection", {"technologies": ["React"]}),
        FakeEngine("security_analysis", {"hsts": True}),
        FakeEngine("redirect_analysis", {"chain": [], "total_redirects": 0}),
        FakeEngine("domain_similarity", {"similar_brands": []}),
        FakeEngine("phishing_detection", {"heuristics": []}),
    ]
    stage2_engines = [
        FakeEngine("reputation", {"sources": ["virustotal"], "malicious": False}),
        FakeEngine("ai_summary", {"summary": "This URL appears safe."}),
    ]
    return AnalysisOrchestrator(
        stage1_engines=stage1_engines,
        stage2_engines=stage2_engines,
        db=fake_db,
        cache=fake_cache,
        scorer=FakeScorer(),
        http_client=None,
    )


@pytest.fixture
def app(fake_db, fake_cache, fake_orchestrator):
    """Create a FastAPI app with mocked dependencies (no rate limiting)."""
    test_app = FastAPI()
    test_app.include_router(router)
    test_app.dependency_overrides[get_db] = lambda: fake_db
    test_app.dependency_overrides[get_cache] = lambda: fake_cache
    test_app.dependency_overrides[get_orchestrator] = lambda: fake_orchestrator
    return test_app


# ---------------------------------------------------------------------------
# Task 45: POST /analyze with valid URL
# ---------------------------------------------------------------------------


class TestPostAnalyzeValidUrl:
    """Integration test for POST /analyze with valid URL: returns 200 with
    analysis_id and status='processing'."""

    @pytest.mark.asyncio
    async def test_returns_200_with_analysis_id_and_processing_status(self, app):
        """Submit a valid URL, assert 200 response with analysis_id (UUID) and status='processing'."""
        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test"
        ) as ac:
            response = await ac.post("/analyze", json={"url": "https://example.com"})

        assert response.status_code == 200
        data = response.json()
        assert "analysis_id" in data
        assert data["status"] == "processing"
        # Verify analysis_id is a valid UUID
        parsed_uuid = uuid.UUID(data["analysis_id"])
        assert parsed_uuid.version == 4

    @pytest.mark.asyncio
    async def test_valid_url_with_path(self, app):
        """Submit a valid URL with path segments."""
        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test"
        ) as ac:
            response = await ac.post(
                "/analyze", json={"url": "https://example.com/path/to/page"}
            )

        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "processing"
        uuid.UUID(data["analysis_id"], version=4)

    @pytest.mark.asyncio
    async def test_valid_url_with_query_params(self, app):
        """Submit a valid URL with query parameters."""
        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test"
        ) as ac:
            response = await ac.post(
                "/analyze", json={"url": "https://example.com/search?q=test&page=1"}
            )

        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "processing"
        uuid.UUID(data["analysis_id"], version=4)


# ---------------------------------------------------------------------------
# Task 46: POST /analyze with invalid URL
# ---------------------------------------------------------------------------


class TestPostAnalyzeInvalidUrl:
    """Integration test for POST /analyze with invalid URL: returns 422 with error detail."""

    @pytest.mark.asyncio
    async def test_no_scheme_returns_422(self, app):
        """URL without scheme (http/https) returns 422."""
        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test"
        ) as ac:
            response = await ac.post("/analyze", json={"url": "example.com"})

        assert response.status_code == 422
        data = response.json()
        assert "detail" in data

    @pytest.mark.asyncio
    async def test_empty_string_returns_422(self, app):
        """Empty string URL returns 422."""
        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test"
        ) as ac:
            response = await ac.post("/analyze", json={"url": ""})

        assert response.status_code == 422
        data = response.json()
        assert "detail" in data

    @pytest.mark.asyncio
    async def test_not_a_url_returns_422(self, app):
        """Random non-URL string returns 422."""
        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test"
        ) as ac:
            response = await ac.post("/analyze", json={"url": "not a url at all"})

        assert response.status_code == 422
        data = response.json()
        assert "detail" in data

    @pytest.mark.asyncio
    async def test_ftp_scheme_returns_422(self, app):
        """FTP scheme URL returns 422 (only http/https allowed by HttpUrl)."""
        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test"
        ) as ac:
            response = await ac.post("/analyze", json={"url": "ftp://files.example.com"})

        assert response.status_code == 422
        data = response.json()
        assert "detail" in data

    @pytest.mark.asyncio
    async def test_missing_url_field_returns_422(self, app):
        """Missing url field in request body returns 422."""
        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test"
        ) as ac:
            response = await ac.post("/analyze", json={})

        assert response.status_code == 422
        data = response.json()
        assert "detail" in data


# ---------------------------------------------------------------------------
# Task 47: GET /report with valid analysis_id
# ---------------------------------------------------------------------------


class TestGetReportValidId:
    """Integration test for GET /report with valid analysis_id: returns report
    with correct status and expected fields."""

    @pytest.mark.asyncio
    async def test_returns_report_with_processing_status(self, app, fake_db):
        """Create a report in the mock DB, then GET it with processing status."""
        analysis_id = str(uuid.uuid4())
        await fake_db.create_report(analysis_id, "https://example.com")

        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test"
        ) as ac:
            response = await ac.get(f"/report/{analysis_id}")

        assert response.status_code == 200
        data = response.json()
        assert data["analysis_id"] == analysis_id
        assert data["url"] == "https://example.com"
        assert data["status"] == "processing"
        assert data["cached"] is False
        assert "created_at" in data

    @pytest.mark.asyncio
    async def test_returns_report_with_partial_status(self, app, fake_db):
        """Report with partial status contains Stage 1 results."""
        analysis_id = str(uuid.uuid4())
        await fake_db.create_report(analysis_id, "https://example.com")
        await fake_db.update_report(analysis_id, {
            "status": "partial",
            "risk_score": 25,
            "risk_level": "Safe",
            "scan_time_ms": 150,
            "dns": {"a_records": ["1.2.3.4"]},
        })

        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test"
        ) as ac:
            response = await ac.get(f"/report/{analysis_id}")

        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "partial"
        assert data["risk_score"] == 25
        assert data["risk_level"] == "Safe"
        assert data["dns"] == {"a_records": ["1.2.3.4"]}

    @pytest.mark.asyncio
    async def test_returns_report_with_complete_status(self, app, fake_db):
        """Report with complete status contains all fields."""
        analysis_id = str(uuid.uuid4())
        await fake_db.create_report(analysis_id, "https://example.com")
        await fake_db.update_report(analysis_id, {
            "status": "complete",
            "risk_score": 45,
            "risk_level": "Warning",
            "scan_time_ms": 2500,
            "reputation": {"sources": ["virustotal"], "malicious": False},
            "ai_summary": "This URL has some concerns.",
        })

        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test"
        ) as ac:
            response = await ac.get(f"/report/{analysis_id}")

        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "complete"
        assert data["risk_score"] == 45
        assert data["risk_level"] == "Warning"
        assert data["reputation"] == {"sources": ["virustotal"], "malicious": False}
        assert data["ai_summary"] == "This URL has some concerns."


# ---------------------------------------------------------------------------
# Task 48: GET /report with non-existent ID
# ---------------------------------------------------------------------------


class TestGetReportNonExistentId:
    """Integration test for GET /report with non-existent ID: returns 404."""

    @pytest.mark.asyncio
    async def test_random_uuid_returns_404(self, app):
        """GET /report/{random_uuid} returns 404 with 'Analysis not found' detail."""
        random_id = str(uuid.uuid4())

        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test"
        ) as ac:
            response = await ac.get(f"/report/{random_id}")

        assert response.status_code == 404
        data = response.json()
        assert data["detail"] == "Analysis not found"

    @pytest.mark.asyncio
    async def test_invalid_format_id_returns_404(self, app):
        """GET /report with a non-UUID string returns 404."""
        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test"
        ) as ac:
            response = await ac.get("/report/not-a-real-id")

        assert response.status_code == 404
        data = response.json()
        assert data["detail"] == "Analysis not found"


# ---------------------------------------------------------------------------
# Task 49: Cache hit: second request returns cached=true within 100ms
# ---------------------------------------------------------------------------


class TestCacheHit:
    """Integration test for cache hit: second request for same URL returns
    cached=true within 100ms."""

    @pytest.mark.asyncio
    async def test_cached_response_returns_quickly(self, app, fake_cache):
        """Mock cache.get() to return a cached report on second call.
        Assert the response returns within 100ms with the cached analysis_id."""
        cached_analysis_id = str(uuid.uuid4())
        cached_report = {
            "analysis_id": cached_analysis_id,
            "status": "complete",
            "risk_score": 10,
            "risk_level": "Safe",
            "cached": True,
        }
        # Pre-populate cache for the URL (normalized form with trailing slash)
        fake_cache.store["https://example.com/"] = cached_report

        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test"
        ) as ac:
            start = time.time()
            response = await ac.post("/analyze", json={"url": "https://example.com"})
            elapsed_ms = (time.time() - start) * 1000

        assert response.status_code == 200
        data = response.json()
        # The cached report is returned directly — response_model filters to AnalyzeResponse fields
        assert data["analysis_id"] == cached_analysis_id
        assert data["status"] == "complete"
        # Should respond within 100ms (in-memory mock, no network)
        assert elapsed_ms < 100

    @pytest.mark.asyncio
    async def test_cache_hit_skips_db_creation(self, app, fake_cache, fake_db):
        """When cache has a hit, no new DB record is created."""
        cached_report = {
            "analysis_id": str(uuid.uuid4()),
            "status": "complete",
            "cached": True,
        }
        fake_cache.store["https://cached-site.com/"] = cached_report

        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test"
        ) as ac:
            response = await ac.post("/analyze", json={"url": "https://cached-site.com"})

        assert response.status_code == 200
        # No new report should be created in the DB
        assert len(fake_db.reports) == 0

    @pytest.mark.asyncio
    async def test_first_request_not_cached(self, app, fake_cache):
        """First request with empty cache returns status='processing'."""
        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test"
        ) as ac:
            response = await ac.post("/analyze", json={"url": "https://newsite.com"})

        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "processing"


# ---------------------------------------------------------------------------
# Task 50: Sequential pipeline: Stage 2 only runs after Stage 1 completes
# ---------------------------------------------------------------------------


class TestSequentialPipeline:
    """Integration test for sequential pipeline: verify Stage 2 only runs
    after Stage 1 completes."""

    @pytest.mark.asyncio
    async def test_stage2_runs_after_stage1(self, fake_db, fake_cache):
        """Mock the orchestrator to track execution order."""
        execution_order = []

        stage1_engines = [
            FakeEngine("domain_intel", {"registrar": "Test"}),
        ]
        stage2_engines = [
            FakeEngine("reputation", {"sources": [], "malicious": False}),
        ]

        orchestrator = AnalysisOrchestrator(
            stage1_engines=stage1_engines,
            stage2_engines=stage2_engines,
            db=fake_db,
            cache=fake_cache,
            scorer=FakeScorer(),
            http_client=None,
        )

        # Patch run_stage1 and run_stage2 to track order
        original_stage1 = orchestrator.run_stage1
        original_stage2 = orchestrator.run_stage2

        async def tracked_stage1(*args, **kwargs):
            execution_order.append("stage1_start")
            result = await original_stage1(*args, **kwargs)
            execution_order.append("stage1_end")
            return result

        async def tracked_stage2(*args, **kwargs):
            execution_order.append("stage2_start")
            result = await original_stage2(*args, **kwargs)
            execution_order.append("stage2_end")
            return result

        orchestrator.run_stage1 = tracked_stage1
        orchestrator.run_stage2 = tracked_stage2

        # Create a report first (required by run_stage2's get_report)
        analysis_id = str(uuid.uuid4())
        await fake_db.create_report(analysis_id, "https://example.com")

        await orchestrator.full_pipeline(analysis_id, "https://example.com")

        # Assert strict sequential ordering
        assert execution_order == [
            "stage1_start",
            "stage1_end",
            "stage2_start",
            "stage2_end",
        ]

    @pytest.mark.asyncio
    async def test_stage1_completes_before_stage2_starts(self, fake_db, fake_cache):
        """Verify the DB status transitions: processing -> partial -> complete."""
        stage1_engines = [
            FakeEngine("domain_intel", {"registrar": "Test"}),
        ]
        stage2_engines = [
            FakeEngine("reputation", {"sources": [], "malicious": False}),
        ]

        orchestrator = AnalysisOrchestrator(
            stage1_engines=stage1_engines,
            stage2_engines=stage2_engines,
            db=fake_db,
            cache=fake_cache,
            scorer=FakeScorer(),
            http_client=None,
        )

        analysis_id = str(uuid.uuid4())
        await fake_db.create_report(analysis_id, "https://example.com")

        # After stage1, status should be "partial"
        await orchestrator.run_stage1(analysis_id, "https://example.com")
        report = await fake_db.get_report(analysis_id)
        assert report["status"] == "partial"

        # After stage2, status should be "complete"
        await orchestrator.run_stage2(analysis_id, "https://example.com")
        report = await fake_db.get_report(analysis_id)
        assert report["status"] == "complete"


# ---------------------------------------------------------------------------
# Task 51: Engine failure resilience: one engine fails, others still produce results
# ---------------------------------------------------------------------------


class TestEngineFailureResilience:
    """Integration test for engine failure resilience: mock one engine to fail,
    verify others still produce results."""

    @pytest.mark.asyncio
    async def test_one_failing_engine_does_not_block_others(self, fake_db, fake_cache):
        """Create an orchestrator with one failing engine and several success engines.
        Run the pipeline and verify partial results are stored."""
        stage1_engines = [
            FakeEngine("domain_intel", {"registrar": "GoDaddy"}),
            FailingEngine("dns_intel"),  # This one will fail
            FakeEngine("ssl_analysis", {"issuer": "Let's Encrypt"}),
            FakeEngine("ip_intel", {"asn": "AS1234"}),
            FakeEngine("geo_location", {"country": "US"}),
            FakeEngine("web_scraper", {"title": "Example"}),
            FakeEngine("tech_detection", {"technologies": ["React"]}),
            FakeEngine("security_analysis", {"hsts": True}),
            FakeEngine("redirect_analysis", {"chain": [], "total_redirects": 0}),
            FakeEngine("domain_similarity", {"similar_brands": []}),
            FakeEngine("phishing_detection", {"heuristics": []}),
        ]
        stage2_engines = [
            FakeEngine("reputation", {"sources": ["virustotal"], "malicious": False}),
        ]

        orchestrator = AnalysisOrchestrator(
            stage1_engines=stage1_engines,
            stage2_engines=stage2_engines,
            db=fake_db,
            cache=fake_cache,
            scorer=FakeScorer(),
            http_client=None,
        )

        analysis_id = str(uuid.uuid4())
        await fake_db.create_report(analysis_id, "https://example.com")

        await orchestrator.full_pipeline(analysis_id, "https://example.com")

        report = await fake_db.get_report(analysis_id)

        # Pipeline completed despite the failure
        assert report["status"] == "complete"

        # The failing engine's error is recorded
        assert "dns_intel" in report["errors"]
        assert "failed" in report["errors"]["dns_intel"] or "exploded" in report["errors"]["dns_intel"]

        # Other engines' results are present
        assert report["whois"] == {"registrar": "GoDaddy"}
        assert report["ssl"] == {"issuer": "Let's Encrypt"}
        assert report["ip"] == {"asn": "AS1234"}
        assert report["geo"] == {"country": "US"}

    @pytest.mark.asyncio
    async def test_multiple_failing_engines_still_produce_partial_results(
        self, fake_db, fake_cache
    ):
        """Multiple engines failing still allows remaining engines to produce results."""
        stage1_engines = [
            FailingEngine("domain_intel"),  # Fails
            FailingEngine("dns_intel"),     # Fails
            FailingEngine("ssl_analysis"),  # Fails
            FakeEngine("ip_intel", {"asn": "AS5678"}),
            FakeEngine("geo_location", {"country": "DE"}),
            FakeEngine("web_scraper", {"title": "Test Page"}),
            FakeEngine("tech_detection", {"technologies": ["Vue"]}),
            FakeEngine("security_analysis", {"hsts": False}),
            FakeEngine("redirect_analysis", {"chain": [], "total_redirects": 0}),
            FakeEngine("domain_similarity", {"similar_brands": []}),
            FakeEngine("phishing_detection", {"heuristics": ["suspicious_tld"]}),
        ]
        stage2_engines = []

        orchestrator = AnalysisOrchestrator(
            stage1_engines=stage1_engines,
            stage2_engines=stage2_engines,
            db=fake_db,
            cache=fake_cache,
            scorer=FakeScorer(),
            http_client=None,
        )

        analysis_id = str(uuid.uuid4())
        await fake_db.create_report(analysis_id, "https://suspicious.xyz")

        await orchestrator.full_pipeline(analysis_id, "https://suspicious.xyz")

        report = await fake_db.get_report(analysis_id)

        # Pipeline completed
        assert report["status"] == "complete"

        # Failed engines recorded
        assert "domain_intel" in report["errors"]
        assert "dns_intel" in report["errors"]
        assert "ssl_analysis" in report["errors"]

        # Successful engines produced results
        assert report["ip"] == {"asn": "AS5678"}
        assert report["geo"] == {"country": "DE"}
        assert report["content"]["title"] == "Test Page"

    @pytest.mark.asyncio
    async def test_stage2_failure_does_not_prevent_completion(self, fake_db, fake_cache):
        """A failing Stage 2 engine doesn't prevent the pipeline from completing."""
        stage1_engines = [
            FakeEngine("domain_intel", {"registrar": "Test"}),
        ]
        stage2_engines = [
            FailingEngine("reputation"),  # Stage 2 engine fails
            FakeEngine("ai_summary", {"summary": "Analysis complete."}),
        ]

        orchestrator = AnalysisOrchestrator(
            stage1_engines=stage1_engines,
            stage2_engines=stage2_engines,
            db=fake_db,
            cache=fake_cache,
            scorer=FakeScorer(),
            http_client=None,
        )

        analysis_id = str(uuid.uuid4())
        await fake_db.create_report(analysis_id, "https://example.com")

        await orchestrator.full_pipeline(analysis_id, "https://example.com")

        report = await fake_db.get_report(analysis_id)

        # Pipeline still completes
        assert report["status"] == "complete"
        # AI summary is present despite reputation failure
        assert report["ai_summary"] == "Analysis complete."
