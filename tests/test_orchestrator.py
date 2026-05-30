"""Tests for the AnalysisOrchestrator."""

import asyncio

import pytest
import pytest_asyncio

from app.services.orchestrator import AnalysisOrchestrator


class FakeEngine:
    """Fake engine for testing that returns a predictable result."""

    def __init__(self, name: str, result: dict | None = None):
        self.name = name
        self._result = result or {"data": f"{name}_data"}

    async def safe_analyze(self, url, parsed_url, client):
        return self._result


class FakeFailingEngine:
    """Fake engine that returns an error dict."""

    def __init__(self, name: str):
        self.name = name

    async def safe_analyze(self, url, parsed_url, client):
        return {"error": f"{self.name} timed out after 2s"}


class FakeExceptionEngine:
    """Fake engine that raises an exception (simulating gather exception)."""

    def __init__(self, name: str):
        self.name = name

    async def safe_analyze(self, url, parsed_url, client):
        raise RuntimeError(f"{self.name} crashed")


class FakeDatabase:
    """Fake database service for testing."""

    def __init__(self):
        self.reports = {}

    async def update_report(self, analysis_id, update):
        if analysis_id not in self.reports:
            self.reports[analysis_id] = {}
        self.reports[analysis_id].update(update)

    async def get_report(self, analysis_id):
        return self.reports.get(analysis_id, {})


class FakeCache:
    """Fake cache service for testing."""

    def __init__(self):
        self.store = {}

    async def get(self, url):
        return self.store.get(url)

    async def set(self, url, report):
        self.store[url] = report


class FakeScorer:
    """Fake scorer that returns a fixed score."""

    def calculate(self, report):
        return 25

    def classify(self, score):
        if score <= 30:
            return "Safe"
        elif score <= 60:
            return "Warning"
        return "Dangerous"


def make_stage1_engines():
    """Create the 11 Stage 1 engines in the expected order."""
    names = [
        "domain_intel",
        "dns_intel",
        "ssl_analysis",
        "ip_intel",
        "geo_location",
        "web_scraper",
        "tech_detection",
        "security_analysis",
        "redirect_analysis",
        "domain_similarity",
        "phishing_detection",
    ]
    return [FakeEngine(name) for name in names]


def make_stage2_engines():
    """Create the 2 Stage 2 engines."""
    return [
        FakeEngine("reputation", {"sources": ["virustotal"], "malicious": False}),
        FakeEngine("ai_summary", {"summary": "This URL appears safe."}),
    ]


@pytest.fixture
def orchestrator():
    """Create an orchestrator with fake dependencies."""
    return AnalysisOrchestrator(
        stage1_engines=make_stage1_engines(),
        stage2_engines=make_stage2_engines(),
        db=FakeDatabase(),
        cache=FakeCache(),
        scorer=FakeScorer(),
        http_client=None,
    )


class TestParseUrl:
    """Tests for _parse_url helper (Task 14)."""

    def test_parse_simple_url(self, orchestrator):
        result = orchestrator._parse_url("https://example.com/path")
        assert result["domain"] == "example"
        assert result["suffix"] == "com"
        assert result["registered_domain"] == "example.com"
        assert result["url"] == "https://example.com/path"

    def test_parse_url_with_subdomain(self, orchestrator):
        result = orchestrator._parse_url("https://www.blog.example.co.uk/page")
        assert result["domain"] == "example"
        assert result["subdomain"] == "www.blog"
        assert result["suffix"] == "co.uk"
        assert result["registered_domain"] == "example.co.uk"

    def test_parse_url_no_subdomain(self, orchestrator):
        result = orchestrator._parse_url("https://google.com")
        assert result["domain"] == "google"
        assert result["subdomain"] == ""
        assert result["suffix"] == "com"


class TestBuildReport:
    """Tests for _build_report (Task 15)."""

    def test_maps_results_to_correct_fields(self, orchestrator):
        results = [
            {"registrar": "GoDaddy"},       # whois
            {"a_records": ["1.2.3.4"]},     # dns
            {"issuer": "Let's Encrypt"},    # ssl
            {"asn": "AS1234"},              # ip
            {"country": "US"},              # geo
            {"title": "Example"},           # content (scraper)
            {"technologies": ["React"]},    # content (tech - merged)
            {"hsts": True},                 # security
            {"chain": []},                  # redirects
            {"similar_brands": []},         # domain_similarity
            {"heuristics": []},             # security (phishing - merged)
        ]
        report = orchestrator._build_report(results, "test-id", "https://example.com")

        assert report["analysis_id"] == "test-id"
        assert report["url"] == "https://example.com"
        assert report["whois"] == {"registrar": "GoDaddy"}
        assert report["dns"] == {"a_records": ["1.2.3.4"]}
        assert report["ssl"] == {"issuer": "Let's Encrypt"}
        assert report["ip"] == {"asn": "AS1234"}
        assert report["geo"] == {"country": "US"}
        # content should be merged from scraper + tech
        assert report["content"]["title"] == "Example"
        assert report["content"]["technologies"] == ["React"]
        # security should be merged from security_analysis + phishing
        assert report["security"]["hsts"] is True
        assert report["security"]["heuristics"] == []
        assert report["redirects"] == {"chain": []}
        assert report["domain_similarity"] == {"similar_brands": []}

    def test_handles_engine_errors(self, orchestrator):
        results = [
            {"error": "domain_intel timed out after 3s"},  # whois error
            {"a_records": ["1.2.3.4"]},                    # dns ok
            {"error": "ssl_analysis failed: connection refused"},  # ssl error
            {"asn": "AS1234"},
            {"country": "US"},
            {"title": "Example"},
            {"technologies": ["React"]},
            {"hsts": True},
            {"chain": []},
            {"similar_brands": []},
            {"heuristics": []},
        ]
        report = orchestrator._build_report(results, "test-id", "https://example.com")

        assert "domain_intel" in report["errors"]
        assert "ssl_analysis" in report["errors"]
        assert report["dns"] == {"a_records": ["1.2.3.4"]}

    def test_handles_exceptions_in_results(self, orchestrator):
        results = [
            RuntimeError("unexpected crash"),  # exception
            {"a_records": ["1.2.3.4"]},
            {"issuer": "Let's Encrypt"},
            {"asn": "AS1234"},
            {"country": "US"},
            {"title": "Example"},
            {"technologies": ["React"]},
            {"hsts": True},
            {"chain": []},
            {"similar_brands": []},
            {"heuristics": []},
        ]
        report = orchestrator._build_report(results, "test-id", "https://example.com")

        assert "domain_intel" in report["errors"]
        assert report["dns"] == {"a_records": ["1.2.3.4"]}


class TestBuildStage2Update:
    """Tests for _build_stage2_update (Task 15)."""

    def test_maps_stage2_results(self, orchestrator):
        results = [
            {"sources": ["virustotal"], "malicious": False},
            {"summary": "This URL appears safe."},
        ]
        update = orchestrator._build_stage2_update(results)

        assert update["reputation"] == {"sources": ["virustotal"], "malicious": False}
        assert update["ai_summary"] == "This URL appears safe."

    def test_handles_stage2_errors(self, orchestrator):
        results = [
            {"error": "reputation timed out after 10s"},
            {"summary": "This URL appears safe."},
        ]
        update = orchestrator._build_stage2_update(results)

        assert "reputation" not in update
        assert update["ai_summary"] == "This URL appears safe."

    def test_handles_stage2_exceptions(self, orchestrator):
        results = [
            RuntimeError("API crashed"),
            {"summary": "Safe URL."},
        ]
        update = orchestrator._build_stage2_update(results)

        assert "reputation" not in update
        assert update["ai_summary"] == "Safe URL."


class TestRunStage1:
    """Tests for run_stage1 (Task 13)."""

    @pytest.mark.asyncio
    async def test_stage1_sets_partial_status(self, orchestrator):
        await orchestrator.run_stage1("analysis-1", "https://example.com")

        report = await orchestrator.db.get_report("analysis-1")
        assert report["status"] == "partial"
        assert report["risk_score"] == 25
        assert report["risk_level"] == "Safe"
        assert "scan_time_ms" in report

    @pytest.mark.asyncio
    async def test_stage1_caches_result(self, orchestrator):
        await orchestrator.run_stage1("analysis-1", "https://example.com")

        cached = await orchestrator.cache.get("https://example.com")
        assert cached is not None
        assert cached["status"] == "partial"


class TestRunStage2:
    """Tests for run_stage2 (Task 13)."""

    @pytest.mark.asyncio
    async def test_stage2_sets_complete_status(self, orchestrator):
        # First run stage1 to populate the DB
        await orchestrator.run_stage1("analysis-1", "https://example.com")
        await orchestrator.run_stage2("analysis-1", "https://example.com")

        report = await orchestrator.db.get_report("analysis-1")
        assert report["status"] == "complete"
        assert report["risk_score"] == 25
        assert report["risk_level"] == "Safe"


class TestFullPipeline:
    """Tests for full_pipeline (Task 13)."""

    @pytest.mark.asyncio
    async def test_full_pipeline_runs_both_stages(self, orchestrator):
        await orchestrator.full_pipeline("analysis-1", "https://example.com")

        report = await orchestrator.db.get_report("analysis-1")
        assert report["status"] == "complete"

    @pytest.mark.asyncio
    async def test_full_pipeline_sequential_order(self, orchestrator):
        """Verify Stage 2 runs after Stage 1 (status transitions)."""
        call_order = []

        original_stage1 = orchestrator.run_stage1
        original_stage2 = orchestrator.run_stage2

        async def tracked_stage1(*args, **kwargs):
            call_order.append("stage1_start")
            result = await original_stage1(*args, **kwargs)
            call_order.append("stage1_end")
            return result

        async def tracked_stage2(*args, **kwargs):
            call_order.append("stage2_start")
            result = await original_stage2(*args, **kwargs)
            call_order.append("stage2_end")
            return result

        orchestrator.run_stage1 = tracked_stage1
        orchestrator.run_stage2 = tracked_stage2

        await orchestrator.full_pipeline("analysis-1", "https://example.com")

        assert call_order == [
            "stage1_start",
            "stage1_end",
            "stage2_start",
            "stage2_end",
        ]
