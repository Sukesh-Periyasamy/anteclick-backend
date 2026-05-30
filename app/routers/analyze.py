"""URL analysis router with POST /analyze and GET /report/{analysis_id} endpoints."""

from uuid import uuid4

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request

from app.config import Settings, get_settings
from app.models.request import AnalyzeRequest
from app.models.response import AnalyzeResponse, ReportResponse
from app.services.cache import CacheService
from app.services.database import DatabaseService
from app.services.http_client import get_http_client
from app.services.orchestrator import AnalysisOrchestrator

router = APIRouter()


# ---------------------------------------------------------------------------
# Dependency injection functions (Task 18)
# ---------------------------------------------------------------------------


def get_db(settings: Settings = Depends(get_settings)) -> DatabaseService:
    """Provide a DatabaseService instance configured from app settings."""
    return DatabaseService(
        mongo_url=settings.mongodb_url,
        db_name=settings.mongodb_db_name,
    )


def get_cache(settings: Settings = Depends(get_settings)) -> CacheService:
    """Provide a CacheService instance configured from app settings."""
    return CacheService(
        redis_url=settings.redis_url,
        ttl=settings.cache_ttl,
    )


async def get_orchestrator(
    settings: Settings = Depends(get_settings),
    db: DatabaseService = Depends(get_db),
    cache: CacheService = Depends(get_cache),
) -> AnalysisOrchestrator:
    """Provide a fully-wired AnalysisOrchestrator with all engines.

    Engines are imported by name and will be implemented in separate tasks.
    The orchestrator receives the shared HTTP client, DB, cache, and scorer.
    """
    http_client = await get_http_client()

    # Stage 1 engines (placeholder imports — implementations come in later tasks)
    from app.engines.base import BaseEngine  # noqa: F401

    stage1_engines: list[BaseEngine] = []
    stage2_engines: list[BaseEngine] = []

    # Import engines as they become available; gracefully skip missing ones.
    try:
        from app.engines.domain_intel import DomainIntelEngine

        stage1_engines.append(DomainIntelEngine(timeout=settings.whois_timeout))
    except ImportError:
        pass

    try:
        from app.engines.dns_intel import DnsIntelEngine

        stage1_engines.append(DnsIntelEngine(timeout=settings.dns_timeout))
    except ImportError:
        pass

    try:
        from app.engines.ssl_analysis import SslAnalysisEngine

        stage1_engines.append(SslAnalysisEngine(timeout=settings.ssl_timeout))
    except ImportError:
        pass

    try:
        from app.engines.ip_intel import IpIntelEngine

        stage1_engines.append(IpIntelEngine(timeout=settings.ip_timeout))
    except ImportError:
        pass

    try:
        from app.engines.geo_location import GeoLocationEngine

        stage1_engines.append(GeoLocationEngine(timeout=settings.geo_timeout))
    except ImportError:
        pass

    try:
        from app.engines.web_scraper import WebScraperEngine

        stage1_engines.append(WebScraperEngine(timeout=settings.scraper_timeout))
    except ImportError:
        pass

    try:
        from app.engines.tech_detection import TechDetectionEngine

        stage1_engines.append(TechDetectionEngine(timeout=settings.tech_timeout))
    except ImportError:
        pass

    try:
        from app.engines.security_analysis import SecurityAnalysisEngine

        stage1_engines.append(SecurityAnalysisEngine(timeout=settings.security_timeout))
    except ImportError:
        pass

    try:
        from app.engines.redirect_analysis import RedirectAnalysisEngine

        stage1_engines.append(RedirectAnalysisEngine(timeout=settings.redirect_timeout))
    except ImportError:
        pass

    try:
        from app.engines.domain_similarity import DomainSimilarityEngine

        stage1_engines.append(DomainSimilarityEngine(timeout=settings.domain_sim_timeout))
    except ImportError:
        pass

    try:
        from app.engines.phishing_detection import PhishingDetectionEngine

        stage1_engines.append(PhishingDetectionEngine(timeout=settings.phishing_timeout))
    except ImportError:
        pass

    # Stage 2 engines
    try:
        from app.engines.reputation import ReputationEngine

        stage2_engines.append(ReputationEngine(timeout=settings.reputation_timeout))
    except ImportError:
        pass

    try:
        from app.engines.ai_summary import AiSummaryEngine

        stage2_engines.append(AiSummaryEngine(timeout=settings.ai_timeout))
    except ImportError:
        pass

    # Scorer (placeholder — will be implemented in task 32-34)
    try:
        from app.scoring.risk_calculator import RiskCalculator

        scorer = RiskCalculator()
    except ImportError:

        class _FallbackScorer:
            """Minimal scorer used until RiskCalculator is implemented."""

            def calculate(self, report: dict) -> int:
                return 0

            def classify(self, score: int) -> str:
                if score <= 30:
                    return "Safe"
                if score <= 60:
                    return "Warning"
                return "Dangerous"

        scorer = _FallbackScorer()

    return AnalysisOrchestrator(
        stage1_engines=stage1_engines,
        stage2_engines=stage2_engines,
        db=db,
        cache=cache,
        scorer=scorer,
        http_client=http_client,
    )


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------


@router.post("/analyze", response_model=AnalyzeResponse)
async def analyze_url(
    request: Request,
    body: AnalyzeRequest,
    background_tasks: BackgroundTasks,
    orchestrator: AnalysisOrchestrator = Depends(get_orchestrator),
    cache: CacheService = Depends(get_cache),
    db: DatabaseService = Depends(get_db),
):
    """Submit a URL for analysis.

    Rate limited to 5 requests/minute per IP (enforced by app-level limiter).
    Returns a cached report immediately if one exists, otherwise creates a new
    analysis record and launches the full pipeline as a background task.
    """
    url = str(body.url)

    # Check cache first (SHA256 key lookup)
    cached = await cache.get(url)
    if cached:
        return cached

    # Create tracking record in the database
    analysis_id = str(uuid4())
    await db.create_report(analysis_id, url)

    # Launch the sequential pipeline (Stage 1 → Stage 2) in the background
    background_tasks.add_task(orchestrator.full_pipeline, analysis_id, url)

    return AnalyzeResponse(analysis_id=analysis_id, status="processing")


@router.get("/report/{analysis_id}", response_model=ReportResponse)
async def get_report(
    analysis_id: str,
    db: DatabaseService = Depends(get_db),
):
    """Retrieve an analysis report by ID.

    Returns the current state of the report which may be processing, partial,
    or complete depending on pipeline progress.
    """
    report = await db.get_report(analysis_id)
    if not report:
        raise HTTPException(status_code=404, detail="Analysis not found")
    return ReportResponse(**report)
