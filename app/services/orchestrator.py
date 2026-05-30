"""Analysis orchestrator implementing the sequential two-stage pipeline.

Stage 1 engines run concurrently via asyncio.gather, producing a partial report
with risk score. Stage 2 engines then run concurrently, updating the report to
complete status with a recalculated score.
"""

import asyncio
import time

import tldextract

from app.engines.base import BaseEngine
from app.services.cache import CacheService
from app.services.database import DatabaseService


class AnalysisOrchestrator:
    """Orchestrates the two-stage URL analysis pipeline.

    Stage 1 (fast, ≤3s): All Stage 1 engines run concurrently. Results are
    stored with status="partial" and an initial risk score.

    Stage 2 (background, 10-20s): Stage 2 engines run concurrently after
    Stage 1 completes. The report is updated to status="complete" with a
    recalculated risk score.
    """

    # Mapping of Stage 1 engine indices to report field names.
    # Order must match the stage1_engines list passed to __init__.
    STAGE1_FIELD_MAP = [
        "whois",              # 0: domain_intel
        "dns",                # 1: dns_intel
        "ssl",                # 2: ssl_analysis
        "ip",                 # 3: ip_intel
        "geo",                # 4: geo_location
        "content",            # 5: web_scraper
        "content",            # 6: tech_detection (merged into content)
        "security",           # 7: security_analysis
        "redirects",          # 8: redirect_analysis
        "domain_similarity",  # 9: domain_similarity
        "security",           # 10: phishing_detection (merged into security)
    ]

    # Mapping of Stage 2 engine indices to report field names.
    STAGE2_FIELD_MAP = [
        "reputation",  # 0: reputation
        "ai_summary",  # 1: ai_summary
    ]

    def __init__(
        self,
        stage1_engines: list[BaseEngine],
        stage2_engines: list[BaseEngine],
        db: DatabaseService,
        cache: CacheService,
        scorer,
        http_client,
    ):
        self.stage1_engines = stage1_engines
        self.stage2_engines = stage2_engines
        self.db = db
        self.cache = cache
        self.scorer = scorer
        self.http_client = http_client

    async def full_pipeline(self, analysis_id: str, url: str):
        """Sequential pipeline: Stage 1 completes before Stage 2 starts."""
        await self.run_stage1(analysis_id, url)
        await self.run_stage2(analysis_id, url)

    async def run_stage1(self, analysis_id: str, url: str) -> dict:
        """Run all Stage 1 engines concurrently.

        Gathers results from all Stage 1 engines, builds the report,
        calculates risk score, and persists with status="partial".
        """
        parsed_url = self._parse_url(url)
        start = time.time()

        results = await asyncio.gather(
            *[
                engine.safe_analyze(url, parsed_url, self.http_client)
                for engine in self.stage1_engines
            ],
            return_exceptions=True,
        )

        report = self._build_report(results, analysis_id, url)
        report["risk_score"] = self.scorer.calculate(report)
        report["risk_level"] = self.scorer.classify(report["risk_score"])
        report["scan_time_ms"] = int((time.time() - start) * 1000)
        report["status"] = "partial"

        await self.db.update_report(analysis_id, report)
        await self.cache.set(url, report)
        return report

    async def run_stage2(self, analysis_id: str, url: str):
        """Run Stage 2 engines concurrently (only after Stage 1 completes).

        Gathers results from Stage 2 engines, merges into the existing
        report, recalculates risk score, and sets status="complete".
        """
        parsed_url = self._parse_url(url)

        results = await asyncio.gather(
            *[
                engine.safe_analyze(url, parsed_url, self.http_client)
                for engine in self.stage2_engines
            ],
            return_exceptions=True,
        )

        update = self._build_stage2_update(results)
        update["status"] = "complete"

        full_report = await self.db.get_report(analysis_id)
        full_report.update(update)

        update["risk_score"] = self.scorer.calculate(full_report)
        update["risk_level"] = self.scorer.classify(update["risk_score"])

        await self.db.update_report(analysis_id, update)
        await self.cache.set(url, full_report)

    def _parse_url(self, url: str) -> dict:
        """Extract URL components using tldextract for engine consumption.

        Returns a dict with domain, subdomain, suffix, registered_domain,
        and the original url for convenience.
        """
        extracted = tldextract.extract(url)
        return {
            "url": url,
            "domain": extracted.domain,
            "subdomain": extracted.subdomain,
            "suffix": extracted.suffix,
            "registered_domain": extracted.registered_domain,
        }

    def _build_report(self, results: list, analysis_id: str, url: str) -> dict:
        """Map Stage 1 engine results to report fields.

        Engines that map to the same field (e.g. web_scraper and tech_detection
        both map to 'content') are merged into a single dict. Exceptions from
        asyncio.gather are converted to error dicts.
        """
        report: dict = {
            "analysis_id": analysis_id,
            "url": url,
            "errors": {},
        }

        for i, result in enumerate(results):
            if i >= len(self.STAGE1_FIELD_MAP):
                break

            field = self.STAGE1_FIELD_MAP[i]

            # Handle exceptions from asyncio.gather(return_exceptions=True)
            if isinstance(result, Exception):
                engine_name = (
                    self.stage1_engines[i].name
                    if i < len(self.stage1_engines)
                    else f"engine_{i}"
                )
                report["errors"][engine_name] = str(result)
                continue

            # Handle engine-level errors returned by safe_analyze
            if isinstance(result, dict) and "error" in result:
                engine_name = (
                    self.stage1_engines[i].name
                    if i < len(self.stage1_engines)
                    else f"engine_{i}"
                )
                report["errors"][engine_name] = result["error"]
                continue

            # Merge results into the appropriate field
            if field in report and isinstance(report[field], dict):
                # Merge into existing dict (e.g. tech_detection into content)
                report[field].update(result)
            else:
                report[field] = result

        return report

    def _build_stage2_update(self, results: list) -> dict:
        """Map Stage 2 engine results to their respective report fields.

        Stage 2 engines: reputation (index 0) and ai_summary (index 1).
        The ai_summary engine may return a string directly or a dict with
        a 'summary' key.
        """
        update: dict = {}

        for i, result in enumerate(results):
            if i >= len(self.STAGE2_FIELD_MAP):
                break

            field = self.STAGE2_FIELD_MAP[i]

            # Handle exceptions from asyncio.gather(return_exceptions=True)
            if isinstance(result, Exception):
                continue

            # Handle engine-level errors
            if isinstance(result, dict) and "error" in result:
                continue

            # ai_summary may return a dict with a 'summary' key or a string
            if field == "ai_summary" and isinstance(result, dict):
                update[field] = result.get("summary", result)
            else:
                update[field] = result

        return update
