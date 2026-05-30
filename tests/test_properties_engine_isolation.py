"""Property-based tests for engine error isolation.

**Validates: Requirements 19.1**
Correctness Property 4: Engine Error Isolation

For all combinations of engine failures (1 to N-1 engines failing), the
remaining engines still produce valid results. A single engine failure never
prevents other engines from completing.
"""

import asyncio

from hypothesis import given, settings, assume
from hypothesis import strategies as st

from app.engines.base import BaseEngine
from app.services.orchestrator import AnalysisOrchestrator


# --- Mock engines for testing isolation ---


class SuccessEngine(BaseEngine):
    """Engine that always succeeds with a predictable result."""

    def __init__(self, name: str):
        super().__init__(name=name, timeout=1.0)

    async def analyze(self, url: str, parsed_url: dict, client) -> dict:
        return {"status": "ok", "engine": self.name}


class FailingEngine(BaseEngine):
    """Engine that always raises an exception."""

    def __init__(self, name: str):
        super().__init__(name=name, timeout=1.0)

    async def analyze(self, url: str, parsed_url: dict, client) -> dict:
        raise RuntimeError(f"{self.name} intentionally failed")


class TimeoutEngine(BaseEngine):
    """Engine that always times out."""

    def __init__(self, name: str):
        super().__init__(name=name, timeout=0.1)

    async def analyze(self, url: str, parsed_url: dict, client) -> dict:
        await asyncio.sleep(10)  # Will be cancelled by timeout
        return {"status": "ok"}


# All engine names used in Stage 1
STAGE1_ENGINE_NAMES = [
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


@st.composite
def failing_engine_subset(draw):
    """Generate a non-empty proper subset of engines that should fail.

    At least one engine fails, and at least one engine succeeds.
    """
    num_engines = len(STAGE1_ENGINE_NAMES)
    # Generate a bitmask for which engines fail (at least 1 fail, at least 1 success)
    fail_count = draw(st.integers(min_value=1, max_value=num_engines - 1))
    fail_indices = draw(
        st.lists(
            st.integers(min_value=0, max_value=num_engines - 1),
            min_size=fail_count,
            max_size=fail_count,
            unique=True,
        )
    )
    return set(fail_indices)


@st.composite
def failure_mode_strategy(draw):
    """Generate a failure mode: exception or timeout."""
    return draw(st.sampled_from(["exception", "timeout"]))


# --- Property Tests ---


class TestEngineErrorIsolation:
    """Property: For all subsets of failing engines, remaining engines produce valid results.

    **Validates: Requirements 19.1**
    Correctness Property 4: Engine Error Isolation
    """

    @given(
        fail_indices=failing_engine_subset(),
        failure_mode=failure_mode_strategy(),
    )
    @settings(max_examples=200)
    def test_failing_engines_do_not_affect_others(self, fail_indices, failure_mode):
        """**Validates: Requirements 19.1**

        For all subsets of failing engines, the remaining engines still
        produce valid results via safe_analyze. Engine failures are isolated.
        """
        # Build engine list with some failing
        engines = []
        for i, name in enumerate(STAGE1_ENGINE_NAMES):
            if i in fail_indices:
                if failure_mode == "timeout":
                    engines.append(TimeoutEngine(name=name))
                else:
                    engines.append(FailingEngine(name=name))
            else:
                engines.append(SuccessEngine(name=name))

        # Run all engines via safe_analyze (same as orchestrator does)
        url = "https://example.com"
        parsed_url = {"domain": "example", "subdomain": "", "suffix": "com",
                      "registered_domain": "example.com", "url": url}

        results = asyncio.get_event_loop().run_until_complete(
            asyncio.gather(
                *[engine.safe_analyze(url, parsed_url, None) for engine in engines],
                return_exceptions=True,
            )
        )

        # Verify: all results are dicts (no unhandled exceptions)
        for i, result in enumerate(results):
            assert isinstance(result, dict), (
                f"Engine {STAGE1_ENGINE_NAMES[i]} returned non-dict: {type(result)}"
            )

        # Verify: failing engines return error dicts
        for i in fail_indices:
            assert "error" in results[i], (
                f"Failing engine {STAGE1_ENGINE_NAMES[i]} did not return error dict: "
                f"{results[i]}"
            )

        # Verify: successful engines return valid results (no error key)
        success_indices = set(range(len(STAGE1_ENGINE_NAMES))) - fail_indices
        for i in success_indices:
            assert "error" not in results[i], (
                f"Successful engine {STAGE1_ENGINE_NAMES[i]} returned error: "
                f"{results[i]}"
            )
            assert results[i].get("status") == "ok", (
                f"Successful engine {STAGE1_ENGINE_NAMES[i]} missing status=ok: "
                f"{results[i]}"
            )

    @given(fail_indices=failing_engine_subset())
    @settings(max_examples=200)
    def test_report_structure_valid_with_partial_failures(self, fail_indices):
        """**Validates: Requirements 19.1**

        The orchestrator's _build_report produces a valid report structure
        even when some engines fail.
        """
        # Build engine list
        engines = []
        for i, name in enumerate(STAGE1_ENGINE_NAMES):
            if i in fail_indices:
                engines.append(FailingEngine(name=name))
            else:
                engines.append(SuccessEngine(name=name))

        # Run all engines
        url = "https://example.com"
        parsed_url = {"domain": "example", "subdomain": "", "suffix": "com",
                      "registered_domain": "example.com", "url": url}

        results = asyncio.get_event_loop().run_until_complete(
            asyncio.gather(
                *[engine.safe_analyze(url, parsed_url, None) for engine in engines],
                return_exceptions=True,
            )
        )

        # Use the orchestrator's _build_report to construct the report
        orchestrator = AnalysisOrchestrator(
            stage1_engines=engines,
            stage2_engines=[],
            db=None,
            cache=None,
            scorer=None,
            http_client=None,
        )

        report = orchestrator._build_report(results, "test-id", url)

        # Verify report has required structure
        assert "analysis_id" in report, "Report missing analysis_id"
        assert "url" in report, "Report missing url"
        assert "errors" in report, "Report missing errors dict"
        assert isinstance(report["errors"], dict), "errors must be a dict"

        # Verify errors are recorded for failing engines
        assert len(report["errors"]) == len(fail_indices), (
            f"Expected {len(fail_indices)} errors, got {len(report['errors'])}: "
            f"{report['errors']}"
        )
