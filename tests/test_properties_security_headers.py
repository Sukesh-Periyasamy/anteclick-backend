"""Property-based tests for security header detection completeness.

**Validates: Requirements 10.1, 10.2**
Correctness Property 5: Security Header Detection Completeness

For all HTTP responses with any subset of security headers present, the
security analysis correctly identifies each header as present or absent.
Missing headers are always flagged as risk signals.
"""

import asyncio
from unittest.mock import AsyncMock, MagicMock

from hypothesis import given, settings
from hypothesis import strategies as st

from app.engines.security_analysis import SecurityAnalysisEngine


# The 6 security headers checked by the engine
ALL_SECURITY_HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
]

# Mapping from display name to actual HTTP header key (lowercase)
HEADER_KEY_MAP = {
    "Strict-Transport-Security": "strict-transport-security",
    "Content-Security-Policy": "content-security-policy",
    "X-Frame-Options": "x-frame-options",
    "X-Content-Type-Options": "x-content-type-options",
    "Referrer-Policy": "referrer-policy",
    "Permissions-Policy": "permissions-policy",
}


@st.composite
def header_subset_strategy(draw):
    """Generate a subset of security headers that are 'present' in the response."""
    present_headers = draw(
        st.sets(st.sampled_from(ALL_SECURITY_HEADERS), min_size=0, max_size=6)
    )
    return present_headers


def make_mock_client(present_headers: set[str]):
    """Create a mock httpx client that returns a response with specified headers."""
    # Build response headers dict (lowercase keys as httpx returns)
    response_headers = {}
    for header_name in present_headers:
        header_key = HEADER_KEY_MAP[header_name]
        response_headers[header_key] = "mock-value"

    # Create mock response
    mock_response = MagicMock()
    mock_response.headers = response_headers

    # Create mock client
    mock_client = AsyncMock()
    mock_client.head = AsyncMock(return_value=mock_response)

    return mock_client


# --- Property Tests ---


class TestSecurityHeaderDetection:
    """Property: For all subsets of headers present, each is correctly reported.

    **Validates: Requirements 10.1, 10.2**
    Correctness Property 5: Security Header Detection Completeness
    """

    @given(present_headers=header_subset_strategy())
    @settings(max_examples=300)
    def test_headers_present_matches_input_set(self, present_headers):
        """**Validates: Requirements 10.1**

        For all subsets of security headers present in the response,
        the engine correctly identifies each as present.
        """
        engine = SecurityAnalysisEngine(timeout=2.0)
        mock_client = make_mock_client(present_headers)

        result = asyncio.get_event_loop().run_until_complete(
            engine.analyze("https://example.com", {}, mock_client)
        )

        reported_present = set(result["headers_present"])

        assert reported_present == present_headers, (
            f"Headers present mismatch:\n"
            f"  Expected: {present_headers}\n"
            f"  Got:      {reported_present}"
        )

    @given(present_headers=header_subset_strategy())
    @settings(max_examples=300)
    def test_headers_missing_is_complement(self, present_headers):
        """**Validates: Requirements 10.2**

        For all subsets of security headers present, headers_missing is
        exactly the complement (all headers not in the present set).
        """
        engine = SecurityAnalysisEngine(timeout=2.0)
        mock_client = make_mock_client(present_headers)

        result = asyncio.get_event_loop().run_until_complete(
            engine.analyze("https://example.com", {}, mock_client)
        )

        reported_missing = set(result["headers_missing"])
        expected_missing = set(ALL_SECURITY_HEADERS) - present_headers

        assert reported_missing == expected_missing, (
            f"Headers missing mismatch:\n"
            f"  Expected: {expected_missing}\n"
            f"  Got:      {reported_missing}"
        )

    @given(present_headers=header_subset_strategy())
    @settings(max_examples=300)
    def test_present_and_missing_are_disjoint_and_complete(self, present_headers):
        """**Validates: Requirements 10.1, 10.2**

        headers_present and headers_missing are disjoint and their union
        equals the full set of checked headers.
        """
        engine = SecurityAnalysisEngine(timeout=2.0)
        mock_client = make_mock_client(present_headers)

        result = asyncio.get_event_loop().run_until_complete(
            engine.analyze("https://example.com", {}, mock_client)
        )

        reported_present = set(result["headers_present"])
        reported_missing = set(result["headers_missing"])

        # Disjoint
        assert reported_present & reported_missing == set(), (
            f"Present and missing overlap: {reported_present & reported_missing}"
        )

        # Complete
        assert reported_present | reported_missing == set(ALL_SECURITY_HEADERS), (
            f"Present + missing != all headers:\n"
            f"  Present: {reported_present}\n"
            f"  Missing: {reported_missing}\n"
            f"  All:     {set(ALL_SECURITY_HEADERS)}"
        )

    @given(present_headers=header_subset_strategy())
    @settings(max_examples=300)
    def test_score_equals_missing_count(self, present_headers):
        """**Validates: Requirements 10.2**

        The score field equals the number of missing headers.
        """
        engine = SecurityAnalysisEngine(timeout=2.0)
        mock_client = make_mock_client(present_headers)

        result = asyncio.get_event_loop().run_until_complete(
            engine.analyze("https://example.com", {}, mock_client)
        )

        expected_score = len(ALL_SECURITY_HEADERS) - len(present_headers)

        assert result["score"] == expected_score, (
            f"Score mismatch: expected {expected_score}, got {result['score']}"
        )
