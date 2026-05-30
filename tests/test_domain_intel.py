import asyncio
from datetime import datetime, timezone, timedelta
from unittest.mock import patch, MagicMock

import pytest
import pytest_asyncio

from app.engines.domain_intel import DomainIntelEngine


@pytest.fixture
def engine():
    return DomainIntelEngine()


@pytest.fixture
def parsed_url():
    return {
        "domain": "example",
        "subdomain": "www",
        "suffix": "com",
        "registered_domain": "example.com",
    }


_SENTINEL = object()


def _make_whois_response(
    domain_name="example.com",
    registrar="Test Registrar Inc.",
    creation_date=_SENTINEL,
    expiration_date=_SENTINEL,
    updated_date=_SENTINEL,
):
    """Create a mock WHOIS response object."""
    mock = MagicMock()
    mock.domain_name = domain_name
    mock.registrar = registrar
    mock.creation_date = (
        datetime(2020, 1, 15, tzinfo=timezone.utc)
        if creation_date is _SENTINEL
        else creation_date
    )
    mock.expiration_date = (
        datetime(2025, 1, 15, tzinfo=timezone.utc)
        if expiration_date is _SENTINEL
        else expiration_date
    )
    mock.updated_date = (
        datetime(2024, 6, 1, tzinfo=timezone.utc)
        if updated_date is _SENTINEL
        else updated_date
    )
    return mock


class TestDomainIntelEngine:
    def test_engine_name_and_timeout(self, engine):
        assert engine.name == "domain_intel"
        assert engine.timeout == 3.0

    @pytest.mark.asyncio
    async def test_analyze_success(self, engine, parsed_url):
        whois_resp = _make_whois_response()

        with patch("app.engines.domain_intel.whois.whois", return_value=whois_resp):
            result = await engine.analyze("https://example.com", parsed_url, None)

        assert result["domain_name"] == "example.com"
        assert result["registrar"] == "Test Registrar Inc."
        assert result["creation_date"] is not None
        assert result["expiration_date"] is not None
        assert result["updated_date"] is not None
        assert isinstance(result["domain_age_days"], int)
        assert result["domain_age_days"] > 0

    @pytest.mark.asyncio
    async def test_analyze_no_registered_domain(self, engine):
        parsed_url = {"domain": "", "registered_domain": ""}
        result = await engine.analyze("https://example.com", parsed_url, None)
        assert "error" in result

    @pytest.mark.asyncio
    async def test_analyze_whois_returns_none(self, engine, parsed_url):
        with patch("app.engines.domain_intel.whois.whois", return_value=None):
            result = await engine.analyze("https://example.com", parsed_url, None)
        assert "error" in result
        assert "no data" in result["error"].lower()

    @pytest.mark.asyncio
    async def test_analyze_handles_list_dates(self, engine, parsed_url):
        """WHOIS sometimes returns lists of dates; engine should take the first."""
        creation = [
            datetime(2019, 3, 10, tzinfo=timezone.utc),
            datetime(2019, 3, 11, tzinfo=timezone.utc),
        ]
        expiration = [
            datetime(2026, 3, 10, tzinfo=timezone.utc),
        ]
        whois_resp = _make_whois_response(
            creation_date=creation,
            expiration_date=expiration,
        )

        with patch("app.engines.domain_intel.whois.whois", return_value=whois_resp):
            result = await engine.analyze("https://example.com", parsed_url, None)

        assert "2019-03-10" in result["creation_date"]
        assert "2026-03-10" in result["expiration_date"]

    @pytest.mark.asyncio
    async def test_analyze_handles_list_domain_name(self, engine, parsed_url):
        """WHOIS sometimes returns a list of domain names."""
        whois_resp = _make_whois_response(domain_name=["EXAMPLE.COM", "example.com"])

        with patch("app.engines.domain_intel.whois.whois", return_value=whois_resp):
            result = await engine.analyze("https://example.com", parsed_url, None)

        assert result["domain_name"] == "EXAMPLE.COM"

    @pytest.mark.asyncio
    async def test_analyze_handles_none_dates(self, engine, parsed_url):
        """When WHOIS returns None for dates, fields should be None."""
        whois_resp = _make_whois_response(
            creation_date=None,
            expiration_date=None,
            updated_date=None,
        )

        with patch("app.engines.domain_intel.whois.whois", return_value=whois_resp):
            result = await engine.analyze("https://example.com", parsed_url, None)

        assert result["creation_date"] is None
        assert result["expiration_date"] is None
        assert result["updated_date"] is None
        assert result["domain_age_days"] is None

    @pytest.mark.asyncio
    async def test_analyze_naive_datetime_handling(self, engine, parsed_url):
        """Engine should handle naive datetimes from python-whois."""
        naive_date = datetime(2023, 6, 15)  # No timezone
        whois_resp = _make_whois_response(creation_date=naive_date)

        with patch("app.engines.domain_intel.whois.whois", return_value=whois_resp):
            result = await engine.analyze("https://example.com", parsed_url, None)

        assert result["domain_age_days"] is not None
        assert result["domain_age_days"] > 0

    @pytest.mark.asyncio
    async def test_safe_analyze_handles_exception(self, engine, parsed_url):
        """safe_analyze should catch exceptions and return error dict."""
        with patch(
            "app.engines.domain_intel.whois.whois",
            side_effect=Exception("Network error"),
        ):
            result = await engine.safe_analyze("https://example.com", parsed_url, None)

        assert "error" in result
        assert "failed" in result["error"]

    @pytest.mark.asyncio
    async def test_safe_analyze_handles_timeout(self, engine, parsed_url):
        """safe_analyze should catch timeouts and return error dict."""

        async def slow_analyze(*args, **kwargs):
            await asyncio.sleep(10)
            return {}

        with patch.object(engine, "analyze", slow_analyze):
            result = await engine.safe_analyze("https://example.com", parsed_url, None)

        assert "error" in result
        assert "timed out" in result["error"]
