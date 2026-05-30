"""Tests for the SecurityAnalysisEngine."""

import httpx
import pytest

from app.engines.security_analysis import SecurityAnalysisEngine


@pytest.fixture
def engine():
    return SecurityAnalysisEngine()


class TestSecurityAnalysisEngineInit:
    """Test engine initialization."""

    def test_name(self, engine):
        assert engine.name == "security_analysis"

    def test_timeout(self, engine):
        assert engine.timeout == 2.0

    def test_extends_base_engine(self, engine):
        from app.engines.base import BaseEngine
        assert isinstance(engine, BaseEngine)


class TestSecurityAnalysisEngineAnalyze:
    """Test the analyze method with mocked HTTP responses."""

    @pytest.mark.asyncio
    async def test_all_headers_present(self, engine):
        """When all security headers are present, none should be missing."""
        headers = {
            "strict-transport-security": "max-age=31536000; includeSubDomains",
            "content-security-policy": "default-src 'self'",
            "x-frame-options": "DENY",
            "x-content-type-options": "nosniff",
            "referrer-policy": "strict-origin-when-cross-origin",
            "permissions-policy": "geolocation=()",
        }
        mock_response = httpx.Response(200, headers=headers)

        transport = httpx.MockTransport(lambda req: mock_response)
        async with httpx.AsyncClient(transport=transport) as client:
            result = await engine.analyze("https://example.com", {}, client)

        assert result["total_headers_checked"] == 6
        assert result["score"] == 0
        assert result["headers_missing"] == []
        assert len(result["headers_present"]) == 6
        assert result["risk_signals"] == []
        assert "Strict-Transport-Security" in result["headers_present"]
        assert result["header_details"]["Strict-Transport-Security"] == "max-age=31536000; includeSubDomains"

    @pytest.mark.asyncio
    async def test_no_headers_present(self, engine):
        """When no security headers are present, all should be flagged."""
        mock_response = httpx.Response(200, headers={})

        transport = httpx.MockTransport(lambda req: mock_response)
        async with httpx.AsyncClient(transport=transport) as client:
            result = await engine.analyze("https://example.com", {}, client)

        assert result["headers_present"] == []
        assert result["score"] == 6
        assert result["total_headers_checked"] == 6
        assert len(result["headers_missing"]) == 6
        assert len(result["risk_signals"]) == 6
        # All header_details values should be None
        for header_name in engine.SECURITY_HEADERS:
            assert result["header_details"][header_name] is None

    @pytest.mark.asyncio
    async def test_partial_headers(self, engine):
        """When some headers are present, report correct counts."""
        headers = {
            "strict-transport-security": "max-age=63072000",
            "x-content-type-options": "nosniff",
            "x-frame-options": "SAMEORIGIN",
        }
        mock_response = httpx.Response(200, headers=headers)

        transport = httpx.MockTransport(lambda req: mock_response)
        async with httpx.AsyncClient(transport=transport) as client:
            result = await engine.analyze("https://example.com", {}, client)

        assert len(result["headers_present"]) == 3
        assert result["score"] == 3
        assert result["total_headers_checked"] == 6
        assert "Content-Security-Policy" in result["headers_missing"]
        assert "Referrer-Policy" in result["headers_missing"]
        assert "Permissions-Policy" in result["headers_missing"]
        assert len(result["risk_signals"]) == 3

    @pytest.mark.asyncio
    async def test_header_details_captured(self, engine):
        """Header details should capture values for present headers and None for missing."""
        headers = {
            "content-security-policy": "script-src 'self' https://cdn.example.com",
            "referrer-policy": "no-referrer",
        }
        mock_response = httpx.Response(200, headers=headers)

        transport = httpx.MockTransport(lambda req: mock_response)
        async with httpx.AsyncClient(transport=transport) as client:
            result = await engine.analyze("https://example.com", {}, client)

        assert result["header_details"]["Content-Security-Policy"] == "script-src 'self' https://cdn.example.com"
        assert result["header_details"]["Referrer-Policy"] == "no-referrer"
        # Missing headers should have None in header_details
        assert result["header_details"]["Strict-Transport-Security"] is None
        assert result["header_details"]["X-Frame-Options"] is None

    @pytest.mark.asyncio
    async def test_risk_signals_describe_missing_headers(self, engine):
        """Risk signals should describe which headers are missing."""
        headers = {
            "strict-transport-security": "max-age=31536000",
        }
        mock_response = httpx.Response(200, headers=headers)

        transport = httpx.MockTransport(lambda req: mock_response)
        async with httpx.AsyncClient(transport=transport) as client:
            result = await engine.analyze("https://example.com", {}, client)

        for signal in result["risk_signals"]:
            assert signal.startswith("Missing security header: ")

        # HSTS is present, so it should NOT be in risk signals
        assert "Missing security header: Strict-Transport-Security" not in result["risk_signals"]
        # CSP is missing, so it should be in risk signals
        assert "Missing security header: Content-Security-Policy" in result["risk_signals"]

    @pytest.mark.asyncio
    async def test_headers_present_is_list(self, engine):
        """headers_present should be a list of header names."""
        headers = {
            "strict-transport-security": "max-age=31536000",
            "x-frame-options": "DENY",
        }
        mock_response = httpx.Response(200, headers=headers)

        transport = httpx.MockTransport(lambda req: mock_response)
        async with httpx.AsyncClient(transport=transport) as client:
            result = await engine.analyze("https://example.com", {}, client)

        assert isinstance(result["headers_present"], list)
        assert "Strict-Transport-Security" in result["headers_present"]
        assert "X-Frame-Options" in result["headers_present"]

    @pytest.mark.asyncio
    async def test_header_details_contains_all_headers(self, engine):
        """header_details should contain an entry for every checked header."""
        headers = {
            "strict-transport-security": "max-age=31536000",
        }
        mock_response = httpx.Response(200, headers=headers)

        transport = httpx.MockTransport(lambda req: mock_response)
        async with httpx.AsyncClient(transport=transport) as client:
            result = await engine.analyze("https://example.com", {}, client)

        # All 6 headers should be in header_details
        assert len(result["header_details"]) == 6
        for header_name in engine.SECURITY_HEADERS:
            assert header_name in result["header_details"]


class TestSecurityAnalysisEngineSafeAnalyze:
    """Test the safe_analyze wrapper for error handling."""

    @pytest.mark.asyncio
    async def test_connection_error_returns_error_dict(self, engine):
        """Connection errors should be caught by safe_analyze."""

        def raise_error(request):
            raise httpx.ConnectError("Connection refused")

        transport = httpx.MockTransport(raise_error)
        async with httpx.AsyncClient(transport=transport) as client:
            result = await engine.safe_analyze("https://example.com", {}, client)

        assert "error" in result
        assert "security_analysis failed" in result["error"]
