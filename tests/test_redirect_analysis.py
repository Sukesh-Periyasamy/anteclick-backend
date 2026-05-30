"""Tests for the RedirectAnalysisEngine."""

import pytest
import httpx
from unittest.mock import AsyncMock, patch

from app.engines.redirect_analysis import RedirectAnalysisEngine


@pytest.fixture
def engine():
    return RedirectAnalysisEngine()


class TestRedirectAnalysisEngineInit:
    def test_name(self, engine):
        assert engine.name == "redirect_analysis"

    def test_timeout(self, engine):
        assert engine.timeout == 3.0


class TestIsCrossDomain:
    def test_empty_chain(self, engine):
        assert engine._is_cross_domain([]) is False

    def test_single_hop(self, engine):
        chain = [{"url": "https://example.com", "status_code": 200, "hop": 0}]
        assert engine._is_cross_domain(chain) is False

    def test_same_domain_redirects(self, engine):
        chain = [
            {"url": "https://example.com/old", "status_code": 301, "hop": 0},
            {"url": "https://example.com/new", "status_code": 200, "hop": 1},
        ]
        assert engine._is_cross_domain(chain) is False

    def test_cross_domain_redirect(self, engine):
        chain = [
            {"url": "https://example.com/link", "status_code": 302, "hop": 0},
            {"url": "https://evil.net/phish", "status_code": 200, "hop": 1},
        ]
        assert engine._is_cross_domain(chain) is True

    def test_subdomain_same_registered_domain(self, engine):
        chain = [
            {"url": "https://www.example.com", "status_code": 301, "hop": 0},
            {"url": "https://blog.example.com", "status_code": 200, "hop": 1},
        ]
        assert engine._is_cross_domain(chain) is False

    def test_multiple_hops_cross_domain_in_middle(self, engine):
        chain = [
            {"url": "https://short.ly/abc", "status_code": 301, "hop": 0},
            {"url": "https://example.com/page", "status_code": 302, "hop": 1},
            {"url": "https://example.com/final", "status_code": 200, "hop": 2},
        ]
        assert engine._is_cross_domain(chain) is True


class TestAnalyze:
    @pytest.mark.asyncio
    async def test_no_redirect(self, engine):
        """A URL that returns 200 directly should have 0 redirects."""
        mock_response = httpx.Response(
            status_code=200,
            headers={},
            request=httpx.Request("HEAD", "https://example.com"),
        )

        with patch("httpx.AsyncClient.head", new_callable=AsyncMock) as mock_head:
            mock_head.return_value = mock_response
            result = await engine.analyze(
                "https://example.com", {"registered_domain": "example.com"}, None
            )

        assert result["total_redirects"] == 0
        assert result["final_url"] == "https://example.com"
        assert result["cross_domain"] is False
        assert result["suspicious"] is False
        assert len(result["chain"]) == 1
        assert result["chain"][0]["status_code"] == 200

    @pytest.mark.asyncio
    async def test_single_redirect(self, engine):
        """A single 301 redirect should be followed and not be suspicious."""
        responses = [
            httpx.Response(
                status_code=301,
                headers={"location": "https://example.com/new"},
                request=httpx.Request("HEAD", "https://example.com/old"),
            ),
            httpx.Response(
                status_code=200,
                headers={},
                request=httpx.Request("HEAD", "https://example.com/new"),
            ),
        ]

        with patch("httpx.AsyncClient.head", new_callable=AsyncMock) as mock_head:
            mock_head.side_effect = responses
            result = await engine.analyze(
                "https://example.com/old",
                {"registered_domain": "example.com"},
                None,
            )

        assert result["total_redirects"] == 1
        assert result["final_url"] == "https://example.com/new"
        assert result["cross_domain"] is False
        assert result["suspicious"] is False
        assert len(result["chain"]) == 2

    @pytest.mark.asyncio
    async def test_cross_domain_redirect(self, engine):
        """A redirect to a different domain should be flagged as suspicious."""
        responses = [
            httpx.Response(
                status_code=302,
                headers={"location": "https://malicious.net/payload"},
                request=httpx.Request("HEAD", "https://short.ly/abc"),
            ),
            httpx.Response(
                status_code=200,
                headers={},
                request=httpx.Request("HEAD", "https://malicious.net/payload"),
            ),
        ]

        with patch("httpx.AsyncClient.head", new_callable=AsyncMock) as mock_head:
            mock_head.side_effect = responses
            result = await engine.analyze(
                "https://short.ly/abc",
                {"registered_domain": "short.ly"},
                None,
            )

        assert result["total_redirects"] == 1
        assert result["final_url"] == "https://malicious.net/payload"
        assert result["cross_domain"] is True
        assert result["suspicious"] is True

    @pytest.mark.asyncio
    async def test_relative_location_header(self, engine):
        """Relative Location headers should be resolved against current URL."""
        responses = [
            httpx.Response(
                status_code=301,
                headers={"location": "/new-path"},
                request=httpx.Request("HEAD", "https://example.com/old"),
            ),
            httpx.Response(
                status_code=200,
                headers={},
                request=httpx.Request("HEAD", "https://example.com/new-path"),
            ),
        ]

        with patch("httpx.AsyncClient.head", new_callable=AsyncMock) as mock_head:
            mock_head.side_effect = responses
            result = await engine.analyze(
                "https://example.com/old",
                {"registered_domain": "example.com"},
                None,
            )

        assert result["total_redirects"] == 1
        assert result["final_url"] == "https://example.com/new-path"
        assert result["cross_domain"] is False

    @pytest.mark.asyncio
    async def test_max_redirects_limit(self, engine):
        """Chain should stop at 10 hops maximum and be flagged as suspicious."""
        responses = [
            httpx.Response(
                status_code=302,
                headers={"location": f"https://example.com/hop{i + 1}"},
                request=httpx.Request("HEAD", f"https://example.com/hop{i}"),
            )
            for i in range(10)
        ]

        with patch("httpx.AsyncClient.head", new_callable=AsyncMock) as mock_head:
            mock_head.side_effect = responses
            result = await engine.analyze(
                "https://example.com/hop0",
                {"registered_domain": "example.com"},
                None,
            )

        # Should have exactly 10 entries (max_redirects limit)
        assert len(result["chain"]) == 10
        assert result["total_redirects"] == 9
        # >5 redirects should be suspicious
        assert result["suspicious"] is True

    @pytest.mark.asyncio
    async def test_empty_location_header_stops_chain(self, engine):
        """An empty Location header should stop the redirect chain."""
        responses = [
            httpx.Response(
                status_code=302,
                headers={"location": ""},
                request=httpx.Request("HEAD", "https://example.com"),
            ),
        ]

        with patch("httpx.AsyncClient.head", new_callable=AsyncMock) as mock_head:
            mock_head.side_effect = responses
            result = await engine.analyze(
                "https://example.com",
                {"registered_domain": "example.com"},
                None,
            )

        assert len(result["chain"]) == 1
        assert result["total_redirects"] == 0

    @pytest.mark.asyncio
    async def test_all_redirect_status_codes(self, engine):
        """All redirect status codes (301, 302, 303, 307, 308) should be followed."""
        for status_code in (301, 302, 303, 307, 308):
            responses = [
                httpx.Response(
                    status_code=status_code,
                    headers={"location": "https://example.com/dest"},
                    request=httpx.Request("HEAD", "https://example.com/src"),
                ),
                httpx.Response(
                    status_code=200,
                    headers={},
                    request=httpx.Request("HEAD", "https://example.com/dest"),
                ),
            ]

            with patch(
                "httpx.AsyncClient.head", new_callable=AsyncMock
            ) as mock_head:
                mock_head.side_effect = responses
                result = await engine.analyze(
                    "https://example.com/src",
                    {"registered_domain": "example.com"},
                    None,
                )

            assert result["total_redirects"] == 1, (
                f"Status {status_code} should be followed"
            )

    @pytest.mark.asyncio
    async def test_suspicious_when_more_than_5_redirects(self, engine):
        """Chain with >5 redirects (same domain) should be flagged as suspicious."""
        # 6 redirects + 1 final = 7 hops, total_redirects = 6
        responses = [
            httpx.Response(
                status_code=302,
                headers={"location": f"https://example.com/hop{i + 1}"},
                request=httpx.Request("HEAD", f"https://example.com/hop{i}"),
            )
            for i in range(6)
        ] + [
            httpx.Response(
                status_code=200,
                headers={},
                request=httpx.Request("HEAD", "https://example.com/hop6"),
            ),
        ]

        with patch("httpx.AsyncClient.head", new_callable=AsyncMock) as mock_head:
            mock_head.side_effect = responses
            result = await engine.analyze(
                "https://example.com/hop0",
                {"registered_domain": "example.com"},
                None,
            )

        assert result["total_redirects"] == 6
        assert result["cross_domain"] is False
        assert result["suspicious"] is True

    @pytest.mark.asyncio
    async def test_not_suspicious_with_5_or_fewer_redirects(self, engine):
        """Chain with exactly 5 redirects (same domain) should NOT be suspicious."""
        # 5 redirects + 1 final = 6 hops, total_redirects = 5
        responses = [
            httpx.Response(
                status_code=302,
                headers={"location": f"https://example.com/hop{i + 1}"},
                request=httpx.Request("HEAD", f"https://example.com/hop{i}"),
            )
            for i in range(5)
        ] + [
            httpx.Response(
                status_code=200,
                headers={},
                request=httpx.Request("HEAD", "https://example.com/hop5"),
            ),
        ]

        with patch("httpx.AsyncClient.head", new_callable=AsyncMock) as mock_head:
            mock_head.side_effect = responses
            result = await engine.analyze(
                "https://example.com/hop0",
                {"registered_domain": "example.com"},
                None,
            )

        assert result["total_redirects"] == 5
        assert result["cross_domain"] is False
        assert result["suspicious"] is False
