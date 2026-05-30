"""Tests for the TechDetectionEngine."""

import pytest
import httpx
from unittest.mock import AsyncMock, patch

from app.engines.tech_detection import TechDetectionEngine, TECHNOLOGY_PATTERNS


@pytest.fixture
def engine():
    return TechDetectionEngine()


class TestTechDetectionEngineInit:
    def test_name(self, engine):
        assert engine.name == "tech_detection"

    def test_timeout(self, engine):
        assert engine.timeout == 2.0


class TestTechDetectionAnalyze:
    @pytest.mark.asyncio
    async def test_detects_react(self, engine):
        html = '<div data-reactroot><script src="/static/react.min.js"></script></div>'
        response = httpx.Response(200, text=html, headers={"content-type": "text/html"})

        client = AsyncMock(spec=httpx.AsyncClient)
        client.get = AsyncMock(return_value=response)

        result = await engine.analyze("https://example.com", {}, client)

        assert "React" in result["technologies"]

    @pytest.mark.asyncio
    async def test_detects_angular(self, engine):
        html = '<div ng-app="myApp"><div ng-controller="ctrl"></div></div>'
        response = httpx.Response(200, text=html, headers={"content-type": "text/html"})

        client = AsyncMock(spec=httpx.AsyncClient)
        client.get = AsyncMock(return_value=response)

        result = await engine.analyze("https://example.com", {}, client)

        assert "Angular" in result["technologies"]

    @pytest.mark.asyncio
    async def test_detects_vue(self, engine):
        html = '<div v-if="show"><input v-model="name"></div>'
        response = httpx.Response(200, text=html, headers={"content-type": "text/html"})

        client = AsyncMock(spec=httpx.AsyncClient)
        client.get = AsyncMock(return_value=response)

        result = await engine.analyze("https://example.com", {}, client)

        assert "Vue.js" in result["technologies"]

    @pytest.mark.asyncio
    async def test_detects_jquery(self, engine):
        html = '<script src="https://cdn.example.com/jquery.min.js"></script>'
        response = httpx.Response(200, text=html, headers={"content-type": "text/html"})

        client = AsyncMock(spec=httpx.AsyncClient)
        client.get = AsyncMock(return_value=response)

        result = await engine.analyze("https://example.com", {}, client)

        assert "jQuery" in result["technologies"]

    @pytest.mark.asyncio
    async def test_detects_wordpress_meta(self, engine):
        html = '<meta name="generator" content="WordPress 6.4">'
        response = httpx.Response(200, text=html, headers={"content-type": "text/html"})

        client = AsyncMock(spec=httpx.AsyncClient)
        client.get = AsyncMock(return_value=response)

        result = await engine.analyze("https://example.com", {}, client)

        assert "WordPress" in result["technologies"]

    @pytest.mark.asyncio
    async def test_detects_wordpress_html(self, engine):
        html = '<link rel="stylesheet" href="/wp-content/themes/theme/style.css">'
        response = httpx.Response(200, text=html, headers={"content-type": "text/html"})

        client = AsyncMock(spec=httpx.AsyncClient)
        client.get = AsyncMock(return_value=response)

        result = await engine.analyze("https://example.com", {}, client)

        assert "WordPress" in result["technologies"]

    @pytest.mark.asyncio
    async def test_detects_nginx_from_headers(self, engine):
        html = "<html><body>Hello</body></html>"
        response = httpx.Response(
            200, text=html, headers={"server": "nginx/1.24.0", "content-type": "text/html"}
        )

        client = AsyncMock(spec=httpx.AsyncClient)
        client.get = AsyncMock(return_value=response)

        result = await engine.analyze("https://example.com", {}, client)

        assert "nginx" in result["technologies"]
        assert result["server_header"] == "nginx/1.24.0"

    @pytest.mark.asyncio
    async def test_detects_express_from_headers(self, engine):
        html = "<html><body>Hello</body></html>"
        response = httpx.Response(
            200,
            text=html,
            headers={"x-powered-by": "Express", "content-type": "text/html"},
        )

        client = AsyncMock(spec=httpx.AsyncClient)
        client.get = AsyncMock(return_value=response)

        result = await engine.analyze("https://example.com", {}, client)

        assert "Express" in result["technologies"]

    @pytest.mark.asyncio
    async def test_detects_cloudflare(self, engine):
        html = "<html><body>Hello</body></html>"
        response = httpx.Response(
            200,
            text=html,
            headers={
                "server": "cloudflare",
                "cf-ray": "abc123-LAX",
                "content-type": "text/html",
            },
        )

        client = AsyncMock(spec=httpx.AsyncClient)
        client.get = AsyncMock(return_value=response)

        result = await engine.analyze("https://example.com", {}, client)

        assert "Cloudflare" in result["technologies"]

    @pytest.mark.asyncio
    async def test_detects_nextjs(self, engine):
        html = '<script id="__NEXT_DATA__" type="application/json">{}</script>'
        response = httpx.Response(200, text=html, headers={"content-type": "text/html"})

        client = AsyncMock(spec=httpx.AsyncClient)
        client.get = AsyncMock(return_value=response)

        result = await engine.analyze("https://example.com", {}, client)

        assert "Next.js" in result["technologies"]

    @pytest.mark.asyncio
    async def test_detects_bootstrap_css(self, engine):
        html = '<link rel="stylesheet" href="/css/bootstrap.min.css">'
        response = httpx.Response(200, text=html, headers={"content-type": "text/html"})

        client = AsyncMock(spec=httpx.AsyncClient)
        client.get = AsyncMock(return_value=response)

        result = await engine.analyze("https://example.com", {}, client)

        assert "Bootstrap" in result["technologies"]

    @pytest.mark.asyncio
    async def test_detects_shopify(self, engine):
        html = '<script src="https://cdn.shopify.com/s/files/1/theme.js"></script>'
        response = httpx.Response(200, text=html, headers={"content-type": "text/html"})

        client = AsyncMock(spec=httpx.AsyncClient)
        client.get = AsyncMock(return_value=response)

        result = await engine.analyze("https://example.com", {}, client)

        assert "Shopify" in result["technologies"]

    @pytest.mark.asyncio
    async def test_detects_laravel_from_headers(self, engine):
        html = "<html><body>Hello</body></html>"
        response = httpx.Response(
            200,
            text=html,
            headers={"x-powered-by": "Laravel", "content-type": "text/html"},
        )

        client = AsyncMock(spec=httpx.AsyncClient)
        client.get = AsyncMock(return_value=response)

        result = await engine.analyze("https://example.com", {}, client)

        assert "Laravel" in result["technologies"]

    @pytest.mark.asyncio
    async def test_detects_multiple_technologies(self, engine):
        html = """
        <html>
        <head>
            <script src="/static/react.min.js"></script>
            <link rel="stylesheet" href="/css/bootstrap.min.css">
        </head>
        <body data-reactroot>
            <div class="container-fluid">Hello</div>
        </body>
        </html>
        """
        response = httpx.Response(
            200,
            text=html,
            headers={"server": "nginx/1.24.0", "content-type": "text/html"},
        )

        client = AsyncMock(spec=httpx.AsyncClient)
        client.get = AsyncMock(return_value=response)

        result = await engine.analyze("https://example.com", {}, client)

        assert "React" in result["technologies"]
        assert "Bootstrap" in result["technologies"]
        assert "nginx" in result["technologies"]

    @pytest.mark.asyncio
    async def test_no_technologies_detected(self, engine):
        html = "<html><body><p>Simple page</p></body></html>"
        response = httpx.Response(200, text=html, headers={"content-type": "text/html"})

        client = AsyncMock(spec=httpx.AsyncClient)
        client.get = AsyncMock(return_value=response)

        result = await engine.analyze("https://example.com", {}, client)

        assert result["technologies"] == []
        assert result["server_header"] is None

    @pytest.mark.asyncio
    async def test_result_structure(self, engine):
        html = "<html><body>Hello</body></html>"
        response = httpx.Response(200, text=html, headers={"content-type": "text/html"})

        client = AsyncMock(spec=httpx.AsyncClient)
        client.get = AsyncMock(return_value=response)

        result = await engine.analyze("https://example.com", {}, client)

        assert "technologies" in result
        assert "server_header" in result
        assert "categories" in result
        assert isinstance(result["technologies"], list)


class TestSafeAnalyze:
    @pytest.mark.asyncio
    async def test_timeout_returns_empty_technologies(self, engine):
        """When the HTTP request times out, analyze returns empty results (handled internally)."""
        client = AsyncMock(spec=httpx.AsyncClient)
        client.get = AsyncMock(side_effect=httpx.ReadTimeout("timed out"))

        # The engine catches HTTPError internally in analyze(), returns empty result
        result = await engine.analyze("https://example.com", {}, client)

        assert result["technologies"] == []
        assert result["server_header"] is None

    @pytest.mark.asyncio
    async def test_connection_error_returns_empty_technologies(self, engine):
        """When connection fails, analyze returns empty results (handled internally)."""
        client = AsyncMock(spec=httpx.AsyncClient)
        client.get = AsyncMock(
            side_effect=httpx.ConnectError("connection refused")
        )

        result = await engine.analyze("https://example.com", {}, client)

        assert result["technologies"] == []
        assert result["server_header"] is None