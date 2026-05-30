"""Tests for WebScraperEngine."""

import httpx
import pytest
import respx

from app.engines.web_scraper import WebScraperEngine


@pytest.fixture
def engine():
    return WebScraperEngine()


@pytest.fixture
def parsed_url():
    return {
        "domain": "example",
        "subdomain": "",
        "suffix": "com",
        "registered_domain": "example.com",
    }


SAMPLE_HTML = """
<!DOCTYPE html>
<html>
<head>
    <title>Example Site</title>
    <meta name="description" content="A test site for scraping">
    <meta name="keywords" content="test, example, scraping">
    <meta property="og:title" content="Example OG Title">
    <meta property="og:description" content="OG description here">
    <meta property="og:image" content="https://example.com/image.png">
    <script src="https://cdn.external.com/lib.js"></script>
    <script src="/static/local.js"></script>
</head>
<body>
    <h1>Welcome</h1>
    <h1>Second Heading</h1>
    <form action="/login" method="post">
        <input type="text" name="user">
    </form>
    <form action="https://evil.com/steal">
        <input type="password" name="pass">
    </form>
    <a href="/about">About</a>
    <a href="https://example.com/contact">Contact</a>
    <a href="https://sub.example.com/page">Subdomain</a>
    <a href="https://other-site.com/page">External</a>
    <a href="mailto:test@example.com">Email</a>
</body>
</html>
"""


@pytest.mark.asyncio
@respx.mock
async def test_successful_scrape(engine, parsed_url):
    """Test full HTML extraction with 200 response."""
    url = "https://example.com"
    respx.get(url).mock(return_value=httpx.Response(200, text=SAMPLE_HTML))

    async with httpx.AsyncClient() as client:
        result = await engine.analyze(url, parsed_url, client)

    assert result["status_code"] == 200
    assert result["title"] == "Example Site"
    assert result["meta_description"] == "A test site for scraping"
    assert result["meta_keywords"] == "test, example, scraping"
    assert result["og_tags"]["og:title"] == "Example OG Title"
    assert result["og_tags"]["og:description"] == "OG description here"
    assert result["og_tags"]["og:image"] == "https://example.com/image.png"
    assert result["h1_tags"] == ["Welcome", "Second Heading"]
    assert result["forms"]["count"] == 2
    assert "/login" in result["forms"]["actions"]
    assert "https://evil.com/steal" in result["forms"]["actions"]
    assert result["forms"]["methods"] == ["post", "get"]
    assert "https://cdn.external.com/lib.js" in result["external_scripts"]
    assert "/static/local.js" in result["external_scripts"]
    # Internal links: /about resolves to https://example.com/about,
    # https://example.com/contact, https://sub.example.com/page
    assert "https://example.com/about" in result["internal_links"]
    assert "https://example.com/contact" in result["internal_links"]
    assert "https://sub.example.com/page" in result["internal_links"]
    # External links
    assert "https://other-site.com/page" in result["external_links"]


@pytest.mark.asyncio
@respx.mock
async def test_non_200_returns_partial(engine, parsed_url):
    """Test that non-200 status returns partial data with status_code."""
    url = "https://example.com"
    respx.get(url).mock(return_value=httpx.Response(403, text="Forbidden"))

    async with httpx.AsyncClient() as client:
        result = await engine.analyze(url, parsed_url, client)

    assert result["status_code"] == 403
    assert result["title"] is None
    assert result["forms"]["count"] == 0
    assert result["forms"]["methods"] == []
    assert result["og_tags"] == {}
    assert result["external_links"] == []
    assert result["internal_links"] == []


@pytest.mark.asyncio
@respx.mock
async def test_empty_html(engine, parsed_url):
    """Test extraction from minimal/empty HTML."""
    url = "https://example.com"
    respx.get(url).mock(return_value=httpx.Response(200, text="<html></html>"))

    async with httpx.AsyncClient() as client:
        result = await engine.analyze(url, parsed_url, client)

    assert result["status_code"] == 200
    assert result["title"] is None
    assert result["meta_description"] is None
    assert result["meta_keywords"] is None
    assert result["og_tags"] == {}
    assert result["h1_tags"] == []
    assert result["forms"]["count"] == 0
    assert result["forms"]["methods"] == []
    assert result["external_scripts"] == []
    assert result["external_links"] == []
    assert result["internal_links"] == []


@pytest.mark.asyncio
@respx.mock
async def test_engine_name_and_timeout(engine):
    """Test engine metadata."""
    assert engine.name == "web_scraper"
    assert engine.timeout == 3.0


@pytest.mark.asyncio
@respx.mock
async def test_safe_analyze_timeout(engine, parsed_url):
    """Test that safe_analyze handles timeout gracefully."""
    url = "https://example.com"
    respx.get(url).mock(side_effect=httpx.ReadTimeout("timed out"))

    async with httpx.AsyncClient() as client:
        result = await engine.safe_analyze(url, parsed_url, client)

    assert "error" in result
    assert "web_scraper" in result["error"]
