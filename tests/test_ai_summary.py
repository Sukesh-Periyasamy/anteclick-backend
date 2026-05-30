"""Tests for the AiSummaryEngine."""

import httpx
import pytest
import respx

from app.engines.ai_summary import AiSummaryEngine


@pytest.fixture
def parsed_url():
    return {
        "domain": "example",
        "subdomain": "www",
        "suffix": "com",
        "registered_domain": "example.com",
    }


@pytest.fixture
def engine_no_key():
    return AiSummaryEngine(openai_api_key="")


@pytest.fixture
def engine_with_key():
    return AiSummaryEngine(openai_api_key="sk-test-key-123")


@pytest.mark.asyncio
async def test_no_api_key_returns_not_configured(engine_no_key, parsed_url):
    """When no API key is configured, returns not_configured status."""
    async with httpx.AsyncClient() as client:
        result = await engine_no_key.analyze(
            "https://example.com", parsed_url, client
        )

    assert result["status"] == "not_configured"
    assert result["summary"] is None
    assert result["model"] is None


@pytest.mark.asyncio
async def test_engine_name_and_timeout(engine_with_key):
    """Engine has correct name and timeout."""
    assert engine_with_key.name == "ai_summary"
    assert engine_with_key.timeout == 15.0


@pytest.mark.asyncio
@respx.mock
async def test_successful_api_call(engine_with_key, parsed_url):
    """When API returns a valid response, returns generated status with summary."""
    respx.post("https://api.openai.com/v1/chat/completions").mock(
        return_value=httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "content": "This URL appears safe with standard configuration."
                        }
                    }
                ]
            },
        )
    )

    async with httpx.AsyncClient() as client:
        result = await engine_with_key.analyze(
            "https://example.com", parsed_url, client
        )

    assert result["status"] == "generated"
    assert result["summary"] == "This URL appears safe with standard configuration."
    assert result["model"] == "gpt-3.5-turbo"


@pytest.mark.asyncio
@respx.mock
async def test_rate_limit_error(engine_with_key, parsed_url):
    """When API returns 429, handles rate limit gracefully."""
    respx.post("https://api.openai.com/v1/chat/completions").mock(
        return_value=httpx.Response(429, json={"error": "rate limit"})
    )

    async with httpx.AsyncClient() as client:
        result = await engine_with_key.analyze(
            "https://example.com", parsed_url, client
        )

    assert result["status"] == "error"
    assert result["summary"] is None
    assert result["detail"] == "rate limit exceeded"


@pytest.mark.asyncio
@respx.mock
async def test_invalid_api_key_error(engine_with_key, parsed_url):
    """When API returns 401, handles invalid key gracefully."""
    respx.post("https://api.openai.com/v1/chat/completions").mock(
        return_value=httpx.Response(401, json={"error": "invalid key"})
    )

    async with httpx.AsyncClient() as client:
        result = await engine_with_key.analyze(
            "https://example.com", parsed_url, client
        )

    assert result["status"] == "error"
    assert result["summary"] is None
    assert result["detail"] == "invalid API key"


@pytest.mark.asyncio
@respx.mock
async def test_timeout_error(engine_with_key, parsed_url):
    """When API times out, handles gracefully."""
    respx.post("https://api.openai.com/v1/chat/completions").mock(
        side_effect=httpx.ReadTimeout("timed out")
    )

    async with httpx.AsyncClient() as client:
        result = await engine_with_key.analyze(
            "https://example.com", parsed_url, client
        )

    assert result["status"] == "error"
    assert result["summary"] is None
    assert result["detail"] == "request timed out"


@pytest.mark.asyncio
@respx.mock
async def test_empty_response(engine_with_key, parsed_url):
    """When API returns empty content, handles gracefully."""
    respx.post("https://api.openai.com/v1/chat/completions").mock(
        return_value=httpx.Response(
            200,
            json={"choices": [{"message": {"content": ""}}]},
        )
    )

    async with httpx.AsyncClient() as client:
        result = await engine_with_key.analyze(
            "https://example.com", parsed_url, client
        )

    assert result["status"] == "error"
    assert result["summary"] is None
    assert result["detail"] == "empty response from API"


@pytest.mark.asyncio
@respx.mock
async def test_server_error(engine_with_key, parsed_url):
    """When API returns 500, handles gracefully."""
    respx.post("https://api.openai.com/v1/chat/completions").mock(
        return_value=httpx.Response(500, json={"error": "internal error"})
    )

    async with httpx.AsyncClient() as client:
        result = await engine_with_key.analyze(
            "https://example.com", parsed_url, client
        )

    assert result["status"] == "error"
    assert result["summary"] is None
    assert result["detail"] == "HTTP 500"


@pytest.mark.asyncio
@respx.mock
async def test_connection_error(engine_with_key, parsed_url):
    """When connection fails, handles gracefully."""
    respx.post("https://api.openai.com/v1/chat/completions").mock(
        side_effect=httpx.ConnectError("connection refused")
    )

    async with httpx.AsyncClient() as client:
        result = await engine_with_key.analyze(
            "https://example.com", parsed_url, client
        )

    assert result["status"] == "error"
    assert result["summary"] is None
    assert "connection refused" in result["detail"]


@pytest.mark.asyncio
async def test_api_key_override_via_parsed_url(parsed_url):
    """API key can be overridden via parsed_url."""
    engine = AiSummaryEngine(openai_api_key="")
    parsed_url_with_key = {**parsed_url, "openai_api_key": "sk-override-key"}

    # With override key, it should attempt the API call (will fail without mock)
    # but the point is it doesn't return not_configured
    with respx.mock:
        respx.post("https://api.openai.com/v1/chat/completions").mock(
            return_value=httpx.Response(
                200,
                json={
                    "choices": [
                        {"message": {"content": "Summary from override key."}}
                    ]
                },
            )
        )
        async with httpx.AsyncClient() as client:
            result = await engine.analyze(
                "https://example.com", parsed_url_with_key, client
            )

    assert result["status"] == "generated"
    assert result["summary"] == "Summary from override key."


@pytest.mark.asyncio
async def test_build_prompt(engine_with_key, parsed_url):
    """Prompt includes URL and domain information."""
    prompt = engine_with_key._build_prompt("https://www.example.com", parsed_url)

    assert "https://www.example.com" in prompt
    assert "example.com" in prompt
    assert "www" in prompt
    assert "com" in prompt


@pytest.mark.asyncio
async def test_build_prompt_no_subdomain(engine_with_key):
    """Prompt handles missing subdomain gracefully."""
    parsed = {
        "domain": "example",
        "subdomain": "",
        "suffix": "com",
        "registered_domain": "example.com",
    }
    prompt = engine_with_key._build_prompt("https://example.com", parsed)

    assert "https://example.com" in prompt
    assert "Subdomain" not in prompt


@pytest.mark.asyncio
async def test_build_prompt_with_findings(engine_with_key, parsed_url):
    """Prompt includes findings from other engines when available."""
    parsed_url_with_findings = {
        **parsed_url,
        "findings": {
            "dns": {"records": ["A: 93.184.216.34"]},
            "ssl": {"valid": True, "days_remaining": 120},
            "broken_engine": {"error": "timeout"},  # Should be excluded
        },
    }
    prompt = engine_with_key._build_prompt(
        "https://example.com", parsed_url_with_findings
    )

    assert "dns" in prompt
    assert "ssl" in prompt
    # Entries with "error" key should be excluded from findings section
    assert "broken_engine" not in prompt


@pytest.mark.asyncio
async def test_not_configured_when_no_key_anywhere(parsed_url):
    """Returns not_configured when no key in constructor or parsed_url."""
    engine = AiSummaryEngine(openai_api_key="")
    async with httpx.AsyncClient() as client:
        result = await engine.analyze("https://example.com", parsed_url, client)

    assert result["status"] == "not_configured"
    assert result["summary"] is None
    assert result["model"] is None
