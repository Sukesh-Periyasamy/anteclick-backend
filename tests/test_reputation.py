"""Tests for the ReputationEngine."""

import re

import httpx
import pytest
import respx

from app.engines.reputation import ReputationEngine


@pytest.fixture
def engine():
    """Create a ReputationEngine with no API keys."""
    return ReputationEngine()


@pytest.fixture
def engine_with_keys():
    """Create a ReputationEngine with all API keys configured."""
    return ReputationEngine(api_keys={
        "virustotal_api_key": "test-vt-key",
        "google_safe_browsing_api_key": "test-gsb-key",
    })


@pytest.fixture
def parsed_url():
    """Standard parsed_url dict for testing."""
    return {
        "domain": "example",
        "subdomain": "",
        "suffix": "com",
        "registered_domain": "example.com",
    }


# Regex pattern to match VirusTotal URL with any base64-encoded URL ID
VT_URL_PATTERN = re.compile(r"https://www\.virustotal\.com/api/v3/urls/.+")


@pytest.mark.asyncio
async def test_no_api_keys_returns_all_not_configured(engine, parsed_url):
    """When no API keys are configured, all services should be not_configured or service_unavailable."""
    async with httpx.AsyncClient() as client:
        result = await engine.analyze("https://example.com", parsed_url, client)

    assert result["blacklisted"] is False
    assert result["total_services_checked"] == 0
    assert result["services_available"] == 0
    # VirusTotal and Google Safe Browsing are not_configured (no API keys)
    assert result["services"]["virustotal"]["status"] == "not_configured"
    assert result["services"]["google_safe_browsing"]["status"] == "not_configured"
    # PhishTank and OpenPhish are service_unavailable (not yet integrated)
    assert result["services"]["phishtank"]["status"] == "service_unavailable"
    assert result["services"]["openphish"]["status"] == "service_unavailable"


@pytest.mark.asyncio
async def test_result_structure(engine, parsed_url):
    """Result should have the expected top-level keys."""
    async with httpx.AsyncClient() as client:
        result = await engine.analyze("https://example.com", parsed_url, client)

    assert "services" in result
    assert "blacklisted" in result
    assert "total_services_checked" in result
    assert "services_available" in result
    assert isinstance(result["services"], dict)
    assert "virustotal" in result["services"]
    assert "google_safe_browsing" in result["services"]
    assert "phishtank" in result["services"]
    assert "openphish" in result["services"]


@pytest.mark.asyncio
@respx.mock
async def test_virustotal_clean_url(engine_with_keys, parsed_url):
    """VirusTotal returns clean result — not flagged."""
    respx.get(url__regex=VT_URL_PATTERN.pattern).mock(
        return_value=httpx.Response(
            200,
            json={
                "data": {
                    "attributes": {
                        "last_analysis_stats": {
                            "malicious": 0,
                            "suspicious": 0,
                            "harmless": 70,
                            "undetected": 5,
                        }
                    }
                }
            },
        )
    )
    respx.post(url__regex=r"https://safebrowsing\.googleapis\.com/.*").mock(
        return_value=httpx.Response(200, json={})
    )

    async with httpx.AsyncClient() as client:
        result = await engine_with_keys.analyze("https://example.com", parsed_url, client)

    vt = result["services"]["virustotal"]
    assert vt["status"] == "checked"
    assert vt["result"]["flagged"] is False
    assert result["blacklisted"] is False


@pytest.mark.asyncio
@respx.mock
async def test_virustotal_malicious_url(engine_with_keys, parsed_url):
    """VirusTotal flags URL as malicious."""
    respx.get(url__regex=VT_URL_PATTERN.pattern).mock(
        return_value=httpx.Response(
            200,
            json={
                "data": {
                    "attributes": {
                        "last_analysis_stats": {
                            "malicious": 5,
                            "suspicious": 2,
                            "harmless": 60,
                            "undetected": 3,
                        }
                    }
                }
            },
        )
    )
    respx.post(url__regex=r"https://safebrowsing\.googleapis\.com/.*").mock(
        return_value=httpx.Response(200, json={})
    )

    async with httpx.AsyncClient() as client:
        result = await engine_with_keys.analyze("https://malicious.com", parsed_url, client)

    vt = result["services"]["virustotal"]
    assert vt["status"] == "checked"
    assert vt["result"]["flagged"] is True
    assert vt["result"]["malicious"] == 5
    assert vt["result"]["suspicious"] == 2
    assert result["blacklisted"] is True


@pytest.mark.asyncio
@respx.mock
async def test_virustotal_rate_limited(engine_with_keys, parsed_url):
    """VirusTotal returns 429 — rate limited."""
    respx.get(url__regex=VT_URL_PATTERN.pattern).mock(
        return_value=httpx.Response(429)
    )
    respx.post(url__regex=r"https://safebrowsing\.googleapis\.com/.*").mock(
        return_value=httpx.Response(200, json={})
    )

    async with httpx.AsyncClient() as client:
        result = await engine_with_keys.analyze("https://example.com", parsed_url, client)

    vt = result["services"]["virustotal"]
    assert vt["status"] == "rate_limited"
    assert result["total_services_checked"] == 1  # Only GSB was checked


@pytest.mark.asyncio
@respx.mock
async def test_virustotal_not_found(engine_with_keys, parsed_url):
    """VirusTotal returns 404 — URL not in database."""
    respx.get(url__regex=VT_URL_PATTERN.pattern).mock(
        return_value=httpx.Response(404)
    )
    respx.post(url__regex=r"https://safebrowsing\.googleapis\.com/.*").mock(
        return_value=httpx.Response(200, json={})
    )

    async with httpx.AsyncClient() as client:
        result = await engine_with_keys.analyze("https://example.com", parsed_url, client)

    vt = result["services"]["virustotal"]
    assert vt["status"] == "checked"
    assert vt["result"]["flagged"] is False


@pytest.mark.asyncio
@respx.mock
async def test_google_safe_browsing_threat_found(engine_with_keys, parsed_url):
    """Google Safe Browsing finds a threat match."""
    respx.get(url__regex=VT_URL_PATTERN.pattern).mock(
        return_value=httpx.Response(404)
    )
    respx.post(url__regex=r"https://safebrowsing\.googleapis\.com/.*").mock(
        return_value=httpx.Response(
            200,
            json={
                "matches": [
                    {
                        "threatType": "SOCIAL_ENGINEERING",
                        "platformType": "ANY_PLATFORM",
                        "threat": {"url": "https://phishing.com"},
                    }
                ]
            },
        )
    )

    async with httpx.AsyncClient() as client:
        result = await engine_with_keys.analyze("https://phishing.com", parsed_url, client)

    gsb = result["services"]["google_safe_browsing"]
    assert gsb["status"] == "checked"
    assert gsb["result"]["flagged"] is True
    assert len(gsb["result"]["threats"]) == 1
    assert gsb["result"]["threats"][0]["type"] == "SOCIAL_ENGINEERING"
    assert result["blacklisted"] is True


@pytest.mark.asyncio
@respx.mock
async def test_google_safe_browsing_rate_limited(engine_with_keys, parsed_url):
    """Google Safe Browsing returns 429."""
    respx.get(url__regex=VT_URL_PATTERN.pattern).mock(
        return_value=httpx.Response(404)
    )
    respx.post(url__regex=r"https://safebrowsing\.googleapis\.com/.*").mock(
        return_value=httpx.Response(429)
    )

    async with httpx.AsyncClient() as client:
        result = await engine_with_keys.analyze("https://example.com", parsed_url, client)

    gsb = result["services"]["google_safe_browsing"]
    assert gsb["status"] == "rate_limited"


@pytest.mark.asyncio
async def test_api_keys_from_parsed_url(parsed_url):
    """API keys can be passed via parsed_url override."""
    engine = ReputationEngine(api_keys={})
    parsed_url_with_keys = {
        **parsed_url,
        "api_keys": {},  # Empty keys — still results in not_configured
    }

    async with httpx.AsyncClient() as client:
        result = await engine.analyze("https://example.com", parsed_url_with_keys, client)

    # All services should be not_configured since keys are empty
    assert result["total_services_checked"] == 0


@pytest.mark.asyncio
async def test_engine_attributes():
    """Engine has correct name and timeout."""
    engine = ReputationEngine()
    assert engine.name == "reputation"
    assert engine.timeout == 10.0


@pytest.mark.asyncio
@respx.mock
async def test_virustotal_server_error(engine_with_keys, parsed_url):
    """VirusTotal returns 500 — error status."""
    respx.get(url__regex=VT_URL_PATTERN.pattern).mock(
        return_value=httpx.Response(500)
    )
    respx.post(url__regex=r"https://safebrowsing\.googleapis\.com/.*").mock(
        return_value=httpx.Response(200, json={})
    )

    async with httpx.AsyncClient() as client:
        result = await engine_with_keys.analyze("https://example.com", parsed_url, client)

    vt = result["services"]["virustotal"]
    assert vt["status"] == "error"
    assert "HTTP 500" in vt["result"]["detail"]
