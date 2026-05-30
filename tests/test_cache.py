"""Unit tests for CacheService."""

import json
from unittest.mock import AsyncMock, patch

import pytest
import pytest_asyncio

from app.services.cache import CacheService
from app.utils.url_normalizer import url_to_cache_key


@pytest_asyncio.fixture
async def cache_service():
    """Create a CacheService with a mocked Redis client."""
    with patch("app.services.cache.redis") as mock_redis:
        mock_client = AsyncMock()
        mock_redis.from_url.return_value = mock_client
        service = CacheService("redis://localhost:6379", ttl=1800)
        service.client = mock_client
        yield service


@pytest.mark.asyncio
async def test_get_returns_none_on_cache_miss(cache_service):
    """get() returns None when the key is not in Redis."""
    cache_service.client.get.return_value = None

    result = await cache_service.get("https://example.com")

    expected_key = f"scan:{url_to_cache_key('https://example.com')}"
    cache_service.client.get.assert_called_once_with(expected_key)
    assert result is None


@pytest.mark.asyncio
async def test_get_returns_cached_report_with_cached_true(cache_service):
    """get() returns the report with cached=True on a cache hit."""
    report = {"url": "https://example.com", "risk_score": 25, "status": "complete"}
    cache_service.client.get.return_value = json.dumps(report).encode()

    result = await cache_service.get("https://example.com")

    assert result is not None
    assert result["cached"] is True
    assert result["url"] == "https://example.com"
    assert result["risk_score"] == 25


@pytest.mark.asyncio
async def test_set_stores_report_with_ttl(cache_service):
    """set() stores the report JSON with the configured TTL."""
    report = {"url": "https://example.com", "risk_score": 42, "status": "partial"}

    await cache_service.set("https://example.com", report)

    expected_key = f"scan:{url_to_cache_key('https://example.com')}"
    cache_service.client.setex.assert_called_once_with(
        expected_key,
        1800,
        json.dumps(report, default=str),
    )


@pytest.mark.asyncio
async def test_set_uses_default_str_for_non_serializable(cache_service):
    """set() uses default=str to handle non-JSON-serializable values."""
    from datetime import datetime

    report = {"url": "https://example.com", "created_at": datetime(2024, 1, 1)}

    await cache_service.set("https://example.com", report)

    # Should not raise - datetime is serialized via default=str
    cache_service.client.setex.assert_called_once()
    call_args = cache_service.client.setex.call_args
    stored_json = call_args[0][2]
    parsed = json.loads(stored_json)
    assert "2024-01-01" in parsed["created_at"]


@pytest.mark.asyncio
async def test_get_uses_scan_prefix_with_sha256_key(cache_service):
    """get() constructs key as scan:{sha256_of_normalized_url}."""
    cache_service.client.get.return_value = None

    await cache_service.get("https://Google.COM/")

    expected_key = f"scan:{url_to_cache_key('https://Google.COM/')}"
    cache_service.client.get.assert_called_once_with(expected_key)


@pytest.mark.asyncio
async def test_equivalent_urls_use_same_cache_key(cache_service):
    """Semantically equivalent URLs produce the same cache key."""
    cache_service.client.get.return_value = None

    await cache_service.get("https://example.com/")
    await cache_service.get("https://EXAMPLE.COM")

    # Both should use the same key since they normalize to the same URL
    calls = cache_service.client.get.call_args_list
    key1 = calls[0][0][0]
    key2 = calls[1][0][0]
    assert key1 == key2


@pytest.mark.asyncio
async def test_custom_ttl_is_used(cache_service):
    """CacheService uses the TTL provided at construction."""
    assert cache_service.ttl == 1800


@pytest.mark.asyncio
async def test_close_calls_aclose(cache_service):
    """close() calls aclose on the Redis client."""
    await cache_service.close()
    cache_service.client.aclose.assert_called_once()
