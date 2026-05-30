"""Tests for the global HTTP client lifecycle."""

import pytest
import pytest_asyncio
import httpx

from app.services.http_client import get_http_client, close_http_client
import app.services.http_client as http_client_module


@pytest_asyncio.fixture(autouse=True)
async def cleanup_client():
    """Ensure client is closed after each test."""
    yield
    await close_http_client()


@pytest.mark.asyncio
async def test_get_http_client_creates_instance():
    """get_http_client should create a new AsyncClient on first call."""
    client = await get_http_client()
    assert client is not None
    assert isinstance(client, httpx.AsyncClient)


@pytest.mark.asyncio
async def test_get_http_client_returns_same_instance():
    """get_http_client should return the same instance on subsequent calls."""
    client1 = await get_http_client()
    client2 = await get_http_client()
    assert client1 is client2


@pytest.mark.asyncio
async def test_client_timeout_is_5_seconds():
    """Client should have a 5 second timeout."""
    client = await get_http_client()
    assert client.timeout == httpx.Timeout(5.0)


@pytest.mark.asyncio
async def test_client_follows_redirects():
    """Client should be configured to follow redirects."""
    client = await get_http_client()
    assert client.follow_redirects is True


@pytest.mark.asyncio
async def test_client_connection_limits():
    """Client should have max_keepalive=20 and max_connections=50."""
    client = await get_http_client()
    pool = client._transport._pool
    assert pool._max_keepalive_connections == 20
    assert pool._max_connections == 50


@pytest.mark.asyncio
async def test_close_http_client_closes_and_resets():
    """close_http_client should close the client and set global to None."""
    await get_http_client()
    assert http_client_module.http_client is not None

    await close_http_client()
    assert http_client_module.http_client is None


@pytest.mark.asyncio
async def test_close_http_client_when_none():
    """close_http_client should be safe to call when client is None."""
    http_client_module.http_client = None
    await close_http_client()  # Should not raise
    assert http_client_module.http_client is None


@pytest.mark.asyncio
async def test_get_http_client_after_close_creates_new():
    """After closing, get_http_client should create a fresh instance."""
    client1 = await get_http_client()
    await close_http_client()
    client2 = await get_http_client()
    assert client2 is not None
    assert client1 is not client2
