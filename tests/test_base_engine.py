import asyncio

import httpx
import pytest

from app.engines.base import BaseEngine


class SuccessEngine(BaseEngine):
    """Concrete engine that returns a successful result."""

    async def analyze(self, url: str, parsed_url: dict, client: httpx.AsyncClient) -> dict:
        return {"status": "ok", "data": url}


class TimeoutEngine(BaseEngine):
    """Concrete engine that sleeps longer than its timeout."""

    async def analyze(self, url: str, parsed_url: dict, client: httpx.AsyncClient) -> dict:
        await asyncio.sleep(10)
        return {"status": "ok"}


class ErrorEngine(BaseEngine):
    """Concrete engine that raises an exception."""

    async def analyze(self, url: str, parsed_url: dict, client: httpx.AsyncClient) -> dict:
        raise ValueError("something went wrong")


@pytest.mark.asyncio
async def test_base_engine_is_abstract():
    """BaseEngine cannot be instantiated directly."""
    with pytest.raises(TypeError):
        BaseEngine(name="test", timeout=1.0)


@pytest.mark.asyncio
async def test_successful_analyze():
    """safe_analyze returns the engine result on success."""
    engine = SuccessEngine(name="success_engine", timeout=5.0)
    result = await engine.safe_analyze("https://example.com", {}, None)
    assert result == {"status": "ok", "data": "https://example.com"}


@pytest.mark.asyncio
async def test_timeout_handling():
    """safe_analyze returns an error dict when the engine times out."""
    engine = TimeoutEngine(name="slow_engine", timeout=0.1)
    result = await engine.safe_analyze("https://example.com", {}, None)
    assert "error" in result
    assert "slow_engine timed out after 0.1s" in result["error"]


@pytest.mark.asyncio
async def test_exception_handling():
    """safe_analyze returns an error dict when the engine raises."""
    engine = ErrorEngine(name="broken_engine", timeout=5.0)
    result = await engine.safe_analyze("https://example.com", {}, None)
    assert "error" in result
    assert "broken_engine failed: something went wrong" in result["error"]


@pytest.mark.asyncio
async def test_name_and_timeout_attributes():
    """Engine stores name and timeout from constructor."""
    engine = SuccessEngine(name="my_engine", timeout=3.0)
    assert engine.name == "my_engine"
    assert engine.timeout == 3.0


@pytest.mark.asyncio
async def test_default_timeout():
    """Engine uses default timeout of 5.0 when not specified."""
    engine = SuccessEngine(name="default_engine")
    assert engine.timeout == 5.0
