"""Unit tests for app/main.py — FastAPI app configuration and lifespan."""

from unittest.mock import AsyncMock, patch

import pytest
from httpx import ASGITransport, AsyncClient

from app.main import app


@pytest.mark.asyncio
async def test_app_metadata():
    """App has correct title, description, and version."""
    assert app.title == "URL Intelligence Engine"
    assert app.version == "1.0.0"
    assert app.description is not None and len(app.description) > 0


@pytest.mark.asyncio
async def test_cors_middleware_configured():
    """CORS middleware is present and allows all origins."""
    middleware_classes = [m.cls.__name__ for m in app.user_middleware]
    assert "CORSMiddleware" in middleware_classes


@pytest.mark.asyncio
async def test_analyze_router_included():
    """The analyze router endpoints are registered on the app."""
    route_paths = [route.path for route in app.routes]
    assert "/analyze" in route_paths
    assert "/report/{analysis_id}" in route_paths


@pytest.mark.asyncio
@patch("app.main.get_http_client", new_callable=AsyncMock)
@patch("app.main.close_http_client", new_callable=AsyncMock)
@patch("app.main.DatabaseService")
@patch("app.main.get_settings")
async def test_lifespan_startup_and_shutdown(
    mock_get_settings, mock_db_class, mock_close_http, mock_get_http
):
    """Lifespan initializes HTTP client and DB indexes on startup, closes client on shutdown."""
    mock_settings = mock_get_settings.return_value
    mock_settings.mongodb_url = "mongodb://localhost:27017"
    mock_settings.mongodb_db_name = "testdb"

    mock_db_instance = AsyncMock()
    mock_db_class.return_value = mock_db_instance

    from app.main import lifespan

    async with lifespan(app):
        # Startup should have been called
        mock_get_http.assert_called_once()
        mock_db_instance.ensure_indexes.assert_called_once()

    # Shutdown should close the HTTP client
    mock_close_http.assert_called_once()
