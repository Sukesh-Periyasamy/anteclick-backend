"""Tests for the DatabaseService class."""

import pytest
import pytest_asyncio
from unittest.mock import AsyncMock, MagicMock, patch
from datetime import datetime, timezone

from app.services.database import DatabaseService


@pytest.fixture
def mock_collection():
    """Create a mock MongoDB collection."""
    collection = MagicMock()
    collection.create_index = AsyncMock()
    collection.insert_one = AsyncMock()
    collection.find_one = AsyncMock()
    collection.update_one = AsyncMock()
    return collection


@pytest.fixture
def db_service(mock_collection):
    """Create a DatabaseService with mocked internals."""
    with patch("app.services.database.AsyncIOMotorClient") as mock_client_cls:
        mock_db = MagicMock()
        mock_db.__getitem__ = MagicMock(return_value=mock_collection)
        mock_client_instance = MagicMock()
        mock_client_instance.__getitem__ = MagicMock(return_value=mock_db)
        mock_client_cls.return_value = mock_client_instance

        service = DatabaseService("mongodb://localhost:27017", "testdb")
        # Override reports to use our mock directly
        service.reports = mock_collection
        return service


@pytest.mark.asyncio
async def test_ensure_indexes_creates_all_indexes(db_service, mock_collection):
    """ensure_indexes should create 4 indexes: analysis_id (unique), url, url_hash, created_at."""
    await db_service.ensure_indexes()

    assert mock_collection.create_index.call_count == 4
    calls = mock_collection.create_index.call_args_list
    assert calls[0].args == ("analysis_id",)
    assert calls[0].kwargs == {"unique": True}
    assert calls[1].args == ("url",)
    assert calls[2].args == ("url_hash",)
    assert calls[3].args == ("created_at",)


@pytest.mark.asyncio
async def test_create_report_inserts_document(db_service, mock_collection):
    """create_report should insert a document with all required fields."""
    result = await db_service.create_report("test-id-123", "https://example.com")

    mock_collection.insert_one.assert_called_once()
    assert result["analysis_id"] == "test-id-123"
    assert result["url"] == "https://example.com"
    assert result["status"] == "processing"


@pytest.mark.asyncio
async def test_create_report_has_all_fields(db_service, mock_collection):
    """create_report should include all engine fields, error tracking, and future reserved fields."""
    result = await db_service.create_report("test-id", "https://example.com")

    # Core fields
    assert "analysis_id" in result
    assert "url" in result
    assert "normalized_url" in result
    assert "url_hash" in result
    assert "status" in result
    assert "risk_score" in result
    assert "risk_level" in result
    assert "scan_time_ms" in result
    assert "cached" in result
    assert "created_at" in result

    # Stage 1 engine fields
    for field in ["whois", "dns", "ssl", "ip", "geo", "security", "content", "redirects", "domain_similarity"]:
        assert field in result, f"Missing Stage 1 field: {field}"
        assert result[field] is None

    # Stage 2 engine fields
    assert "reputation" in result
    assert "ai_summary" in result

    # Error tracking
    assert "errors" in result
    assert result["errors"] == {}

    # Future reserved fields
    assert "brand_impersonation" in result
    assert "banking_risk" in result
    assert "screenshot_url" in result
    assert "historical_changes" in result
    assert "watchlist_enabled" in result
    assert result["watchlist_enabled"] is False


@pytest.mark.asyncio
async def test_create_report_normalizes_url(db_service, mock_collection):
    """create_report should store normalized_url and url_hash from url_normalizer."""
    result = await db_service.create_report("test-id", "https://EXAMPLE.COM/")

    # normalized_url should be lowercased and trailing slash stripped
    assert result["normalized_url"] == "https://example.com/"
    # url_hash should be a SHA256 hex string (64 chars)
    assert len(result["url_hash"]) == 64


@pytest.mark.asyncio
async def test_create_report_sets_created_at(db_service, mock_collection):
    """create_report should set created_at to current UTC time."""
    before = datetime.now(timezone.utc)
    result = await db_service.create_report("test-id", "https://example.com")
    after = datetime.now(timezone.utc)

    assert before <= result["created_at"] <= after


@pytest.mark.asyncio
async def test_create_report_defaults(db_service, mock_collection):
    """create_report should set correct defaults for status, cached, risk fields."""
    result = await db_service.create_report("test-id", "https://example.com")

    assert result["status"] == "processing"
    assert result["cached"] is False
    assert result["risk_score"] is None
    assert result["risk_level"] is None
    assert result["scan_time_ms"] is None


@pytest.mark.asyncio
async def test_get_report_queries_by_analysis_id(db_service, mock_collection):
    """get_report should query MongoDB with the analysis_id filter."""
    mock_collection.find_one.return_value = {"analysis_id": "abc", "url": "https://example.com"}

    result = await db_service.get_report("abc")

    mock_collection.find_one.assert_called_once_with({"analysis_id": "abc"})
    assert result["analysis_id"] == "abc"


@pytest.mark.asyncio
async def test_get_report_returns_none_when_not_found(db_service, mock_collection):
    """get_report should return None when no document matches."""
    mock_collection.find_one.return_value = None

    result = await db_service.get_report("nonexistent")

    assert result is None


@pytest.mark.asyncio
async def test_update_report_uses_set_operator(db_service, mock_collection):
    """update_report should use $set to update the document."""
    update_data = {"status": "complete", "risk_score": 45}

    await db_service.update_report("test-id", update_data)

    mock_collection.update_one.assert_called_once_with(
        {"analysis_id": "test-id"},
        {"$set": {"status": "complete", "risk_score": 45}},
    )


@pytest.mark.asyncio
async def test_update_report_with_engine_results(db_service, mock_collection):
    """update_report should handle engine result dicts in the update."""
    update_data = {
        "whois": {"registrar": "GoDaddy", "domain_age_days": 365},
        "dns": {"a_records": ["1.2.3.4"]},
        "status": "partial",
    }

    await db_service.update_report("test-id", update_data)

    mock_collection.update_one.assert_called_once_with(
        {"analysis_id": "test-id"},
        {"$set": update_data},
    )
