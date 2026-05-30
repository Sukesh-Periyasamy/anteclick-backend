"""Tests for the GeoLocationEngine."""

from unittest.mock import patch, AsyncMock, MagicMock

import httpx
import pytest

from app.engines.geo_location import GeoLocationEngine


@pytest.fixture
def engine():
    return GeoLocationEngine()


@pytest.fixture
def mock_client():
    return AsyncMock(spec=httpx.AsyncClient)


@pytest.fixture
def parsed_url():
    return {"domain": "example", "registered_domain": "example.com", "suffix": "com"}


class TestGeoLocationEngineInit:
    def test_name(self, engine):
        assert engine.name == "geo_location"

    def test_timeout(self, engine):
        assert engine.timeout == 2.0


class TestGeoLocationEngineAnalyze:
    @pytest.mark.asyncio
    @patch("app.engines.geo_location.asyncio.to_thread")
    async def test_successful_geolocation(
        self, mock_to_thread, engine, mock_client, parsed_url
    ):
        mock_to_thread.return_value = "93.184.216.34"

        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.raise_for_status = MagicMock()
        mock_response.json.return_value = {
            "country": "United States",
            "regionName": "California",
            "city": "Los Angeles",
            "isp": "Cloudflare Inc",
            "hosting": True,
        }
        mock_client.get = AsyncMock(return_value=mock_response)

        result = await engine.analyze("https://example.com", parsed_url, mock_client)

        assert result["country"] == "United States"
        assert result["state"] == "California"
        assert result["city"] == "Los Angeles"
        assert result["datacenter"] == "Cloudflare Inc"
        assert result["ip"] == "93.184.216.34"
        assert result["hosting"] is True

    @pytest.mark.asyncio
    @patch("app.engines.geo_location.asyncio.to_thread")
    async def test_non_datacenter_hosting(
        self, mock_to_thread, engine, mock_client, parsed_url
    ):
        mock_to_thread.return_value = "192.168.1.1"

        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.raise_for_status = MagicMock()
        mock_response.json.return_value = {
            "country": "Germany",
            "regionName": "Bavaria",
            "city": "Munich",
            "isp": "Deutsche Telekom",
            "hosting": False,
        }
        mock_client.get = AsyncMock(return_value=mock_response)

        result = await engine.analyze("https://example.com", parsed_url, mock_client)

        assert result["country"] == "Germany"
        assert result["state"] == "Bavaria"
        assert result["city"] == "Munich"
        assert result["datacenter"] is None
        assert result["hosting"] is False

    @pytest.mark.asyncio
    @patch("app.engines.geo_location.asyncio.to_thread")
    async def test_dns_resolution_failure(
        self, mock_to_thread, engine, mock_client, parsed_url
    ):
        import socket

        mock_to_thread.side_effect = socket.gaierror("Name resolution failed")

        result = await engine.analyze("https://example.com", parsed_url, mock_client)

        assert result["country"] is None
        assert result["state"] is None
        assert result["city"] is None
        assert result["datacenter"] is None
        assert result["hosting"] is False
        assert result["ip"] is None
        assert "error" in result

    @pytest.mark.asyncio
    @patch("app.engines.geo_location.asyncio.to_thread")
    async def test_api_request_failure(
        self, mock_to_thread, engine, mock_client, parsed_url
    ):
        mock_to_thread.return_value = "93.184.216.34"

        mock_client.get = AsyncMock(
            side_effect=httpx.RequestError("Connection failed")
        )

        result = await engine.analyze("https://example.com", parsed_url, mock_client)

        assert result["country"] is None
        assert result["state"] is None
        assert result["city"] is None
        assert result["datacenter"] is None
        assert result["hosting"] is False
        assert result["ip"] == "93.184.216.34"
        assert "error" in result

    @pytest.mark.asyncio
    @patch("app.engines.geo_location.asyncio.to_thread")
    async def test_api_http_error(
        self, mock_to_thread, engine, mock_client, parsed_url
    ):
        mock_to_thread.return_value = "93.184.216.34"

        mock_response = MagicMock()
        mock_response.raise_for_status.side_effect = httpx.HTTPStatusError(
            "429 Too Many Requests",
            request=MagicMock(),
            response=MagicMock(),
        )
        mock_client.get = AsyncMock(return_value=mock_response)

        result = await engine.analyze("https://example.com", parsed_url, mock_client)

        assert result["country"] is None
        assert result["ip"] == "93.184.216.34"
        assert "error" in result

    @pytest.mark.asyncio
    @patch("app.engines.geo_location.asyncio.to_thread")
    async def test_uses_registered_domain_for_resolution(
        self, mock_to_thread, engine, mock_client
    ):
        mock_to_thread.return_value = "1.2.3.4"

        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.raise_for_status = MagicMock()
        mock_response.json.return_value = {
            "country": "US",
            "regionName": "NY",
            "city": "NYC",
            "isp": "AWS",
            "hosting": True,
        }
        mock_client.get = AsyncMock(return_value=mock_response)

        parsed = {"domain": "sub", "registered_domain": "example.org", "suffix": "org"}
        await engine.analyze("https://sub.example.org", parsed, mock_client)

        import socket
        mock_to_thread.assert_called_once_with(socket.gethostbyname, "example.org")

    @pytest.mark.asyncio
    @patch("app.engines.geo_location.asyncio.to_thread")
    async def test_falls_back_to_domain_key(
        self, mock_to_thread, engine, mock_client
    ):
        mock_to_thread.return_value = "1.2.3.4"

        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.raise_for_status = MagicMock()
        mock_response.json.return_value = {
            "country": "UK",
            "regionName": "England",
            "city": "London",
            "isp": "BT",
            "hosting": False,
        }
        mock_client.get = AsyncMock(return_value=mock_response)

        parsed = {"domain": "example.com"}
        await engine.analyze("https://example.com", parsed, mock_client)

        import socket
        mock_to_thread.assert_called_once_with(socket.gethostbyname, "example.com")

    @pytest.mark.asyncio
    @patch("app.engines.geo_location.asyncio.to_thread")
    async def test_api_url_includes_correct_fields(
        self, mock_to_thread, engine, mock_client, parsed_url
    ):
        mock_to_thread.return_value = "10.0.0.1"

        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.raise_for_status = MagicMock()
        mock_response.json.return_value = {
            "country": "US",
            "regionName": "Texas",
            "city": "Dallas",
            "isp": "DigitalOcean",
            "hosting": True,
        }
        mock_client.get = AsyncMock(return_value=mock_response)

        await engine.analyze("https://example.com", parsed_url, mock_client)

        # Verify the API was called with the correct fields parameter
        call_args = mock_client.get.call_args
        api_url = call_args[0][0]
        assert "ip-api.com/json/10.0.0.1" in api_url
        assert "fields=country,regionName,city,isp,hosting" in api_url
