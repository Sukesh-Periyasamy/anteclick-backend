"""Tests for the IpIntelEngine."""

import asyncio
import socket
from unittest.mock import AsyncMock, patch, MagicMock

import httpx
import pytest

from app.engines.ip_intel import IpIntelEngine


@pytest.fixture
def engine():
    return IpIntelEngine()


@pytest.fixture
def parsed_url():
    return {"domain": "example", "registered_domain": "example.com", "suffix": "com"}


class TestIpIntelEngineInit:
    def test_name(self, engine):
        assert engine.name == "ip_intel"

    def test_timeout(self, engine):
        assert engine.timeout == 2.0


class TestIpIntelEngineAnalyze:
    @pytest.mark.asyncio
    async def test_successful_analysis(self, engine, parsed_url):
        """Full success path: DNS resolves and ip-api returns data."""
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            "status": "success",
            "as": "AS15169 Google LLC",
            "isp": "Google LLC",
            "org": "Google LLC",
        }

        mock_client = AsyncMock(spec=httpx.AsyncClient)
        mock_client.get = AsyncMock(return_value=mock_response)

        async def mock_to_thread(func, *args):
            if func == socket.gethostbyname:
                return "142.250.80.46"
            elif func == socket.gethostbyaddr:
                return ("lax17s55-in-f14.1e100.net", [], ["142.250.80.46"])
            return None

        with patch("app.engines.ip_intel.asyncio.to_thread", side_effect=mock_to_thread):
            result = await engine.analyze("https://example.com", parsed_url, mock_client)

        assert result["ip"] == "142.250.80.46"
        assert result["asn"] == "AS15169 Google LLC"
        assert result["isp"] == "Google LLC"
        assert result["organization"] == "Google LLC"
        assert result["reverse_dns"] == "lax17s55-in-f14.1e100.net"

    @pytest.mark.asyncio
    async def test_ip_api_failure_still_returns_ip(self, engine, parsed_url):
        """If ip-api.com fails, we still return the resolved IP."""
        mock_client = AsyncMock(spec=httpx.AsyncClient)
        mock_client.get = AsyncMock(side_effect=httpx.HTTPError("Connection failed"))

        async def mock_to_thread(func, *args):
            if func == socket.gethostbyname:
                return "93.184.216.34"
            elif func == socket.gethostbyaddr:
                return ("example.com", [], ["93.184.216.34"])
            return None

        with patch("app.engines.ip_intel.asyncio.to_thread", side_effect=mock_to_thread):
            result = await engine.analyze("https://example.com", parsed_url, mock_client)

        assert result["ip"] == "93.184.216.34"
        assert result["asn"] is None
        assert result["isp"] is None
        assert result["organization"] is None
        assert result["reverse_dns"] == "example.com"

    @pytest.mark.asyncio
    async def test_ip_api_non_200_status(self, engine, parsed_url):
        """If ip-api.com returns non-200, fields are None."""
        mock_response = MagicMock()
        mock_response.status_code = 429

        mock_client = AsyncMock(spec=httpx.AsyncClient)
        mock_client.get = AsyncMock(return_value=mock_response)

        async def mock_to_thread(func, *args):
            if func == socket.gethostbyname:
                return "93.184.216.34"
            elif func == socket.gethostbyaddr:
                return ("example.com", [], ["93.184.216.34"])
            return None

        with patch("app.engines.ip_intel.asyncio.to_thread", side_effect=mock_to_thread):
            result = await engine.analyze("https://example.com", parsed_url, mock_client)

        assert result["ip"] == "93.184.216.34"
        assert result["asn"] is None
        assert result["isp"] is None
        assert result["organization"] is None

    @pytest.mark.asyncio
    async def test_ip_api_fail_status_in_response(self, engine, parsed_url):
        """If ip-api.com returns status='fail' in JSON, fields are None."""
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            "status": "fail",
            "message": "reserved range",
        }

        mock_client = AsyncMock(spec=httpx.AsyncClient)
        mock_client.get = AsyncMock(return_value=mock_response)

        async def mock_to_thread(func, *args):
            if func == socket.gethostbyname:
                return "192.168.1.1"
            elif func == socket.gethostbyaddr:
                raise socket.herror("Host not found")
            return None

        with patch("app.engines.ip_intel.asyncio.to_thread", side_effect=mock_to_thread):
            result = await engine.analyze("https://example.com", parsed_url, mock_client)

        assert result["ip"] == "192.168.1.1"
        assert result["asn"] is None
        assert result["isp"] is None
        assert result["organization"] is None
        assert result["reverse_dns"] is None

    @pytest.mark.asyncio
    async def test_dns_resolution_failure_propagates(self, engine, parsed_url):
        """If DNS resolution fails, the exception propagates (handled by safe_analyze)."""
        mock_client = AsyncMock(spec=httpx.AsyncClient)

        async def mock_to_thread(func, *args):
            if func == socket.gethostbyname:
                raise socket.gaierror("Name or service not known")
            return None

        with patch(
            "app.engines.ip_intel.asyncio.to_thread",
            side_effect=mock_to_thread,
        ):
            with pytest.raises(socket.gaierror):
                await engine.analyze("https://nonexistent.invalid", parsed_url, mock_client)

    @pytest.mark.asyncio
    async def test_safe_analyze_handles_dns_failure(self, engine, parsed_url):
        """safe_analyze wraps DNS failure into an error dict."""
        mock_client = AsyncMock(spec=httpx.AsyncClient)

        async def mock_to_thread(func, *args):
            if func == socket.gethostbyname:
                raise socket.gaierror("Name or service not known")
            return None

        with patch(
            "app.engines.ip_intel.asyncio.to_thread",
            side_effect=mock_to_thread,
        ):
            result = await engine.safe_analyze("https://nonexistent.invalid", parsed_url, mock_client)

        assert "error" in result
        assert "ip_intel failed" in result["error"]

    @pytest.mark.asyncio
    async def test_uses_registered_domain_for_resolution(self, engine):
        """Engine uses registered_domain from parsed_url for DNS resolution."""
        parsed = {"domain": "sub", "registered_domain": "example.org", "suffix": "org"}

        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {"status": "success", "as": "AS1234", "isp": "ISP", "org": "Org"}

        mock_client = AsyncMock(spec=httpx.AsyncClient)
        mock_client.get = AsyncMock(return_value=mock_response)

        calls = []

        async def mock_to_thread(func, *args):
            calls.append((func, args))
            if func == socket.gethostbyname:
                return "1.2.3.4"
            elif func == socket.gethostbyaddr:
                return ("example.org", [], ["1.2.3.4"])
            return None

        with patch("app.engines.ip_intel.asyncio.to_thread", side_effect=mock_to_thread):
            await engine.analyze("https://sub.example.org", parsed, mock_client)

        # First call should be gethostbyname with registered_domain
        assert calls[0] == (socket.gethostbyname, ("example.org",))

    @pytest.mark.asyncio
    async def test_falls_back_to_domain_key(self, engine):
        """If registered_domain is empty, falls back to domain key."""
        parsed = {"domain": "localhost", "registered_domain": "", "suffix": ""}

        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {"status": "success", "as": "AS1", "isp": "Local", "org": "Local"}

        mock_client = AsyncMock(spec=httpx.AsyncClient)
        mock_client.get = AsyncMock(return_value=mock_response)

        calls = []

        async def mock_to_thread(func, *args):
            calls.append((func, args))
            if func == socket.gethostbyname:
                return "127.0.0.1"
            elif func == socket.gethostbyaddr:
                return ("localhost", [], ["127.0.0.1"])
            return None

        with patch("app.engines.ip_intel.asyncio.to_thread", side_effect=mock_to_thread):
            await engine.analyze("http://localhost", parsed, mock_client)

        # First call should be gethostbyname with "localhost" (fallback)
        assert calls[0] == (socket.gethostbyname, ("localhost",))

    @pytest.mark.asyncio
    async def test_timeout_via_safe_analyze(self, engine, parsed_url):
        """safe_analyze returns timeout error if engine exceeds 2s."""
        mock_client = AsyncMock(spec=httpx.AsyncClient)

        async def slow_resolve(*args, **kwargs):
            await asyncio.sleep(5)
            return "1.2.3.4"

        with patch("app.engines.ip_intel.asyncio.to_thread", side_effect=slow_resolve):
            result = await engine.safe_analyze("https://example.com", parsed_url, mock_client)

        assert "error" in result
        assert "timed out" in result["error"]

    @pytest.mark.asyncio
    async def test_reverse_dns_failure_returns_none(self, engine, parsed_url):
        """If reverse DNS lookup fails, reverse_dns is None."""
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            "status": "success",
            "as": "AS15169 Google LLC",
            "isp": "Google LLC",
            "org": "Google LLC",
        }

        mock_client = AsyncMock(spec=httpx.AsyncClient)
        mock_client.get = AsyncMock(return_value=mock_response)

        async def mock_to_thread(func, *args):
            if func == socket.gethostbyname:
                return "142.250.80.46"
            elif func == socket.gethostbyaddr:
                raise socket.herror("Host not found")
            return None

        with patch("app.engines.ip_intel.asyncio.to_thread", side_effect=mock_to_thread):
            result = await engine.analyze("https://example.com", parsed_url, mock_client)

        assert result["ip"] == "142.250.80.46"
        assert result["reverse_dns"] is None
        assert result["asn"] == "AS15169 Google LLC"

    @pytest.mark.asyncio
    async def test_reverse_dns_success(self, engine, parsed_url):
        """Reverse DNS returns hostname when lookup succeeds."""
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            "status": "success",
            "as": "AS15169 Google LLC",
            "isp": "Google LLC",
            "org": "Google LLC",
        }

        mock_client = AsyncMock(spec=httpx.AsyncClient)
        mock_client.get = AsyncMock(return_value=mock_response)

        async def mock_to_thread(func, *args):
            if func == socket.gethostbyname:
                return "142.250.80.46"
            elif func == socket.gethostbyaddr:
                return ("lax17s55-in-f14.1e100.net", [], ["142.250.80.46"])
            return None

        with patch("app.engines.ip_intel.asyncio.to_thread", side_effect=mock_to_thread):
            result = await engine.analyze("https://example.com", parsed_url, mock_client)

        assert result["reverse_dns"] == "lax17s55-in-f14.1e100.net"
