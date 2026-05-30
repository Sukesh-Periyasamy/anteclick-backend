"""Tests for DnsIntelEngine."""

import pytest
from unittest.mock import AsyncMock, patch, MagicMock

import dns.resolver
import dns.asyncresolver
import dns.rdatatype
import dns.name

from app.engines.dns_intel import DnsIntelEngine


@pytest.fixture
def engine():
    return DnsIntelEngine()


@pytest.fixture
def parsed_url():
    return {
        "domain": "example",
        "subdomain": "",
        "suffix": "com",
        "registered_domain": "example.com",
    }


@pytest.fixture
def client():
    return AsyncMock()


class TestDnsIntelEngineInit:
    def test_name(self, engine):
        assert engine.name == "dns_intel"

    def test_timeout(self, engine):
        assert engine.timeout == 2.0


class TestDnsIntelEngineAnalyze:
    @pytest.mark.asyncio
    async def test_returns_all_record_keys(self, engine, parsed_url, client):
        """Verify the result always contains all expected keys."""
        with patch("app.engines.dns_intel.dns.asyncresolver.resolve", new_callable=AsyncMock) as mock_resolve:
            mock_resolve.side_effect = dns.resolver.NoAnswer()
            result = await engine.analyze("https://example.com", parsed_url, client)

        expected_keys = {"a_records", "aaaa_records", "mx_records", "txt_records", "ns_records", "cname_records"}
        assert set(result.keys()) == expected_keys

    @pytest.mark.asyncio
    async def test_all_values_are_lists(self, engine, parsed_url, client):
        """Verify all values in the result are lists."""
        with patch("app.engines.dns_intel.dns.asyncresolver.resolve", new_callable=AsyncMock) as mock_resolve:
            mock_resolve.side_effect = dns.resolver.NoAnswer()
            result = await engine.analyze("https://example.com", parsed_url, client)

        for key, value in result.items():
            assert isinstance(value, list), f"{key} should be a list"

    @pytest.mark.asyncio
    async def test_successful_a_record_resolution(self, engine, parsed_url, client):
        """Verify A records are extracted correctly."""
        mock_rdata = MagicMock()
        mock_rdata.to_text.return_value = "93.184.216.34"
        mock_answer = MagicMock()
        mock_answer.__iter__ = lambda self: iter([mock_rdata])

        with patch("app.engines.dns_intel.dns.asyncresolver.resolve", new_callable=AsyncMock) as mock_resolve:
            # Return answer for A, raise NoAnswer for others
            async def resolve_side_effect(domain, rdtype):
                if rdtype == "A":
                    return mock_answer
                raise dns.resolver.NoAnswer()

            mock_resolve.side_effect = resolve_side_effect
            result = await engine.analyze("https://example.com", parsed_url, client)

        assert result["a_records"] == ["93.184.216.34"]

    @pytest.mark.asyncio
    async def test_nxdomain_handled_gracefully(self, engine, parsed_url, client):
        """Verify NXDOMAIN returns empty lists without raising."""
        with patch("app.engines.dns_intel.dns.asyncresolver.resolve", new_callable=AsyncMock) as mock_resolve:
            mock_resolve.side_effect = dns.resolver.NXDOMAIN()
            result = await engine.analyze("https://nonexistent.example", parsed_url, client)

        for key, value in result.items():
            assert value == [], f"{key} should be empty for NXDOMAIN"

    @pytest.mark.asyncio
    async def test_no_answer_handled_gracefully(self, engine, parsed_url, client):
        """Verify NoAnswer returns empty lists without raising."""
        with patch("app.engines.dns_intel.dns.asyncresolver.resolve", new_callable=AsyncMock) as mock_resolve:
            mock_resolve.side_effect = dns.resolver.NoAnswer()
            result = await engine.analyze("https://example.com", parsed_url, client)

        for key, value in result.items():
            assert value == [], f"{key} should be empty for NoAnswer"

    @pytest.mark.asyncio
    async def test_multiple_records_returned(self, engine, parsed_url, client):
        """Verify multiple records for a single type are all captured."""
        mock_rdata1 = MagicMock()
        mock_rdata1.to_text.return_value = "10 mail1.example.com."
        mock_rdata2 = MagicMock()
        mock_rdata2.to_text.return_value = "20 mail2.example.com."
        mock_answer = MagicMock()
        mock_answer.__iter__ = lambda self: iter([mock_rdata1, mock_rdata2])

        with patch("app.engines.dns_intel.dns.asyncresolver.resolve", new_callable=AsyncMock) as mock_resolve:
            async def resolve_side_effect(domain, rdtype):
                if rdtype == "MX":
                    return mock_answer
                raise dns.resolver.NoAnswer()

            mock_resolve.side_effect = resolve_side_effect
            result = await engine.analyze("https://example.com", parsed_url, client)

        assert result["mx_records"] == ["10 mail1.example.com.", "20 mail2.example.com."]

    @pytest.mark.asyncio
    async def test_uses_registered_domain_from_parsed_url(self, engine, client):
        """Verify the engine queries the registered_domain, not the full URL."""
        parsed = {
            "domain": "sub",
            "subdomain": "www",
            "suffix": "co.uk",
            "registered_domain": "sub.co.uk",
        }

        with patch("app.engines.dns_intel.dns.asyncresolver.resolve", new_callable=AsyncMock) as mock_resolve:
            mock_resolve.side_effect = dns.resolver.NoAnswer()
            await engine.analyze("https://www.sub.co.uk/path", parsed, client)

        # All calls should use the registered_domain
        for call in mock_resolve.call_args_list:
            assert call[0][0] == "sub.co.uk"

    @pytest.mark.asyncio
    async def test_lifetime_timeout_handled_gracefully(self, engine, parsed_url, client):
        """Verify LifetimeTimeout returns empty lists without raising."""
        with patch("app.engines.dns_intel.dns.asyncresolver.resolve", new_callable=AsyncMock) as mock_resolve:
            mock_resolve.side_effect = dns.resolver.LifetimeTimeout()
            result = await engine.analyze("https://example.com", parsed_url, client)

        for key, value in result.items():
            assert value == [], f"{key} should be empty for LifetimeTimeout"

    @pytest.mark.asyncio
    async def test_safe_analyze_wraps_with_timeout(self, engine, parsed_url, client):
        """Verify safe_analyze catches timeout when analyze exceeds timeout."""
        import asyncio

        async def slow_analyze(url, parsed_url, client):
            await asyncio.sleep(10)  # Exceeds the 2s timeout
            return {}

        with patch.object(engine, "analyze", side_effect=slow_analyze):
            result = await engine.safe_analyze("https://example.com", parsed_url, client)

        assert "error" in result
        assert "timed out" in result["error"]
