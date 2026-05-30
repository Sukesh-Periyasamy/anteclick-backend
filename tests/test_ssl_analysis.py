import socket

import pytest
from unittest.mock import patch, MagicMock
from datetime import datetime, timezone, timedelta

from app.engines.ssl_analysis import SslAnalysisEngine


@pytest.fixture
def engine():
    return SslAnalysisEngine()


@pytest.fixture
def parsed_url():
    return {
        "domain": "example",
        "suffix": "com",
        "subdomain": "",
        "registered_domain": "example.com",
    }


@pytest.fixture
def parsed_url_with_subdomain():
    return {
        "domain": "example",
        "suffix": "com",
        "subdomain": "www",
        "registered_domain": "example.com",
    }


@pytest.fixture
def mock_cert():
    """A mock certificate dict as returned by ssl.SSLSocket.getpeercert()."""
    return {
        "issuer": (
            (("commonName", "Let's Encrypt Authority X3"),),
            (("organizationName", "Let's Encrypt"),),
        ),
        "subject": ((("commonName", "example.com"),),),
        "notBefore": "Jan  1 00:00:00 2024 GMT",
        "notAfter": "Dec 31 23:59:59 2025 GMT",
        "serialNumber": "ABC123DEF456",
        "version": 3,
        "subjectAltName": (("DNS", "example.com"), ("DNS", "www.example.com")),
    }


class TestSslAnalysisEngineInit:
    def test_name(self, engine):
        assert engine.name == "ssl_analysis"

    def test_timeout(self, engine):
        assert engine.timeout == 2.0


class TestSslAnalysisEngineAnalyze:
    @pytest.mark.asyncio
    async def test_successful_ssl_analysis(self, engine, parsed_url, mock_cert):
        mock_socket = MagicMock()
        mock_socket.getpeercert.return_value = mock_cert
        mock_socket.cipher.return_value = ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)
        mock_socket.version.return_value = "TLSv1.3"

        with patch("app.engines.ssl_analysis.ssl.create_default_context") as mock_ctx, \
             patch("app.engines.ssl_analysis.socket.socket") as mock_sock:
            mock_context = MagicMock()
            mock_ctx.return_value = mock_context
            mock_context.wrap_socket.return_value = mock_socket

            client = MagicMock()
            result = await engine.analyze("https://example.com", parsed_url, client)

        assert result["has_ssl"] is True
        assert result["issuer"] == "Let's Encrypt Authority X3"
        assert result["issuer_org"] == "Let's Encrypt"
        assert result["subject"] == "example.com"
        assert result["serial_number"] == "ABC123DEF456"
        assert result["version"] == 3
        assert result["days_remaining"] is not None
        assert result["san"] == ["example.com", "www.example.com"]
        assert result["protocol_version"] == "TLSv1.3"
        assert result["cipher"] == "TLS_AES_256_GCM_SHA384"

    @pytest.mark.asyncio
    async def test_ssl_connection_failure(self, engine, parsed_url):
        with patch("app.engines.ssl_analysis.ssl.create_default_context") as mock_ctx, \
             patch("app.engines.ssl_analysis.socket.socket") as mock_sock:
            mock_context = MagicMock()
            mock_ctx.return_value = mock_context
            mock_wrapped = MagicMock()
            mock_context.wrap_socket.return_value = mock_wrapped
            mock_wrapped.connect.side_effect = ConnectionRefusedError("Connection refused")

            client = MagicMock()
            result = await engine.analyze("https://example.com", parsed_url, client)

        assert result["has_ssl"] is False
        assert "error" in result
        assert "risk_signals" in result
        assert "no_ssl" in result["risk_signals"]

    @pytest.mark.asyncio
    async def test_ssl_timeout_failure(self, engine, parsed_url):
        with patch("app.engines.ssl_analysis.ssl.create_default_context") as mock_ctx, \
             patch("app.engines.ssl_analysis.socket.socket") as mock_sock:
            mock_context = MagicMock()
            mock_ctx.return_value = mock_context
            mock_wrapped = MagicMock()
            mock_context.wrap_socket.return_value = mock_wrapped
            mock_wrapped.connect.side_effect = socket.timeout("timed out")

            client = MagicMock()
            result = await engine.analyze("https://example.com", parsed_url, client)

        assert result["has_ssl"] is False
        assert "error" in result

    @pytest.mark.asyncio
    async def test_no_certificate_returned(self, engine, parsed_url):
        mock_socket = MagicMock()
        mock_socket.getpeercert.return_value = None
        mock_socket.cipher.return_value = None
        mock_socket.version.return_value = None

        with patch("app.engines.ssl_analysis.ssl.create_default_context") as mock_ctx, \
             patch("app.engines.ssl_analysis.socket.socket") as mock_sock:
            mock_context = MagicMock()
            mock_ctx.return_value = mock_context
            mock_context.wrap_socket.return_value = mock_socket

            client = MagicMock()
            result = await engine.analyze("https://example.com", parsed_url, client)

        assert result["has_ssl"] is False
        assert "error" in result
        assert "risk_signals" in result
        assert "no_ssl" in result["risk_signals"]

    @pytest.mark.asyncio
    async def test_empty_hostname(self, engine):
        parsed_url = {"domain": "", "suffix": "", "subdomain": "", "registered_domain": ""}
        client = MagicMock()
        result = await engine.analyze("https://", parsed_url, client)

        assert result["has_ssl"] is False
        assert "error" in result

    @pytest.mark.asyncio
    async def test_subdomain_handling(self, engine, parsed_url_with_subdomain, mock_cert):
        mock_socket = MagicMock()
        mock_socket.getpeercert.return_value = mock_cert
        mock_socket.cipher.return_value = ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)
        mock_socket.version.return_value = "TLSv1.3"

        with patch("app.engines.ssl_analysis.ssl.create_default_context") as mock_ctx, \
             patch("app.engines.ssl_analysis.socket.socket") as mock_sock:
            mock_context = MagicMock()
            mock_ctx.return_value = mock_context
            mock_context.wrap_socket.return_value = mock_socket

            client = MagicMock()
            result = await engine.analyze(
                "https://www.example.com", parsed_url_with_subdomain, client
            )

        assert result["has_ssl"] is True
        # Verify the socket was wrapped with the correct hostname
        mock_context.wrap_socket.assert_called_once()
        call_kwargs = mock_context.wrap_socket.call_args
        assert call_kwargs[1]["server_hostname"] == "www.example.com"

    @pytest.mark.asyncio
    async def test_fallback_to_registered_domain(self, engine):
        """When domain/suffix are empty, fall back to registered_domain."""
        parsed_url = {
            "domain": "",
            "suffix": "",
            "subdomain": "",
            "registered_domain": "fallback.org",
        }
        mock_socket = MagicMock()
        mock_socket.getpeercert.return_value = {
            "issuer": ((("commonName", "CA"),),),
            "subject": ((("commonName", "fallback.org"),),),
            "notBefore": "Jan  1 00:00:00 2024 GMT",
            "notAfter": "Dec 31 23:59:59 2025 GMT",
            "serialNumber": "111",
            "version": 3,
            "subjectAltName": (),
        }
        mock_socket.cipher.return_value = ("TLS_AES_128_GCM_SHA256", "TLSv1.3", 128)
        mock_socket.version.return_value = "TLSv1.3"

        with patch("app.engines.ssl_analysis.ssl.create_default_context") as mock_ctx, \
             patch("app.engines.ssl_analysis.socket.socket") as mock_sock:
            mock_context = MagicMock()
            mock_ctx.return_value = mock_context
            mock_context.wrap_socket.return_value = mock_socket

            client = MagicMock()
            result = await engine.analyze("https://fallback.org", parsed_url, client)

        assert result["has_ssl"] is True
        call_kwargs = mock_context.wrap_socket.call_args
        assert call_kwargs[1]["server_hostname"] == "fallback.org"


class TestSslAnalysisEngineHelpers:
    def test_extract_field_cn_from_issuer(self, engine):
        issuer = (
            (("commonName", "Test CA"),),
            (("organizationName", "Test Org"),),
        )
        assert engine._extract_field(issuer, "commonName") == "Test CA"

    def test_extract_field_org_from_issuer(self, engine):
        issuer = (
            (("commonName", "Test CA"),),
            (("organizationName", "Test Org"),),
        )
        assert engine._extract_field(issuer, "organizationName") == "Test Org"

    def test_extract_field_empty(self, engine):
        assert engine._extract_field((), "commonName") == ""

    def test_extract_field_missing(self, engine):
        issuer = ((("commonName", "Test CA"),),)
        assert engine._extract_field(issuer, "organizationName") == ""

    def test_parse_cert_date_valid(self, engine):
        date_str = "Jan  1 00:00:00 2024 GMT"
        result = engine._parse_cert_date(date_str)
        assert result is not None
        assert result.year == 2024
        assert result.month == 1
        assert result.day == 1
        assert result.tzinfo == timezone.utc

    def test_parse_cert_date_empty(self, engine):
        assert engine._parse_cert_date("") is None

    def test_parse_cert_date_invalid(self, engine):
        assert engine._parse_cert_date("not a date") is None

    def test_days_remaining_calculation(self, engine):
        """Verify days_remaining is calculated correctly from cert dates."""
        future_date = datetime.now(timezone.utc) + timedelta(days=90)
        date_str = future_date.strftime("%b %d %H:%M:%S %Y GMT")

        # Build a cert with a future expiry
        cert = {
            "issuer": ((("commonName", "Test CA"),),),
            "subject": ((("commonName", "test.com"),),),
            "notBefore": "Jan  1 00:00:00 2024 GMT",
            "notAfter": date_str,
            "serialNumber": "123",
            "version": 3,
            "subjectAltName": (),
        }

        mock_socket = MagicMock()
        mock_socket.getpeercert.return_value = cert
        mock_socket.cipher.return_value = ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)
        mock_socket.version.return_value = "TLSv1.3"

        with patch("app.engines.ssl_analysis.ssl.create_default_context") as mock_ctx, \
             patch("app.engines.ssl_analysis.socket.socket") as mock_sock:
            mock_context = MagicMock()
            mock_ctx.return_value = mock_context
            mock_context.wrap_socket.return_value = mock_socket

            result = engine._get_certificate("test.com")

        assert result["has_ssl"] is True
        # days_remaining should be approximately 90 (within 1 day tolerance)
        assert 89 <= result["days_remaining"] <= 91

    def test_expired_certificate_risk_signal(self, engine):
        """Verify expired certificates produce risk signals."""
        past_date = datetime.now(timezone.utc) - timedelta(days=10)
        date_str = past_date.strftime("%b %d %H:%M:%S %Y GMT")

        cert = {
            "issuer": ((("commonName", "Test CA"),),),
            "subject": ((("commonName", "expired.com"),),),
            "notBefore": "Jan  1 00:00:00 2020 GMT",
            "notAfter": date_str,
            "serialNumber": "456",
            "version": 3,
            "subjectAltName": (),
        }

        mock_socket = MagicMock()
        mock_socket.getpeercert.return_value = cert
        mock_socket.cipher.return_value = ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)
        mock_socket.version.return_value = "TLSv1.3"

        with patch("app.engines.ssl_analysis.ssl.create_default_context") as mock_ctx, \
             patch("app.engines.ssl_analysis.socket.socket") as mock_sock:
            mock_context = MagicMock()
            mock_ctx.return_value = mock_context
            mock_context.wrap_socket.return_value = mock_socket

            result = engine._get_certificate("expired.com")

        assert result["has_ssl"] is True
        assert result["days_remaining"] < 0
        assert "expired_certificate" in result["risk_signals"]

    def test_expiring_soon_risk_signal(self, engine):
        """Verify certificates expiring within 30 days produce risk signals."""
        soon_date = datetime.now(timezone.utc) + timedelta(days=15)
        date_str = soon_date.strftime("%b %d %H:%M:%S %Y GMT")

        cert = {
            "issuer": ((("commonName", "Test CA"),),),
            "subject": ((("commonName", "expiring.com"),),),
            "notBefore": "Jan  1 00:00:00 2024 GMT",
            "notAfter": date_str,
            "serialNumber": "789",
            "version": 3,
            "subjectAltName": (),
        }

        mock_socket = MagicMock()
        mock_socket.getpeercert.return_value = cert
        mock_socket.cipher.return_value = ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)
        mock_socket.version.return_value = "TLSv1.3"

        with patch("app.engines.ssl_analysis.ssl.create_default_context") as mock_ctx, \
             patch("app.engines.ssl_analysis.socket.socket") as mock_sock:
            mock_context = MagicMock()
            mock_ctx.return_value = mock_context
            mock_context.wrap_socket.return_value = mock_socket

            result = engine._get_certificate("expiring.com")

        assert result["has_ssl"] is True
        assert 0 <= result["days_remaining"] <= 30
        assert "expiring_soon" in result["risk_signals"]

    def test_build_hostname_with_subdomain(self, engine):
        parsed = {"domain": "example", "suffix": "com", "subdomain": "www", "registered_domain": "example.com"}
        assert engine._build_hostname(parsed) == "www.example.com"

    def test_build_hostname_without_subdomain(self, engine):
        parsed = {"domain": "example", "suffix": "com", "subdomain": "", "registered_domain": "example.com"}
        assert engine._build_hostname(parsed) == "example.com"

    def test_build_hostname_fallback(self, engine):
        parsed = {"domain": "", "suffix": "", "subdomain": "", "registered_domain": "fallback.io"}
        assert engine._build_hostname(parsed) == "fallback.io"

    def test_build_hostname_empty(self, engine):
        parsed = {"domain": "", "suffix": "", "subdomain": "", "registered_domain": ""}
        assert engine._build_hostname(parsed) == ""
