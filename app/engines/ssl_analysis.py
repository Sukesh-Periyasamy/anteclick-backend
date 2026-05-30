"""SSL Certificate Analysis Engine — inspects SSL/TLS certificates."""

import asyncio
import ssl
import socket
from datetime import datetime, timezone

import httpx

from app.engines.base import BaseEngine


class SslAnalysisEngine(BaseEngine):
    """Analyze SSL/TLS certificate for a given domain.

    Connects to the host on port 443, retrieves the peer certificate,
    and extracts issuer, subject, validity period, days remaining,
    serial number, and certificate chain information.
    """

    def __init__(self):
        super().__init__(name="ssl_analysis", timeout=2.0)

    async def analyze(
        self, url: str, parsed_url: dict, client: httpx.AsyncClient
    ) -> dict:
        """Retrieve and analyze the SSL certificate for the target host.

        Args:
            url: The original URL being analyzed.
            parsed_url: Pre-parsed URL components (domain, subdomain, suffix,
                        registered_domain).
            client: Shared httpx.AsyncClient (unused for SSL inspection).

        Returns:
            Dict with SSL certificate details or error information.
        """
        host = self._build_hostname(parsed_url)

        if not host:
            return {"has_ssl": False, "error": "Could not determine hostname"}

        try:
            cert_info = await asyncio.to_thread(self._get_certificate, host)
            return cert_info
        except Exception as e:
            return {
                "has_ssl": False,
                "error": str(e),
                "risk_signals": ["no_ssl"],
            }

    def _build_hostname(self, parsed_url: dict) -> str:
        """Construct the full hostname from parsed URL components."""
        domain = parsed_url.get("domain", "")
        suffix = parsed_url.get("suffix", "")
        subdomain = parsed_url.get("subdomain", "")

        if domain and suffix:
            if subdomain:
                return f"{subdomain}.{domain}.{suffix}"
            return f"{domain}.{suffix}"

        # Fallback to registered_domain
        registered = parsed_url.get("registered_domain", "")
        if registered:
            if subdomain:
                return f"{subdomain}.{registered}"
            return registered

        return ""

    def _get_certificate(self, host: str) -> dict:
        """Connect to host:443 and extract certificate details (blocking).

        This method runs in a thread via asyncio.to_thread() to avoid
        blocking the event loop.
        """
        context = ssl.create_default_context()
        conn = context.wrap_socket(
            socket.socket(socket.AF_INET, socket.SOCK_STREAM),
            server_hostname=host,
        )
        conn.settimeout(2.0)

        try:
            conn.connect((host, 443))
            cert = conn.getpeercert()
            # Get certificate chain info from the cipher
            cipher = conn.cipher()
            protocol_version = conn.version()
        finally:
            conn.close()

        if not cert:
            return {
                "has_ssl": False,
                "error": "No certificate returned",
                "risk_signals": ["no_ssl"],
            }

        # Extract issuer details (CN and O)
        issuer_cn = self._extract_field(cert.get("issuer", ()), "commonName")
        issuer_org = self._extract_field(cert.get("issuer", ()), "organizationName")

        # Extract subject CN
        subject = self._extract_field(cert.get("subject", ()), "commonName")

        # Parse validity dates
        not_before = cert.get("notBefore", "")
        not_after = cert.get("notAfter", "")

        valid_from = self._parse_cert_date(not_before)
        valid_to = self._parse_cert_date(not_after)

        # Calculate days remaining
        days_remaining = None
        if valid_to:
            now = datetime.now(timezone.utc)
            delta = valid_to - now
            days_remaining = delta.days

        # Serial number
        serial_number = cert.get("serialNumber", "")

        # Version
        version = cert.get("version", None)

        # Subject Alternative Names
        san = [entry[1] for entry in cert.get("subjectAltName", ())]

        # Build result
        result = {
            "has_ssl": True,
            "issuer": issuer_cn,
            "issuer_org": issuer_org,
            "subject": subject,
            "valid_from": valid_from.isoformat() if valid_from else not_before,
            "valid_to": valid_to.isoformat() if valid_to else not_after,
            "days_remaining": days_remaining,
            "serial_number": serial_number,
            "version": version,
            "san": san,
            "protocol_version": protocol_version if protocol_version else None,
            "cipher": cipher[0] if cipher else None,
        }

        # Add risk signals
        risk_signals = []
        if days_remaining is not None and days_remaining < 0:
            risk_signals.append("expired_certificate")
        if days_remaining is not None and 0 <= days_remaining <= 30:
            risk_signals.append("expiring_soon")

        if risk_signals:
            result["risk_signals"] = risk_signals

        return result

    def _extract_field(self, name_tuples: tuple, field_name: str) -> str:
        """Extract a specific field from certificate name tuples.

        Certificate issuer/subject are structured as nested tuples:
        (((field_name, value),), ((field_name, value),), ...)
        """
        for rdn in name_tuples:
            for attr_type, attr_value in rdn:
                if attr_type == field_name:
                    return attr_value
        return ""

    def _parse_cert_date(self, date_str: str) -> datetime | None:
        """Parse certificate date string to datetime.

        SSL certificates use the format: 'Mon DD HH:MM:SS YYYY GMT'
        """
        if not date_str:
            return None
        try:
            return datetime.strptime(date_str, "%b %d %H:%M:%S %Y %Z").replace(
                tzinfo=timezone.utc
            )
        except ValueError:
            return None
