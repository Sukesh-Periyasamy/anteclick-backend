"""IP Intelligence Engine: resolve domain to IP and query ASN/ISP/organization data."""

import asyncio
import socket

import httpx

from app.engines.base import BaseEngine


class IpIntelEngine(BaseEngine):
    """Resolve a domain to its IP address and retrieve ASN, ISP, and organization info.

    Uses socket.gethostbyname (via asyncio.to_thread) for DNS resolution,
    then queries ip-api.com for enrichment data. If the enrichment API fails,
    the resolved IP is still returned with other fields set to None.
    """

    def __init__(self) -> None:
        super().__init__(name="ip_intel", timeout=2.0)

    async def analyze(
        self, url: str, parsed_url: dict, client: httpx.AsyncClient
    ) -> dict:
        """Resolve domain IP and fetch ASN/ISP/org data from ip-api.com.

        Args:
            url: The original URL being analyzed.
            parsed_url: Pre-parsed URL components (must contain 'domain' or
                'registered_domain' key).
            client: Shared httpx.AsyncClient for making HTTP requests.

        Returns:
            A dict with keys: ip, asn, isp, organization, reverse_dns.
        """
        domain = parsed_url.get("registered_domain") or parsed_url.get("domain", "")

        # Resolve domain to IP using socket (blocking call wrapped in thread)
        ip_address = await asyncio.to_thread(socket.gethostbyname, domain)

        # Attempt reverse DNS lookup
        reverse_dns = await self._reverse_dns(ip_address)

        # Query ip-api.com for enrichment (free, no key needed)
        asn: str | None = None
        isp: str | None = None
        organization: str | None = None

        try:
            response = await client.get(
                f"http://ip-api.com/json/{ip_address}",
                timeout=1.5,  # Leave headroom within the 2s engine timeout
            )
            if response.status_code == 200:
                data = response.json()
                if data.get("status") == "success":
                    asn = data.get("as")
                    isp = data.get("isp")
                    organization = data.get("org")
        except (httpx.HTTPError, httpx.TimeoutException, ValueError):
            # If ip-api.com fails, we still return the resolved IP
            pass

        return {
            "ip": ip_address,
            "asn": asn,
            "isp": isp,
            "organization": organization,
            "reverse_dns": reverse_dns,
        }

    async def _reverse_dns(self, ip_address: str) -> str | None:
        """Perform reverse DNS lookup for the given IP address.

        Args:
            ip_address: The IP address to resolve.

        Returns:
            The reverse DNS hostname, or None if lookup fails.
        """
        try:
            result = await asyncio.to_thread(
                socket.gethostbyaddr, ip_address
            )
            return result[0] if result else None
        except (socket.herror, socket.gaierror, OSError):
            return None
