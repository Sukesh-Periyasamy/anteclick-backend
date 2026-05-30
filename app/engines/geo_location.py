"""Geolocation analysis engine: determines server location from IP data."""

import asyncio
import socket

import httpx

from app.engines.base import BaseEngine


class GeoLocationEngine(BaseEngine):
    """Determine country, state, city, and datacenter from IP geolocation data.

    Uses socket.gethostbyname (via asyncio.to_thread) for DNS resolution,
    then queries ip-api.com free JSON API to resolve geographic information
    for the IP address associated with a domain.
    """

    def __init__(self) -> None:
        super().__init__(name="geo_location", timeout=2.0)

    async def analyze(
        self, url: str, parsed_url: dict, client: httpx.AsyncClient
    ) -> dict:
        """Resolve domain to IP and query ip-api.com for geolocation data.

        Args:
            url: The original URL being analyzed.
            parsed_url: Pre-parsed URL components (must include 'registered_domain'
                or 'domain').
            client: Shared httpx.AsyncClient for making HTTP requests.

        Returns:
            A dict with country, state, city, datacenter, hosting flag, and IP.
        """
        domain = parsed_url.get("registered_domain") or parsed_url.get("domain", "")

        # Resolve domain to IP address (blocking call wrapped in thread)
        try:
            ip_address = await asyncio.to_thread(socket.gethostbyname, domain)
        except (socket.gaierror, socket.herror, OSError):
            return {
                "country": None,
                "state": None,
                "city": None,
                "datacenter": None,
                "hosting": False,
                "ip": None,
                "error": f"Could not resolve domain: {domain}",
            }

        # Query ip-api.com for geolocation data
        api_url = (
            f"http://ip-api.com/json/{ip_address}"
            f"?fields=country,regionName,city,isp,hosting"
        )

        try:
            response = await client.get(api_url, timeout=1.5)
            response.raise_for_status()
            data = response.json()
        except (httpx.HTTPStatusError, httpx.RequestError, ValueError):
            return {
                "country": None,
                "state": None,
                "city": None,
                "datacenter": None,
                "hosting": False,
                "ip": ip_address,
                "error": "Geolocation API request failed",
            }

        return {
            "country": data.get("country"),
            "state": data.get("regionName"),
            "city": data.get("city"),
            "datacenter": data.get("isp") if data.get("hosting") else None,
            "hosting": data.get("hosting", False),
            "ip": ip_address,
        }
