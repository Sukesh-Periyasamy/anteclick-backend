import asyncio
from datetime import datetime, timezone

import httpx
import whois

from app.engines.base import BaseEngine


class DomainIntelEngine(BaseEngine):
    """WHOIS-based domain intelligence engine.

    Performs WHOIS lookups to extract domain registration data including
    registrar, creation/expiration dates, and calculates domain age.
    Uses asyncio.to_thread to avoid blocking the event loop since
    python-whois is synchronous.
    """

    def __init__(self):
        super().__init__(name="domain_intel", timeout=3.0)

    async def analyze(
        self, url: str, parsed_url: dict, client: httpx.AsyncClient
    ) -> dict:
        """Look up WHOIS data for the domain and extract key fields.

        Args:
            url: The original URL being analyzed.
            parsed_url: Pre-parsed URL components (must include registered_domain).
            client: Shared httpx.AsyncClient (unused by this engine).

        Returns:
            Dict with domain_name, registrar, creation_date, expiration_date,
            updated_date, and domain_age_days.
        """
        domain = parsed_url.get("registered_domain", "")
        if not domain:
            return {"error": "No registered domain found in parsed URL"}

        # python-whois is synchronous, wrap in thread to avoid blocking
        whois_data = await asyncio.to_thread(whois.whois, domain)

        if whois_data is None:
            return {"error": f"WHOIS lookup returned no data for {domain}"}

        domain_name = self._extract_field(whois_data.domain_name)
        registrar = self._extract_field(whois_data.registrar)
        creation_date = self._extract_date(whois_data.creation_date)
        expiration_date = self._extract_date(whois_data.expiration_date)
        updated_date = self._extract_date(whois_data.updated_date)

        domain_age_days = self._calculate_domain_age(creation_date)

        return {
            "domain_name": domain_name,
            "registrar": registrar,
            "creation_date": creation_date.isoformat() if creation_date else None,
            "expiration_date": expiration_date.isoformat() if expiration_date else None,
            "updated_date": updated_date.isoformat() if updated_date else None,
            "domain_age_days": domain_age_days,
        }

    @staticmethod
    def _extract_field(value):
        """Extract a single value from a WHOIS field that may be a list or None."""
        if value is None:
            return None
        if isinstance(value, list):
            return value[0] if value else None
        return value

    @staticmethod
    def _extract_date(value) -> datetime | None:
        """Extract a datetime from a WHOIS date field that may be a list or None."""
        if value is None:
            return None
        if isinstance(value, list):
            value = value[0] if value else None
        if isinstance(value, datetime):
            return value
        return None

    @staticmethod
    def _calculate_domain_age(creation_date: datetime | None) -> int | None:
        """Calculate domain age in days from creation date to now.

        Returns None if creation_date is unavailable.
        """
        if creation_date is None:
            return None
        now = datetime.now(timezone.utc)
        # Handle naive datetimes from python-whois
        if creation_date.tzinfo is None:
            creation_date = creation_date.replace(tzinfo=timezone.utc)
        delta = now - creation_date
        return delta.days
