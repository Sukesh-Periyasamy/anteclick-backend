"""Redirect Analysis Engine — follows redirect chains and detects cross-domain hops."""

from urllib.parse import urljoin

import httpx
import tldextract

from app.engines.base import BaseEngine


class RedirectAnalysisEngine(BaseEngine):
    """Follow redirect chain up to 10 hops without auto-follow.

    Records each URL, HTTP status code, and hop number. Detects
    cross-domain redirects by comparing registered domains across hops.
    """

    def __init__(self):
        super().__init__(name="redirect_analysis", timeout=3.0)

    async def analyze(
        self, url: str, parsed_url: dict, client: httpx.AsyncClient
    ) -> dict:
        """Follow the redirect chain manually, recording each hop.

        Args:
            url: The original URL being analyzed.
            parsed_url: Pre-parsed URL components (unused directly here).
            client: Shared httpx.AsyncClient (unused — we create a temp client
                    with follow_redirects=False).

        Returns:
            Dict with keys: chain (list of hop dicts), total_redirects (int),
            final_url (str), cross_domain (bool).
        """
        chain: list[dict] = []
        current_url = url
        max_redirects = 10

        temp_client = httpx.AsyncClient(
            follow_redirects=False,
            timeout=self.timeout,
        )
        try:
            for i in range(max_redirects):
                response = await temp_client.head(current_url)
                chain.append(
                    {
                        "url": current_url,
                        "status_code": response.status_code,
                        "hop": i,
                    }
                )
                if response.status_code not in (301, 302, 303, 307, 308):
                    break
                location = response.headers.get("location", "")
                if not location:
                    break
                # Resolve relative Location headers against the current URL
                current_url = urljoin(current_url, location)
        finally:
            await temp_client.aclose()

        total_redirects = len(chain) - 1
        cross_domain = self._is_cross_domain(chain)
        suspicious = total_redirects > 5 or cross_domain

        return {
            "chain": chain,
            "total_redirects": total_redirects,
            "final_url": chain[-1]["url"] if chain else url,
            "cross_domain": cross_domain,
            "suspicious": suspicious,
        }

    def _is_cross_domain(self, chain: list[dict]) -> bool:
        """Check if any hop in the chain changes the registered domain.

        Uses tldextract to compare the registered domain (domain + suffix)
        across consecutive hops.

        Args:
            chain: List of hop dicts, each containing a 'url' key.

        Returns:
            True if any hop crosses a domain boundary, False otherwise.
        """
        if len(chain) < 2:
            return False

        domains: list[str] = []
        for hop in chain:
            extracted = tldextract.extract(hop["url"])
            domains.append(extracted.registered_domain)

        # Check if any consecutive pair has different registered domains
        for i in range(1, len(domains)):
            if domains[i] and domains[i - 1] and domains[i] != domains[i - 1]:
                return True

        return False
