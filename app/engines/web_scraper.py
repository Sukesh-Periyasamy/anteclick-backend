"""Web scraper engine: fetches homepage and extracts content metadata."""

from urllib.parse import urljoin, urlparse

import httpx
from bs4 import BeautifulSoup

from app.engines.base import BaseEngine


class WebScraperEngine(BaseEngine):
    """Fetch homepage and extract title, meta tags, keywords, forms,
    external scripts, and links using BeautifulSoup + lxml."""

    def __init__(self):
        super().__init__(name="web_scraper", timeout=3.0)

    async def analyze(
        self, url: str, parsed_url: dict, client: httpx.AsyncClient
    ) -> dict:
        """Fetch the URL and extract content metadata.

        Args:
            url: The target URL to scrape.
            parsed_url: Pre-parsed URL components (domain, subdomain, suffix, etc.).
            client: Shared httpx.AsyncClient for HTTP requests.

        Returns:
            Dict with extracted content metadata or partial data on failure.
        """
        result: dict = {
            "title": None,
            "meta_description": None,
            "meta_keywords": None,
            "og_tags": {},
            "h1_tags": [],
            "forms": {"count": 0, "actions": [], "methods": []},
            "external_scripts": [],
            "external_links": [],
            "internal_links": [],
        }

        response = await client.get(url, timeout=self.timeout)

        if response.status_code != 200:
            result["status_code"] = response.status_code
            return result

        result["status_code"] = 200
        html = response.text
        soup = BeautifulSoup(html, "lxml")

        # Extract title
        title_tag = soup.find("title")
        if title_tag:
            result["title"] = title_tag.get_text(strip=True)

        # Extract meta description
        meta_desc = soup.find("meta", attrs={"name": "description"})
        if meta_desc:
            result["meta_description"] = meta_desc.get("content", "")

        # Extract meta keywords
        meta_kw = soup.find("meta", attrs={"name": "keywords"})
        if meta_kw:
            result["meta_keywords"] = meta_kw.get("content", "")

        # Extract Open Graph tags
        og_tags = soup.find_all("meta", attrs={"property": lambda v: v and v.startswith("og:")})
        for tag in og_tags:
            prop = tag.get("property", "")
            content = tag.get("content", "")
            if prop:
                result["og_tags"][prop] = content

        # Extract h1 tags
        result["h1_tags"] = [
            h1.get_text(strip=True) for h1 in soup.find_all("h1")
        ]

        # Extract forms
        forms = soup.find_all("form")
        result["forms"]["count"] = len(forms)
        result["forms"]["actions"] = [
            form.get("action", "") for form in forms
        ]
        result["forms"]["methods"] = [
            form.get("method", "get").lower() for form in forms
        ]

        # Extract external scripts (those with src attribute)
        scripts = soup.find_all("script", src=True)
        result["external_scripts"] = [
            script["src"] for script in scripts
        ]

        # Extract and classify links
        base_domain = parsed_url.get("registered_domain", "") or parsed_url.get("domain", "")
        anchors = soup.find_all("a", href=True)

        for anchor in anchors:
            href = anchor["href"]
            absolute_url = urljoin(url, href)
            link_parsed = urlparse(absolute_url)
            link_host = (link_parsed.hostname or "").lower()

            if not link_host or not link_parsed.scheme.startswith("http"):
                continue

            if self._is_internal(link_host, base_domain):
                result["internal_links"].append(absolute_url)
            else:
                result["external_links"].append(absolute_url)

        return result

    def _is_internal(self, link_host: str, base_domain: str) -> bool:
        """Determine if a link host belongs to the same domain.

        A link is internal if the host matches the base domain exactly
        or is a subdomain of it.
        """
        if not base_domain:
            return False
        return link_host == base_domain or link_host.endswith(f".{base_domain}")
