"""Technology detection engine using lightweight Wappalyzer-compatible pattern matching."""

import re

import httpx

from app.engines.base import BaseEngine

# Technology signature patterns for detection
# Each entry: name -> dict with optional keys: html, scripts, headers, meta, css
# Also includes a "category" key for classification
TECHNOLOGY_PATTERNS = {
    "React": {
        "category": "frameworks",
        "html": [r"data-reactroot", r"data-reactid", r"__NEXT_DATA__"],
        "scripts": [r"react(?:\.min)?\.js", r"react-dom(?:\.min)?\.js"],
    },
    "Angular": {
        "category": "frameworks",
        "html": [r"ng-app", r"ng-controller", r"ng-model", r"\[\(ngModel\)\]"],
        "scripts": [r"angular(?:\.min)?\.js", r"@angular/core"],
    },
    "Vue.js": {
        "category": "frameworks",
        "html": [r"v-bind:", r"v-model", r"v-if", r"v-for", r"data-v-[a-f0-9]"],
        "scripts": [r"vue(?:\.min)?\.js", r"vue@\d"],
    },
    "jQuery": {
        "category": "frameworks",
        "scripts": [r"jquery(?:\.min)?\.js", r"jquery[.-]\d"],
    },
    "Bootstrap": {
        "category": "frameworks",
        "html": [r'class="[^"]*\bcontainer-fluid\b', r'class="[^"]*\bcol-(?:xs|sm|md|lg|xl)-'],
        "scripts": [r"bootstrap(?:\.min)?\.js", r"bootstrap\.bundle(?:\.min)?\.js"],
        "css": [r"bootstrap(?:\.min)?\.css"],
    },
    "WordPress": {
        "category": "CMS",
        "html": [r"wp-content/", r"wp-includes/"],
        "meta": [r"WordPress"],
        "scripts": [r"wp-includes/js/", r"wp-content/plugins/"],
    },
    "Shopify": {
        "category": "CMS",
        "html": [r"cdn\.shopify\.com", r"Shopify\.theme"],
        "meta": [r"Shopify"],
        "scripts": [r"cdn\.shopify\.com"],
    },
    "Next.js": {
        "category": "frameworks",
        "html": [r"__NEXT_DATA__", r"_next/static"],
        "scripts": [r"_next/static/", r"_next/"],
    },
    "Nuxt.js": {
        "category": "frameworks",
        "html": [r"__NUXT__", r"_nuxt/", r"nuxt-link"],
        "scripts": [r"_nuxt/", r"nuxt\.js"],
    },
    "Tailwind CSS": {
        "category": "frameworks",
        "css": [r"tailwind(?:\.min)?\.css"],
        "html": [
            r'class="[^"]*\b(?:flex|grid|inline-flex)\b[^"]*\b(?:items-|justify-)',
            r'class="[^"]*\b(?:bg-(?:red|blue|green|gray|white|black)-\d{2,3})',
            r'class="[^"]*\b(?:text-(?:xs|sm|base|lg|xl|\d?xl))\b',
        ],
    },
    "Django": {
        "category": "frameworks",
        "html": [r"csrfmiddlewaretoken", r"__admin_media_prefix__"],
        "headers": {"x-frame-options": r"DENY"},
    },
    "Flask": {
        "category": "frameworks",
        "headers": {"server": r"Werkzeug"},
    },
    "Express": {
        "category": "frameworks",
        "headers": {"x-powered-by": r"Express"},
    },
    "Laravel": {
        "category": "frameworks",
        "html": [r"csrf-token", r"laravel_session"],
        "headers": {"x-powered-by": r"Laravel"},
        "meta": [r"csrf-token"],
    },
    "Ruby on Rails": {
        "category": "frameworks",
        "html": [r"csrf-param", r"authenticity_token"],
        "headers": {"x-powered-by": r"Phusion Passenger", "server": r"Phusion Passenger"},
        "meta": [r"csrf-param"],
    },
    "ASP.NET": {
        "category": "frameworks",
        "html": [r"__VIEWSTATE", r"__EVENTVALIDATION", r"aspnetForm"],
        "headers": {"x-powered-by": r"ASP\.NET", "x-aspnet-version": r".+"},
    },
    "Cloudflare": {
        "category": "CDN",
        "headers": {"server": r"cloudflare", "cf-ray": r".+"},
    },
    "nginx": {
        "category": "server",
        "headers": {"server": r"nginx"},
    },
    "Apache": {
        "category": "server",
        "headers": {"server": r"Apache"},
    },
}


class TechDetectionEngine(BaseEngine):
    """Detect web technologies from HTML content and response headers.

    Uses lightweight Wappalyzer-compatible pattern matching against known
    technology signatures. Checks HTML content, script sources, CSS references,
    meta generator tags, and HTTP response headers.
    """

    def __init__(self) -> None:
        super().__init__(name="tech_detection", timeout=2.0)

    async def analyze(
        self, url: str, parsed_url: dict, client: httpx.AsyncClient
    ) -> dict:
        """Fetch URL and detect technologies from HTML and headers.

        Args:
            url: The URL to analyze.
            parsed_url: Pre-parsed URL components.
            client: Shared httpx.AsyncClient instance.

        Returns:
            Dict with detected technologies, categories, and server_header.
        """
        try:
            response = await client.get(url, timeout=self.timeout)
        except (httpx.HTTPError, Exception):
            return {
                "technologies": [],
                "categories": {},
                "server_header": None,
            }

        html = response.text
        headers = {k.lower(): v for k, v in response.headers.items()}

        detected: list[str] = []
        categories: dict[str, list[str]] = {}

        for tech_name, patterns in TECHNOLOGY_PATTERNS.items():
            if self._match_technology(tech_name, patterns, html, headers):
                detected.append(tech_name)
                category = patterns.get("category", "other")
                if category not in categories:
                    categories[category] = []
                categories[category].append(tech_name)

        # Extract server header value
        server_header = headers.get("server", None)

        return {
            "technologies": detected,
            "categories": categories,
            "server_header": server_header,
        }

    def _match_technology(
        self, name: str, patterns: dict, html: str, headers: dict[str, str]
    ) -> bool:
        """Check if a technology matches any of its signature patterns.

        Returns True if at least one pattern matches.
        """
        # Check HTML body patterns
        if "html" in patterns:
            for pattern in patterns["html"]:
                if re.search(pattern, html, re.IGNORECASE):
                    return True

        # Check script src patterns
        if "scripts" in patterns:
            for pattern in patterns["scripts"]:
                if re.search(pattern, html, re.IGNORECASE):
                    return True

        # Check CSS link patterns
        if "css" in patterns:
            for pattern in patterns["css"]:
                if re.search(pattern, html, re.IGNORECASE):
                    return True

        # Check meta generator tag
        if "meta" in patterns:
            meta_match = re.search(
                r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']',
                html,
                re.IGNORECASE,
            )
            if meta_match:
                generator_content = meta_match.group(1)
                for pattern in patterns["meta"]:
                    if re.search(pattern, generator_content, re.IGNORECASE):
                        return True

        # Check response headers
        if "headers" in patterns:
            for header_name, header_pattern in patterns["headers"].items():
                header_value = headers.get(header_name, "")
                if header_value and re.search(
                    header_pattern, header_value, re.IGNORECASE
                ):
                    return True

        return False
