"""Security Analysis Engine — checks for security headers and flags missing ones."""

import httpx

from app.engines.base import BaseEngine


class SecurityAnalysisEngine(BaseEngine):
    """Check for security headers and flag missing ones as risk signals.

    Inspects the HTTP response headers for well-known security headers
    (HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy,
    Permissions-Policy) and reports which are present/absent.
    """

    # Security headers to check (display name -> actual header name)
    SECURITY_HEADERS: dict[str, str] = {
        "Strict-Transport-Security": "strict-transport-security",
        "Content-Security-Policy": "content-security-policy",
        "X-Frame-Options": "x-frame-options",
        "X-Content-Type-Options": "x-content-type-options",
        "Referrer-Policy": "referrer-policy",
        "Permissions-Policy": "permissions-policy",
    }

    def __init__(self, timeout: float = 2.0):
        super().__init__(name="security_analysis", timeout=timeout)

    async def analyze(
        self, url: str, parsed_url: dict, client: httpx.AsyncClient
    ) -> dict:
        """Make a HEAD request and check for security headers.

        Args:
            url: The original URL being analyzed.
            parsed_url: Pre-parsed URL components (unused by this engine).
            client: Shared httpx.AsyncClient for making HTTP requests.

        Returns:
            Dict with keys:
            - headers_present: list of header names that are present
            - headers_missing: list of header names that are missing
            - header_details: dict mapping each header name to its value (or None if missing)
            - score: number of missing headers (higher = more risk)
            - total_headers_checked: total number of headers checked (always 6)
            - risk_signals: list of risk signal descriptions for missing headers
        """
        response = await client.head(url, timeout=self.timeout)

        headers_present: list[str] = []
        headers_missing: list[str] = []
        header_details: dict[str, str | None] = {}
        risk_signals: list[str] = []

        for header_name, header_key in self.SECURITY_HEADERS.items():
            value = response.headers.get(header_key)
            if value is not None:
                headers_present.append(header_name)
                header_details[header_name] = value
            else:
                headers_missing.append(header_name)
                header_details[header_name] = None
                risk_signals.append(f"Missing security header: {header_name}")

        total_headers_checked = len(self.SECURITY_HEADERS)
        score = len(headers_missing)

        return {
            "headers_present": headers_present,
            "headers_missing": headers_missing,
            "header_details": header_details,
            "score": score,
            "total_headers_checked": total_headers_checked,
            "risk_signals": risk_signals,
        }
