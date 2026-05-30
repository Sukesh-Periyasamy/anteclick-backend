"""Reputation Engine — queries external threat databases for URL reputation.

This is a Stage 2 engine (v2 scope). It queries VirusTotal, Google Safe Browsing,
PhishTank, and OpenPhish APIs when API keys are configured. Services that are
unavailable, rate-limited, or unconfigured are handled gracefully.
"""

import base64
from typing import Any

import httpx

from app.engines.base import BaseEngine


class ReputationEngine(BaseEngine):
    """Query external reputation/threat databases for a URL.

    Checks VirusTotal, Google Safe Browsing, PhishTank, and OpenPhish.
    Each service is queried independently; failures in one do not affect others.
    Missing API keys result in a "not_configured" status for that service.
    """

    def __init__(self, api_keys: dict[str, str] | None = None):
        """Initialize the ReputationEngine.

        Args:
            api_keys: Optional dict with keys like 'virustotal_api_key',
                      'google_safe_browsing_api_key'. If None or empty,
                      all services report as "not_configured".
        """
        super().__init__(name="reputation", timeout=10.0)
        self.api_keys = api_keys or {}

    async def analyze(
        self, url: str, parsed_url: dict, client: httpx.AsyncClient
    ) -> dict:
        """Check URL against external reputation services.

        Args:
            url: The original URL being analyzed.
            parsed_url: Pre-parsed URL components (may contain api_keys override).
            client: Shared httpx.AsyncClient for making HTTP requests.

        Returns:
            Dict with keys:
                - services: dict of service_name -> {status, result}
                - blacklisted: bool (True if any service flags the URL)
                - total_services_checked: int (number of services that returned results)
                - services_available: int (number of services that responded, excluding not_configured/unavailable)
        """
        # Allow api_keys to be passed via parsed_url as an override
        api_keys = parsed_url.get("api_keys", self.api_keys)

        services: dict[str, dict[str, Any]] = {}

        # Check VirusTotal
        services["virustotal"] = await self._check_virustotal(url, api_keys, client)

        # Check Google Safe Browsing
        services["google_safe_browsing"] = await self._check_google_safe_browsing(
            url, api_keys, client
        )

        # PhishTank and OpenPhish — not yet integrated (v2 future)
        services["phishtank"] = {
            "status": "service_unavailable",
            "result": {"detail": "PhishTank integration not yet implemented"},
        }
        services["openphish"] = {
            "status": "service_unavailable",
            "result": {"detail": "OpenPhish integration not yet implemented"},
        }

        # Compute summary stats
        total_services_checked = sum(
            1 for s in services.values() if s["status"] == "checked"
        )
        services_available = sum(
            1
            for s in services.values()
            if s["status"] not in ("not_configured", "service_unavailable")
        )
        blacklisted = any(
            s["status"] == "checked" and s.get("result", {}).get("flagged", False)
            for s in services.values()
        )

        return {
            "services": services,
            "blacklisted": blacklisted,
            "total_services_checked": total_services_checked,
            "services_available": services_available,
        }

    async def _check_virustotal(
        self, url: str, api_keys: dict[str, str], client: httpx.AsyncClient
    ) -> dict[str, Any]:
        """Query VirusTotal URL analysis API.

        Uses the /api/v3/urls endpoint with the URL encoded as a base64 identifier.

        Returns:
            Dict with 'status' and 'result' keys.
        """
        api_key = api_keys.get("virustotal_api_key", "")
        if not api_key:
            return {"status": "not_configured", "result": None}

        try:
            # VirusTotal uses base64url-encoded URL (without padding) as the ID
            url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
            response = await client.get(
                f"https://www.virustotal.com/api/v3/urls/{url_id}",
                headers={"x-apikey": api_key},
                timeout=self.timeout,
            )

            if response.status_code == 429:
                return {"status": "rate_limited", "result": None}

            if response.status_code == 404:
                # URL not previously scanned — not flagged
                return {
                    "status": "checked",
                    "result": {"flagged": False, "detail": "not_found_in_database"},
                }

            if response.status_code != 200:
                return {
                    "status": "error",
                    "result": {"detail": f"HTTP {response.status_code}"},
                }

            data = response.json()
            stats = (
                data.get("data", {})
                .get("attributes", {})
                .get("last_analysis_stats", {})
            )
            malicious = stats.get("malicious", 0)
            suspicious = stats.get("suspicious", 0)
            flagged = (malicious + suspicious) > 0

            return {
                "status": "checked",
                "result": {
                    "flagged": flagged,
                    "malicious": malicious,
                    "suspicious": suspicious,
                    "harmless": stats.get("harmless", 0),
                    "undetected": stats.get("undetected", 0),
                },
            }

        except httpx.TimeoutException:
            return {"status": "error", "result": {"detail": "timeout"}}
        except Exception as e:
            return {"status": "error", "result": {"detail": str(e)}}

    async def _check_google_safe_browsing(
        self, url: str, api_keys: dict[str, str], client: httpx.AsyncClient
    ) -> dict[str, Any]:
        """Query Google Safe Browsing Lookup API v4.

        Returns:
            Dict with 'status' and 'result' keys.
        """
        api_key = api_keys.get("google_safe_browsing_api_key", "")
        if not api_key:
            return {"status": "not_configured", "result": None}

        try:
            payload = {
                "client": {"clientId": "url-intelligence-engine", "clientVersion": "1.0"},
                "threatInfo": {
                    "threatTypes": [
                        "MALWARE",
                        "SOCIAL_ENGINEERING",
                        "UNWANTED_SOFTWARE",
                        "POTENTIALLY_HARMFUL_APPLICATION",
                    ],
                    "platformTypes": ["ANY_PLATFORM"],
                    "threatEntryTypes": ["URL"],
                    "threatEntries": [{"url": url}],
                },
            }

            response = await client.post(
                f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={api_key}",
                json=payload,
                timeout=self.timeout,
            )

            if response.status_code == 429:
                return {"status": "rate_limited", "result": None}

            if response.status_code != 200:
                return {
                    "status": "error",
                    "result": {"detail": f"HTTP {response.status_code}"},
                }

            data = response.json()
            matches = data.get("matches", [])
            flagged = len(matches) > 0

            return {
                "status": "checked",
                "result": {
                    "flagged": flagged,
                    "threats": [
                        {
                            "type": m.get("threatType"),
                            "platform": m.get("platformType"),
                        }
                        for m in matches
                    ],
                },
            }

        except httpx.TimeoutException:
            return {"status": "error", "result": {"detail": "timeout"}}
        except Exception as e:
            return {"status": "error", "result": {"detail": str(e)}}
