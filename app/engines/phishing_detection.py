"""Phishing Detection Engine — evaluates URL phishing heuristics.

CPU-only engine (no network requests needed). Checks domain age, suspicious
keywords, homograph characters, and URL shorteners. Each triggered heuristic
is recorded with its name, description, and score contribution.
"""

import httpx

from app.engines.base import BaseEngine


class PhishingDetectionEngine(BaseEngine):
    """Evaluate phishing heuristics for a given URL.

    CPU-only engine (no network calls) with a 1-second timeout. Checks domain
    age, suspicious keywords, homograph characters, and URL shorteners. Each
    triggered heuristic is recorded with its name, description, and score
    contribution.
    """

    # Suspicious keywords commonly found in phishing URLs
    SUSPICIOUS_KEYWORDS: list[str] = [
        "login",
        "verify",
        "update",
        "secure",
        "account",
        "banking",
        "confirm",
        "password",
        "signin",
        "security",
        "alert",
        "suspend",
    ]

    # Known URL shortener domains
    URL_SHORTENERS: set[str] = {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "goo.gl",
        "ow.ly",
        "is.gd",
        "buff.ly",
        "short.io",
        "rebrand.ly",
    }

    def __init__(self) -> None:
        super().__init__(name="phishing_detection", timeout=1.0)

    async def analyze(
        self, url: str, parsed_url: dict, client: httpx.AsyncClient
    ) -> dict:
        """Run phishing heuristic checks against the URL.

        Args:
            url: The original URL being analyzed.
            parsed_url: Pre-parsed URL components (domain, subdomain, suffix,
                registered_domain, and optionally domain_age_days from WHOIS).
            client: Shared httpx.AsyncClient (unused — CPU-only engine).

        Returns:
            Dict with keys: heuristics_triggered, total_score,
            phishing_probability, details.
        """
        heuristics_triggered: list[dict] = []
        details: dict = {
            "new_domain": False,
            "suspicious_keywords_found": [],
            "homograph_detected": False,
            "is_url_shortener": False,
        }

        # 1. Domain age < 30 days
        domain_age_days = parsed_url.get("domain_age_days")
        if domain_age_days is not None and domain_age_days < 30:
            details["new_domain"] = True
            heuristics_triggered.append({
                "name": "new_domain",
                "description": f"Domain is only {domain_age_days} days old (< 30 days)",
                "score_contribution": 30,
            })

        # 2. Suspicious keywords in URL (counted once regardless of how many match)
        url_lower = url.lower()
        found_keywords = [kw for kw in self.SUSPICIOUS_KEYWORDS if kw in url_lower]
        if found_keywords:
            details["suspicious_keywords_found"] = found_keywords
            heuristics_triggered.append({
                "name": "suspicious_keyword",
                "description": f"Suspicious keywords found: {', '.join(found_keywords)}",
                "score_contribution": 15,
            })

        # 3. Homograph detection (non-ASCII characters in domain)
        domain = parsed_url.get("domain", "")
        if domain and any(ord(char) > 127 for char in domain):
            details["homograph_detected"] = True
            heuristics_triggered.append({
                "name": "homograph_domain",
                "description": "Domain contains non-ASCII characters (potential IDN homograph attack)",
                "score_contribution": 20,
            })

        # 4. URL shortener detection
        registered_domain = parsed_url.get("registered_domain", "").lower()
        # Check registered_domain and also the domain+suffix combination
        domain_lower = parsed_url.get("domain", "").lower()
        suffix = parsed_url.get("suffix", "").lower()
        fqdn = f"{domain_lower}.{suffix}" if domain_lower and suffix else ""

        if registered_domain in self.URL_SHORTENERS or fqdn in self.URL_SHORTENERS:
            details["is_url_shortener"] = True
            matched_domain = registered_domain if registered_domain in self.URL_SHORTENERS else fqdn
            heuristics_triggered.append({
                "name": "url_shortener",
                "description": f"URL shortener domain detected: {matched_domain}",
                "score_contribution": 10,
            })

        total_score = sum(h["score_contribution"] for h in heuristics_triggered)

        # Determine phishing probability level
        if total_score >= 50:
            phishing_probability = "high"
        elif total_score >= 25:
            phishing_probability = "medium"
        else:
            phishing_probability = "low"

        return {
            "heuristics_triggered": heuristics_triggered,
            "total_score": total_score,
            "phishing_probability": phishing_probability,
            "details": details,
        }
