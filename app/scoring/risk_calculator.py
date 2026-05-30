"""Risk Score Calculator — weighted scoring and classification.

Computes a risk score from 0-100 based on signals detected by the analysis
engines. Each signal has a predefined weight, and the total is clamped to 100.
The score is then classified as "Safe", "Warning", or "Dangerous".
"""


class RiskCalculator:
    """Calculate risk scores from analysis report signals.

    Uses weighted scoring where each detected risk signal contributes a fixed
    number of points. The total is clamped to [0, 100] and classified into
    one of three severity levels.
    """

    WEIGHTS: dict[str, int] = {
        "new_domain": 30,
        "no_ssl": 20,
        "suspicious_keywords": 15,
        "missing_headers": 10,
        "abuse_asn": 15,
        "suspicious_redirects": 15,
        "domain_similarity": 20,
    }

    CLASSIFICATIONS: list[tuple[int, str]] = [
        (30, "Safe"),
        (60, "Warning"),
        (100, "Dangerous"),
    ]

    def calculate(self, report: dict) -> int:
        """Calculate the total risk score from an analysis report.

        Calls individual signal check methods for each weight category,
        sums all triggered signal scores, and clamps the result to [0, 100].

        Args:
            report: The analysis report dict containing engine results.

        Returns:
            Integer risk score in the range [0, 100].
        """
        score = 0
        score += self._check_domain_age(report.get("whois"))
        score += self._check_ssl(report.get("ssl"))
        score += self._check_keywords(report.get("content"), report.get("security"))
        score += self._check_headers(report.get("security"))
        score += self._check_asn(report.get("ip"))
        score += self._check_redirects(report.get("redirects"))
        score += self._check_domain_similarity(report.get("domain_similarity"))
        score += self._check_reputation(report.get("reputation"))
        return min(score, 100)

    def classify(self, score: int) -> str:
        """Classify a risk score into a severity level.

        Args:
            score: Integer risk score (expected 0-100).

        Returns:
            "Safe" for scores 0-30, "Warning" for 31-60,
            "Dangerous" for 61-100.
        """
        for threshold, label in self.CLASSIFICATIONS:
            if score <= threshold:
                return label
        return "Dangerous"

    def _check_domain_age(self, whois_data: dict | None) -> int:
        """Check if domain is newly registered (< 30 days).

        Args:
            whois_data: WHOIS engine result dict, or None.

        Returns:
            Weight value if signal triggered, 0 otherwise.
        """
        if whois_data is None or "error" in whois_data:
            return 0
        domain_age_days = whois_data.get("domain_age_days")
        if domain_age_days is not None and domain_age_days < 30:
            return self.WEIGHTS["new_domain"]
        return 0

    def _check_ssl(self, ssl_data: dict | None) -> int:
        """Check if SSL certificate is missing or invalid.

        Args:
            ssl_data: SSL engine result dict, or None.

        Returns:
            Weight value if signal triggered, 0 otherwise.
        """
        if ssl_data is None:
            return self.WEIGHTS["no_ssl"]
        if "error" in ssl_data:
            return self.WEIGHTS["no_ssl"]
        if ssl_data.get("valid") is False:
            return self.WEIGHTS["no_ssl"]
        return 0

    def _check_keywords(
        self, content_data: dict | None, security_data: dict | None
    ) -> int:
        """Check for suspicious keywords in URL or content.

        Args:
            content_data: Web scraper engine result dict, or None.
            security_data: Security analysis engine result dict, or None.

        Returns:
            Weight value if signal triggered, 0 otherwise.
        """
        if content_data and content_data.get("suspicious_keywords"):
            return self.WEIGHTS["suspicious_keywords"]
        if security_data and isinstance(security_data.get("phishing_detection"), dict):
            phishing = security_data["phishing_detection"]
            if phishing.get("heuristics_triggered"):
                return self.WEIGHTS["suspicious_keywords"]
        return 0

    def _check_headers(self, security_data: dict | None) -> int:
        """Check for missing security headers.

        Args:
            security_data: Security analysis engine result dict, or None.

        Returns:
            Weight value if signal triggered, 0 otherwise.
        """
        if security_data is None or "error" in security_data:
            return 0
        headers_missing = security_data.get("headers_missing")
        if headers_missing and len(headers_missing) >= 3:
            return self.WEIGHTS["missing_headers"]
        return 0

    def _check_asn(self, ip_data: dict | None) -> int:
        """Check if IP is hosted on a known abuse ASN.

        Args:
            ip_data: IP intel engine result dict, or None.

        Returns:
            Weight value if signal triggered, 0 otherwise.
        """
        if ip_data is None or "error" in ip_data:
            return 0
        if ip_data.get("abuse_asn") is True:
            return self.WEIGHTS["abuse_asn"]
        return 0

    def _check_redirects(self, redirect_data: dict | None) -> int:
        """Check for suspicious redirect patterns.

        Args:
            redirect_data: Redirect analysis engine result dict, or None.

        Returns:
            Weight value if signal triggered, 0 otherwise.
        """
        if redirect_data is None or "error" in redirect_data:
            return 0
        if redirect_data.get("suspicious") is True:
            return self.WEIGHTS["suspicious_redirects"]
        if redirect_data.get("cross_domain") is True:
            return self.WEIGHTS["suspicious_redirects"]
        if redirect_data.get("total_redirects", 0) > 5:
            return self.WEIGHTS["suspicious_redirects"]
        return 0

    def _check_domain_similarity(self, similarity_data: dict | None) -> int:
        """Check for homograph attacks or brand typosquatting.

        Args:
            similarity_data: Domain similarity engine result dict, or None.

        Returns:
            Weight value if signal triggered, 0 otherwise.
        """
        if similarity_data is None or "error" in similarity_data:
            return 0
        if similarity_data.get("homograph_detected") is True:
            return self.WEIGHTS["domain_similarity"]
        if similarity_data.get("similar_brands"):
            return self.WEIGHTS["domain_similarity"]
        return 0

    def _check_reputation(self, reputation_data: dict | None) -> int:
        """Check external reputation/threat database results.

        Args:
            reputation_data: Reputation engine result dict, or None.

        Returns:
            Weight value if signal triggered, 0 otherwise.
        """
        if reputation_data is None or "error" in reputation_data:
            return 0
        if reputation_data.get("blacklisted") is True:
            return 25
        return 0
