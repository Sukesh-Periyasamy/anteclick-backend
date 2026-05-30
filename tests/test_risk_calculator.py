"""Tests for the RiskCalculator class."""

import pytest

from app.scoring.risk_calculator import RiskCalculator


@pytest.fixture
def calculator():
    """Create a RiskCalculator instance for testing."""
    return RiskCalculator()


class TestWeights:
    """Tests for the WEIGHTS configuration."""

    def test_weights_has_expected_keys(self, calculator):
        """WEIGHTS dict contains all expected signal keys."""
        expected_keys = {
            "new_domain",
            "no_ssl",
            "suspicious_keywords",
            "missing_headers",
            "abuse_asn",
            "suspicious_redirects",
            "domain_similarity",
        }
        assert set(calculator.WEIGHTS.keys()) == expected_keys

    def test_weights_values(self, calculator):
        """WEIGHTS dict has correct values for each signal."""
        assert calculator.WEIGHTS["new_domain"] == 30
        assert calculator.WEIGHTS["no_ssl"] == 20
        assert calculator.WEIGHTS["suspicious_keywords"] == 15
        assert calculator.WEIGHTS["missing_headers"] == 10
        assert calculator.WEIGHTS["abuse_asn"] == 15
        assert calculator.WEIGHTS["suspicious_redirects"] == 15
        assert calculator.WEIGHTS["domain_similarity"] == 20

    def test_total_weight_exceeds_100(self, calculator):
        """Sum of all weights exceeds 100, requiring clamping."""
        total = sum(calculator.WEIGHTS.values())
        assert total > 100


class TestClassifications:
    """Tests for the CLASSIFICATIONS configuration."""

    def test_classifications_structure(self, calculator):
        """CLASSIFICATIONS is a list of (threshold, label) tuples."""
        assert calculator.CLASSIFICATIONS == [
            (30, "Safe"),
            (60, "Warning"),
            (100, "Dangerous"),
        ]


class TestCalculate:
    """Tests for the calculate() method."""

    def test_empty_report_returns_ssl_weight(self, calculator):
        """An empty report triggers no_ssl (ssl=None means no SSL) returning 20."""
        assert calculator.calculate({}) == 20

    def test_none_values_return_zero(self, calculator):
        """Report with all None engine results returns score 20 (ssl=None triggers no_ssl)."""
        report = {
            "whois": None,
            "ssl": None,
            "content": None,
            "security": None,
            "ip": None,
            "redirects": None,
            "domain_similarity": None,
            "reputation": None,
        }
        # ssl=None triggers no_ssl weight (20)
        assert calculator.calculate(report) == 20

    def test_score_is_integer(self, calculator):
        """calculate() always returns an integer."""
        result = calculator.calculate({"ssl": {"valid": True}})
        assert isinstance(result, int)

    def test_score_clamped_to_100(self, calculator):
        """Score never exceeds 100 even if all signals trigger."""
        report = {
            "whois": {"domain_age_days": 5},
            "ssl": None,
            "content": {"suspicious_keywords": ["login"]},
            "security": {"headers_missing": ["HSTS", "CSP", "X-Frame-Options"]},
            "ip": {"abuse_asn": True},
            "redirects": {"suspicious": True},
            "domain_similarity": {"homograph_detected": True, "similar_brands": []},
            "reputation": {"blacklisted": True},
        }
        result = calculator.calculate(report)
        assert result <= 100

    def test_score_never_negative(self, calculator):
        """Score is never negative."""
        result = calculator.calculate({"ssl": {"valid": True}})
        assert result >= 0


class TestClassify:
    """Tests for the classify() method."""

    def test_score_zero_is_safe(self, calculator):
        """Score 0 is classified as Safe."""
        assert calculator.classify(0) == "Safe"

    def test_score_30_is_safe(self, calculator):
        """Score 30 (boundary) is classified as Safe."""
        assert calculator.classify(30) == "Safe"

    def test_score_31_is_warning(self, calculator):
        """Score 31 is classified as Warning."""
        assert calculator.classify(31) == "Warning"

    def test_score_60_is_warning(self, calculator):
        """Score 60 (boundary) is classified as Warning."""
        assert calculator.classify(60) == "Warning"

    def test_score_61_is_dangerous(self, calculator):
        """Score 61 is classified as Dangerous."""
        assert calculator.classify(61) == "Dangerous"

    def test_score_100_is_dangerous(self, calculator):
        """Score 100 is classified as Dangerous."""
        assert calculator.classify(100) == "Dangerous"

    def test_score_above_100_is_dangerous(self, calculator):
        """Score above 100 still classifies as Dangerous."""
        assert calculator.classify(150) == "Dangerous"

    def test_all_safe_range(self, calculator):
        """All scores 0-30 classify as Safe."""
        for score in range(0, 31):
            assert calculator.classify(score) == "Safe"

    def test_all_warning_range(self, calculator):
        """All scores 31-60 classify as Warning."""
        for score in range(31, 61):
            assert calculator.classify(score) == "Warning"

    def test_all_dangerous_range(self, calculator):
        """All scores 61-100 classify as Dangerous."""
        for score in range(61, 101):
            assert calculator.classify(score) == "Dangerous"


class TestCheckDomainAge:
    """Tests for _check_domain_age() method."""

    def test_none_returns_zero(self, calculator):
        """None whois_data returns 0."""
        assert calculator._check_domain_age(None) == 0

    def test_error_key_returns_zero(self, calculator):
        """whois_data with 'error' key returns 0."""
        assert calculator._check_domain_age({"error": "timeout"}) == 0

    def test_no_domain_age_days_returns_zero(self, calculator):
        """whois_data without domain_age_days returns 0."""
        assert calculator._check_domain_age({"registrar": "example"}) == 0

    def test_old_domain_returns_zero(self, calculator):
        """Domain age >= 30 days returns 0."""
        assert calculator._check_domain_age({"domain_age_days": 30}) == 0
        assert calculator._check_domain_age({"domain_age_days": 365}) == 0

    def test_new_domain_returns_weight(self, calculator):
        """Domain age < 30 days returns new_domain weight (30)."""
        assert calculator._check_domain_age({"domain_age_days": 29}) == 30
        assert calculator._check_domain_age({"domain_age_days": 0}) == 30
        assert calculator._check_domain_age({"domain_age_days": 1}) == 30


class TestCheckSsl:
    """Tests for _check_ssl() method."""

    def test_none_returns_weight(self, calculator):
        """None ssl_data means no SSL, returns no_ssl weight (20)."""
        assert calculator._check_ssl(None) == 20

    def test_error_key_returns_weight(self, calculator):
        """ssl_data with 'error' key returns no_ssl weight (20)."""
        assert calculator._check_ssl({"error": "connection failed"}) == 20

    def test_invalid_ssl_returns_weight(self, calculator):
        """ssl_data with valid=False returns no_ssl weight (20)."""
        assert calculator._check_ssl({"valid": False}) == 20

    def test_valid_ssl_returns_zero(self, calculator):
        """ssl_data with valid=True returns 0."""
        assert calculator._check_ssl({"valid": True}) == 0

    def test_ssl_present_no_valid_key_returns_zero(self, calculator):
        """ssl_data without 'valid' key and no error returns 0."""
        assert calculator._check_ssl({"issuer": "Let's Encrypt"}) == 0


class TestCheckKeywords:
    """Tests for _check_keywords() method."""

    def test_both_none_returns_zero(self, calculator):
        """Both None returns 0."""
        assert calculator._check_keywords(None, None) == 0

    def test_empty_dicts_returns_zero(self, calculator):
        """Empty dicts return 0."""
        assert calculator._check_keywords({}, {}) == 0

    def test_suspicious_keywords_in_content(self, calculator):
        """content_data with suspicious_keywords list returns weight (15)."""
        content = {"suspicious_keywords": ["login", "verify"]}
        assert calculator._check_keywords(content, None) == 15

    def test_empty_suspicious_keywords_returns_zero(self, calculator):
        """content_data with empty suspicious_keywords list returns 0."""
        content = {"suspicious_keywords": []}
        assert calculator._check_keywords(content, None) == 0

    def test_phishing_detection_in_security(self, calculator):
        """security_data with phishing_detection heuristics returns weight (15)."""
        security = {
            "phishing_detection": {
                "heuristics_triggered": [{"name": "suspicious_keyword"}]
            }
        }
        assert calculator._check_keywords(None, security) == 15

    def test_phishing_detection_empty_heuristics(self, calculator):
        """security_data with empty heuristics_triggered returns 0."""
        security = {
            "phishing_detection": {
                "heuristics_triggered": []
            }
        }
        assert calculator._check_keywords(None, security) == 0


class TestCheckHeaders:
    """Tests for _check_headers() method."""

    def test_none_returns_zero(self, calculator):
        """None security_data returns 0."""
        assert calculator._check_headers(None) == 0

    def test_error_key_returns_zero(self, calculator):
        """security_data with 'error' key returns 0."""
        assert calculator._check_headers({"error": "timeout"}) == 0

    def test_few_missing_headers_returns_zero(self, calculator):
        """Less than 3 missing headers returns 0."""
        assert calculator._check_headers({"headers_missing": ["HSTS", "CSP"]}) == 0

    def test_three_or_more_missing_headers_returns_weight(self, calculator):
        """3+ missing headers returns missing_headers weight (10)."""
        data = {"headers_missing": ["HSTS", "CSP", "X-Frame-Options"]}
        assert calculator._check_headers(data) == 10

    def test_no_headers_missing_key_returns_zero(self, calculator):
        """security_data without headers_missing key returns 0."""
        assert calculator._check_headers({"headers_present": ["HSTS"]}) == 0


class TestCheckAsn:
    """Tests for _check_asn() method."""

    def test_none_returns_zero(self, calculator):
        """None ip_data returns 0."""
        assert calculator._check_asn(None) == 0

    def test_error_key_returns_zero(self, calculator):
        """ip_data with 'error' key returns 0."""
        assert calculator._check_asn({"error": "lookup failed"}) == 0

    def test_abuse_asn_true_returns_weight(self, calculator):
        """ip_data with abuse_asn=True returns abuse_asn weight (15)."""
        assert calculator._check_asn({"abuse_asn": True}) == 15

    def test_abuse_asn_false_returns_zero(self, calculator):
        """ip_data with abuse_asn=False returns 0."""
        assert calculator._check_asn({"abuse_asn": False}) == 0

    def test_no_abuse_asn_key_returns_zero(self, calculator):
        """ip_data without abuse_asn key returns 0."""
        assert calculator._check_asn({"asn": "AS12345"}) == 0


class TestCheckRedirects:
    """Tests for _check_redirects() method."""

    def test_none_returns_zero(self, calculator):
        """None redirect_data returns 0."""
        assert calculator._check_redirects(None) == 0

    def test_error_key_returns_zero(self, calculator):
        """redirect_data with 'error' key returns 0."""
        assert calculator._check_redirects({"error": "timeout"}) == 0

    def test_suspicious_true_returns_weight(self, calculator):
        """redirect_data with suspicious=True returns weight (15)."""
        assert calculator._check_redirects({"suspicious": True}) == 15

    def test_cross_domain_true_returns_weight(self, calculator):
        """redirect_data with cross_domain=True returns weight (15)."""
        assert calculator._check_redirects({"cross_domain": True}) == 15

    def test_many_redirects_returns_weight(self, calculator):
        """redirect_data with total_redirects > 5 returns weight (15)."""
        assert calculator._check_redirects({"total_redirects": 6}) == 15

    def test_normal_redirects_returns_zero(self, calculator):
        """redirect_data with no suspicious signals returns 0."""
        data = {"suspicious": False, "cross_domain": False, "total_redirects": 2}
        assert calculator._check_redirects(data) == 0


class TestCheckDomainSimilarity:
    """Tests for _check_domain_similarity() method."""

    def test_none_returns_zero(self, calculator):
        """None similarity_data returns 0."""
        assert calculator._check_domain_similarity(None) == 0

    def test_error_key_returns_zero(self, calculator):
        """similarity_data with 'error' key returns 0."""
        assert calculator._check_domain_similarity({"error": "failed"}) == 0

    def test_homograph_detected_returns_weight(self, calculator):
        """similarity_data with homograph_detected=True returns weight (20)."""
        data = {"homograph_detected": True, "similar_brands": []}
        assert calculator._check_domain_similarity(data) == 20

    def test_similar_brands_returns_weight(self, calculator):
        """similarity_data with similar_brands entries returns weight (20)."""
        data = {"homograph_detected": False, "similar_brands": [{"brand": "paypal", "distance": 1}]}
        assert calculator._check_domain_similarity(data) == 20

    def test_no_matches_returns_zero(self, calculator):
        """similarity_data with no matches returns 0."""
        data = {"homograph_detected": False, "similar_brands": []}
        assert calculator._check_domain_similarity(data) == 0


class TestCheckReputation:
    """Tests for _check_reputation() method."""

    def test_none_returns_zero(self, calculator):
        """None reputation_data returns 0."""
        assert calculator._check_reputation(None) == 0

    def test_error_key_returns_zero(self, calculator):
        """reputation_data with 'error' key returns 0."""
        assert calculator._check_reputation({"error": "service unavailable"}) == 0

    def test_blacklisted_true_returns_25(self, calculator):
        """reputation_data with blacklisted=True returns 25."""
        assert calculator._check_reputation({"blacklisted": True}) == 25

    def test_blacklisted_false_returns_zero(self, calculator):
        """reputation_data with blacklisted=False returns 0."""
        assert calculator._check_reputation({"blacklisted": False}) == 0

    def test_no_blacklisted_key_returns_zero(self, calculator):
        """reputation_data without blacklisted key returns 0."""
        assert calculator._check_reputation({"services_checked": 4}) == 0


class TestCalculateIntegration:
    """Integration tests for calculate() with real signal check methods."""

    def test_all_signals_triggered_clamped_to_100(self, calculator):
        """When all signals trigger, score is clamped to 100."""
        report = {
            "whois": {"domain_age_days": 5},
            "ssl": None,
            "content": {"suspicious_keywords": ["login"]},
            "security": {"headers_missing": ["HSTS", "CSP", "X-Frame-Options"]},
            "ip": {"abuse_asn": True},
            "redirects": {"suspicious": True},
            "domain_similarity": {"homograph_detected": True, "similar_brands": []},
            "reputation": {"blacklisted": True},
        }
        result = calculator.calculate(report)
        assert result == 100

    def test_single_signal_new_domain(self, calculator):
        """Only new domain signal triggers, score is 30."""
        report = {
            "whois": {"domain_age_days": 10},
            "ssl": {"valid": True},
        }
        result = calculator.calculate(report)
        assert result == 30

    def test_no_ssl_signal(self, calculator):
        """Only no SSL signal triggers, score is 20."""
        report = {
            "ssl": None,
            "whois": {"domain_age_days": 365},
        }
        result = calculator.calculate(report)
        assert result == 20

    def test_multiple_signals_additive(self, calculator):
        """Multiple signals add up correctly."""
        report = {
            "whois": {"domain_age_days": 5},  # +30
            "ssl": {"valid": False},           # +20
            "content": None,
            "security": None,
            "ip": None,
            "redirects": None,
            "domain_similarity": None,
            "reputation": None,
        }
        result = calculator.calculate(report)
        assert result == 50
