"""Tests for the PhishingDetectionEngine."""

import pytest

from app.engines.phishing_detection import PhishingDetectionEngine


@pytest.fixture
def engine():
    return PhishingDetectionEngine()


class TestPhishingDetectionEngine:
    """Unit tests for PhishingDetectionEngine."""

    def test_engine_name_and_timeout(self, engine):
        assert engine.name == "phishing_detection"
        assert engine.timeout == 1.0

    @pytest.mark.asyncio
    async def test_clean_url_no_heuristics(self, engine):
        """A clean URL should trigger no heuristics."""
        parsed_url = {"domain": "example", "registered_domain": "example.com", "suffix": "com"}
        result = await engine.analyze("https://example.com", parsed_url, None)

        assert result["heuristics_triggered"] == []
        assert result["total_score"] == 0
        assert result["phishing_probability"] == "low"
        assert result["details"]["new_domain"] is False
        assert result["details"]["suspicious_keywords_found"] == []
        assert result["details"]["homograph_detected"] is False
        assert result["details"]["is_url_shortener"] is False

    # --- Domain Age Tests ---

    @pytest.mark.asyncio
    async def test_new_domain_triggers_heuristic(self, engine):
        """Domain younger than 30 days should trigger new_domain heuristic."""
        parsed_url = {"domain": "newsite", "domain_age_days": 5}
        result = await engine.analyze("https://newsite.com", parsed_url, None)

        assert result["details"]["new_domain"] is True
        triggered_names = [h["name"] for h in result["heuristics_triggered"]]
        assert "new_domain" in triggered_names
        heuristic = next(h for h in result["heuristics_triggered"] if h["name"] == "new_domain")
        assert heuristic["score_contribution"] == 30

    @pytest.mark.asyncio
    async def test_domain_age_exactly_30_not_triggered(self, engine):
        """Domain exactly 30 days old should NOT trigger new_domain."""
        parsed_url = {"domain": "site", "domain_age_days": 30}
        result = await engine.analyze("https://site.com", parsed_url, None)

        assert result["details"]["new_domain"] is False
        triggered_names = [h["name"] for h in result["heuristics_triggered"]]
        assert "new_domain" not in triggered_names

    @pytest.mark.asyncio
    async def test_domain_age_29_triggers(self, engine):
        """Domain 29 days old should trigger new_domain."""
        parsed_url = {"domain": "site", "domain_age_days": 29}
        result = await engine.analyze("https://site.com", parsed_url, None)

        assert result["details"]["new_domain"] is True

    @pytest.mark.asyncio
    async def test_domain_age_missing_not_triggered(self, engine):
        """Missing domain_age_days should NOT trigger new_domain."""
        parsed_url = {"domain": "site"}
        result = await engine.analyze("https://site.com", parsed_url, None)

        assert result["details"]["new_domain"] is False

    @pytest.mark.asyncio
    async def test_domain_age_zero_triggers(self, engine):
        """Domain age 0 days should trigger new_domain."""
        parsed_url = {"domain": "site", "domain_age_days": 0}
        result = await engine.analyze("https://site.com", parsed_url, None)

        assert result["details"]["new_domain"] is True

    # --- Suspicious Keywords Tests ---

    @pytest.mark.asyncio
    async def test_suspicious_keyword_login(self, engine):
        """URL containing 'login' should trigger suspicious_keyword."""
        parsed_url = {"domain": "example"}
        result = await engine.analyze("https://example.com/login", parsed_url, None)

        assert "login" in result["details"]["suspicious_keywords_found"]
        triggered_names = [h["name"] for h in result["heuristics_triggered"]]
        assert "suspicious_keyword" in triggered_names

    @pytest.mark.asyncio
    async def test_suspicious_keyword_score_counted_once(self, engine):
        """Multiple keywords should only add +15 once."""
        parsed_url = {"domain": "example"}
        url = "https://example.com/login/verify/password/account"
        result = await engine.analyze(url, parsed_url, None)

        keyword_heuristics = [h for h in result["heuristics_triggered"] if h["name"] == "suspicious_keyword"]
        assert len(keyword_heuristics) == 1
        assert keyword_heuristics[0]["score_contribution"] == 15

    @pytest.mark.asyncio
    async def test_suspicious_keywords_all_found_listed(self, engine):
        """All matching keywords should be listed in details."""
        parsed_url = {"domain": "example"}
        url = "https://example.com/login/verify/password"
        result = await engine.analyze(url, parsed_url, None)

        found = result["details"]["suspicious_keywords_found"]
        assert "login" in found
        assert "verify" in found
        assert "password" in found

    @pytest.mark.asyncio
    async def test_suspicious_keyword_case_insensitive(self, engine):
        """Keyword matching should be case-insensitive."""
        parsed_url = {"domain": "example"}
        result = await engine.analyze("https://example.com/LOGIN", parsed_url, None)

        assert "login" in result["details"]["suspicious_keywords_found"]

    @pytest.mark.asyncio
    async def test_no_suspicious_keywords(self, engine):
        """URL without suspicious keywords should not trigger."""
        parsed_url = {"domain": "example"}
        result = await engine.analyze("https://example.com/about", parsed_url, None)

        assert result["details"]["suspicious_keywords_found"] == []

    # --- Homograph Detection Tests ---

    @pytest.mark.asyncio
    async def test_homograph_cyrillic_detected(self, engine):
        """Domain with Cyrillic characters should trigger homograph_domain."""
        parsed_url = {"domain": "g\u043e\u043egle"}  # Cyrillic о
        result = await engine.analyze("https://gооgle.com", parsed_url, None)

        assert result["details"]["homograph_detected"] is True
        triggered_names = [h["name"] for h in result["heuristics_triggered"]]
        assert "homograph_domain" in triggered_names
        heuristic = next(h for h in result["heuristics_triggered"] if h["name"] == "homograph_domain")
        assert heuristic["score_contribution"] == 20

    @pytest.mark.asyncio
    async def test_homograph_ascii_only_not_triggered(self, engine):
        """Domain with only ASCII characters should NOT trigger homograph."""
        parsed_url = {"domain": "google"}
        result = await engine.analyze("https://google.com", parsed_url, None)

        assert result["details"]["homograph_detected"] is False

    @pytest.mark.asyncio
    async def test_homograph_empty_domain(self, engine):
        """Empty domain should not trigger homograph."""
        parsed_url = {"domain": ""}
        result = await engine.analyze("https://example.com", parsed_url, None)

        assert result["details"]["homograph_detected"] is False

    # --- URL Shortener Tests ---

    @pytest.mark.asyncio
    async def test_url_shortener_bitly(self, engine):
        """bit.ly should be detected as URL shortener."""
        parsed_url = {"domain": "bit", "registered_domain": "bit.ly", "suffix": "ly"}
        result = await engine.analyze("https://bit.ly/abc123", parsed_url, None)

        assert result["details"]["is_url_shortener"] is True
        triggered_names = [h["name"] for h in result["heuristics_triggered"]]
        assert "url_shortener" in triggered_names
        heuristic = next(h for h in result["heuristics_triggered"] if h["name"] == "url_shortener")
        assert heuristic["score_contribution"] == 10

    @pytest.mark.asyncio
    async def test_url_shortener_tinyurl(self, engine):
        """tinyurl.com should be detected as URL shortener."""
        parsed_url = {"domain": "tinyurl", "registered_domain": "tinyurl.com", "suffix": "com"}
        result = await engine.analyze("https://tinyurl.com/abc", parsed_url, None)

        assert result["details"]["is_url_shortener"] is True

    @pytest.mark.asyncio
    async def test_url_shortener_short_io(self, engine):
        """short.io should be detected as URL shortener."""
        parsed_url = {"domain": "short", "registered_domain": "short.io", "suffix": "io"}
        result = await engine.analyze("https://short.io/abc", parsed_url, None)

        assert result["details"]["is_url_shortener"] is True

    @pytest.mark.asyncio
    async def test_non_shortener_domain(self, engine):
        """Regular domain should NOT be detected as URL shortener."""
        parsed_url = {"domain": "example", "registered_domain": "example.com", "suffix": "com"}
        result = await engine.analyze("https://example.com", parsed_url, None)

        assert result["details"]["is_url_shortener"] is False

    # --- Phishing Probability Tests ---

    @pytest.mark.asyncio
    async def test_probability_high(self, engine):
        """Score >= 50 should result in 'high' probability."""
        # new_domain (30) + homograph (20) = 50
        parsed_url = {"domain": "g\u043e\u043egle", "domain_age_days": 5}
        result = await engine.analyze("https://gооgle.com", parsed_url, None)

        assert result["total_score"] >= 50
        assert result["phishing_probability"] == "high"

    @pytest.mark.asyncio
    async def test_probability_medium(self, engine):
        """Score >= 25 but < 50 should result in 'medium' probability."""
        # new_domain (30) = 30
        parsed_url = {"domain": "example", "registered_domain": "example.com", "suffix": "com", "domain_age_days": 10}
        result = await engine.analyze("https://example.com/about", parsed_url, None)

        assert result["total_score"] == 30
        assert result["phishing_probability"] == "medium"

    @pytest.mark.asyncio
    async def test_probability_low(self, engine):
        """Score < 25 should result in 'low' probability."""
        # Only suspicious_keyword (15) = 15
        parsed_url = {"domain": "example", "registered_domain": "example.com", "suffix": "com"}
        result = await engine.analyze("https://example.com/login", parsed_url, None)

        assert result["total_score"] == 15
        assert result["phishing_probability"] == "low"

    # --- Total Score Tests ---

    @pytest.mark.asyncio
    async def test_total_score_all_heuristics(self, engine):
        """All heuristics triggered should sum correctly."""
        # new_domain (30) + suspicious_keyword (15) + homograph (20) + url_shortener (10) = 75
        parsed_url = {
            "domain": "b\u0456t",  # non-ASCII (Cyrillic і)
            "registered_domain": "bit.ly",
            "suffix": "ly",
            "domain_age_days": 1,
        }
        result = await engine.analyze("https://bit.ly/login", parsed_url, None)

        assert result["total_score"] == 75
        assert result["phishing_probability"] == "high"

    # --- Return Structure Tests ---

    @pytest.mark.asyncio
    async def test_return_structure(self, engine):
        """Result should have the expected keys."""
        parsed_url = {"domain": "example"}
        result = await engine.analyze("https://example.com", parsed_url, None)

        assert "heuristics_triggered" in result
        assert "total_score" in result
        assert "phishing_probability" in result
        assert "details" in result
        assert isinstance(result["heuristics_triggered"], list)
        assert isinstance(result["total_score"], int)
        assert isinstance(result["phishing_probability"], str)
        assert isinstance(result["details"], dict)

    @pytest.mark.asyncio
    async def test_heuristic_entry_structure(self, engine):
        """Each heuristic entry should have name, description, score_contribution."""
        parsed_url = {"domain": "example", "domain_age_days": 5}
        result = await engine.analyze("https://example.com", parsed_url, None)

        for heuristic in result["heuristics_triggered"]:
            assert "name" in heuristic
            assert "description" in heuristic
            assert "score_contribution" in heuristic
