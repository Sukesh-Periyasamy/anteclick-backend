"""Tests for the DomainSimilarityEngine."""

import pytest

from app.engines.domain_similarity import DomainSimilarityEngine


@pytest.fixture
def engine():
    return DomainSimilarityEngine()


class TestDomainSimilarityEngine:
    """Unit tests for DomainSimilarityEngine."""

    def test_engine_name_and_timeout(self, engine):
        assert engine.name == "domain_similarity"
        assert engine.timeout == 1.0

    @pytest.mark.asyncio
    async def test_clean_domain_no_match(self, engine):
        """A domain unrelated to any brand should not flag."""
        parsed_url = {"domain": "randomsite"}
        result = await engine.analyze("https://randomsite.com", parsed_url, None)

        assert result["homograph_detected"] is False
        assert result["similar_brands"] == []
        assert result["confusable_chars"] == []
        assert result["levenshtein_matches"] == []

    @pytest.mark.asyncio
    async def test_exact_brand_not_flagged(self, engine):
        """Exact brand match (distance 0) should NOT be flagged."""
        parsed_url = {"domain": "paypal"}
        result = await engine.analyze("https://paypal.com", parsed_url, None)

        # Distance 0 means it IS the brand, not a lookalike
        assert "paypal" not in result["levenshtein_matches"]

    @pytest.mark.asyncio
    async def test_levenshtein_distance_1(self, engine):
        """Domain with 1 edit distance from a brand should be flagged."""
        parsed_url = {"domain": "paypol"}  # 1 edit from "paypal"
        result = await engine.analyze("https://paypol.com", parsed_url, None)

        assert "paypal" in result["levenshtein_matches"]
        brand_match = next(
            b for b in result["similar_brands"] if b["brand"] == "paypal"
        )
        assert brand_match["distance"] == 1

    @pytest.mark.asyncio
    async def test_levenshtein_distance_2(self, engine):
        """Domain with 2 edit distance from a brand should be flagged."""
        parsed_url = {"domain": "gogle"}  # 2 edits from "google" (missing o, missing o)
        result = await engine.analyze("https://gogle.com", parsed_url, None)

        assert "google" in result["levenshtein_matches"]

    @pytest.mark.asyncio
    async def test_levenshtein_distance_3_not_flagged(self, engine):
        """Domain with 3+ edit distance should NOT be flagged."""
        parsed_url = {"domain": "gog"}  # 3 edits from "google"
        result = await engine.analyze("https://gog.com", parsed_url, None)

        assert "google" not in result["levenshtein_matches"]

    @pytest.mark.asyncio
    async def test_homoglyph_detection_cyrillic_a(self, engine):
        """Cyrillic 'а' in domain should be detected as homoglyph."""
        # Use Cyrillic а (U+0430) instead of Latin a
        domain = "p\u0430ypal"  # "pаypal" with Cyrillic а
        parsed_url = {"domain": domain}
        result = await engine.analyze(f"https://{domain}.com", parsed_url, None)

        assert result["homograph_detected"] is True
        assert len(result["confusable_chars"]) == 1
        assert result["confusable_chars"][0]["original"] == "\u0430"
        assert result["confusable_chars"][0]["replacement"] == "a"

    @pytest.mark.asyncio
    async def test_homoglyph_detection_multiple_chars(self, engine):
        """Multiple Cyrillic substitutions should all be detected."""
        # "gооgle" with two Cyrillic о (U+043e)
        domain = "g\u043e\u043egle"
        parsed_url = {"domain": domain}
        result = await engine.analyze(f"https://{domain}.com", parsed_url, None)

        assert result["homograph_detected"] is True
        assert len(result["confusable_chars"]) == 2

    @pytest.mark.asyncio
    async def test_homoglyph_normalized_matches_brand(self, engine):
        """After normalizing homoglyphs, domain should match brand."""
        # "gооgle" with Cyrillic о → normalizes to "google" (distance 0, not flagged)
        domain = "g\u043e\u043egle"
        parsed_url = {"domain": domain}
        result = await engine.analyze(f"https://{domain}.com", parsed_url, None)

        assert result["homograph_detected"] is True
        # After normalization it becomes "google" exactly, distance 0 → not in matches
        assert "google" not in result["levenshtein_matches"]

    @pytest.mark.asyncio
    async def test_homoglyph_normalized_near_brand(self, engine):
        """Homoglyph domain that normalizes to near-brand should flag both."""
        # "p\u0430ypol" → normalizes to "paypol" which is distance 1 from "paypal"
        domain = "p\u0430ypol"
        parsed_url = {"domain": domain}
        result = await engine.analyze(f"https://{domain}.com", parsed_url, None)

        assert result["homograph_detected"] is True
        assert "paypal" in result["levenshtein_matches"]

    @pytest.mark.asyncio
    async def test_empty_domain(self, engine):
        """Empty domain should not crash."""
        parsed_url = {"domain": ""}
        result = await engine.analyze("https://example.com", parsed_url, None)

        assert result["homograph_detected"] is False
        assert result["similar_brands"] == []

    @pytest.mark.asyncio
    async def test_missing_domain_key(self, engine):
        """Missing domain key in parsed_url should not crash."""
        parsed_url = {}
        result = await engine.analyze("https://example.com", parsed_url, None)

        assert result["homograph_detected"] is False
        assert result["similar_brands"] == []

    @pytest.mark.asyncio
    async def test_rn_homoglyph_detection(self, engine):
        """'rn' sequence that looks like 'm' should be detected."""
        # "arnazon" contains "rn" which looks like "m" → normalizes to "amazon"
        domain = "arnazon"
        parsed_url = {"domain": domain}
        result = await engine.analyze(f"https://{domain}.com", parsed_url, None)

        assert result["homograph_detected"] is True
        assert any(
            c["original"] == "rn" and c["replacement"] == "m"
            for c in result["confusable_chars"]
        )

    @pytest.mark.asyncio
    async def test_rn_homoglyph_brand_match(self, engine):
        """'arnazon' normalizes to 'amazon' (distance 0, not flagged as similar)."""
        domain = "arnazon"
        parsed_url = {"domain": domain}
        result = await engine.analyze(f"https://{domain}.com", parsed_url, None)

        # After normalization "arnazon" → "amazon" (exact match, distance 0)
        assert result["homograph_detected"] is True
        assert "amazon" not in result["levenshtein_matches"]

    @pytest.mark.asyncio
    async def test_digit_zero_homoglyph(self, engine):
        """Digit '0' should be detected as homoglyph for 'o'."""
        domain = "g00gle"
        parsed_url = {"domain": domain}
        result = await engine.analyze(f"https://{domain}.com", parsed_url, None)

        assert result["homograph_detected"] is True
        assert any(
            c["original"] == "0" and c["replacement"] == "o"
            for c in result["confusable_chars"]
        )
        # Normalizes to "google" (distance 0)
        assert "google" not in result["levenshtein_matches"]

    @pytest.mark.asyncio
    async def test_digit_one_homoglyph(self, engine):
        """Digit '1' should be detected as homoglyph for 'l'."""
        domain = "paypa1"
        parsed_url = {"domain": domain}
        result = await engine.analyze(f"https://{domain}.com", parsed_url, None)

        assert result["homograph_detected"] is True
        assert any(
            c["original"] == "1" and c["replacement"] == "l"
            for c in result["confusable_chars"]
        )
        # Normalizes to "paypal" (distance 0)
        assert "paypal" not in result["levenshtein_matches"]

    @pytest.mark.asyncio
    async def test_confusable_chars_have_position(self, engine):
        """Each confusable char entry should include its position."""
        domain = "p\u0430yp\u0430l"  # Two Cyrillic а at positions 1 and 4
        parsed_url = {"domain": domain}
        result = await engine.analyze(f"https://{domain}.com", parsed_url, None)

        positions = [c["position"] for c in result["confusable_chars"]]
        assert 1 in positions
        assert 4 in positions


class TestLevenshtein:
    """Unit tests for the Levenshtein distance function."""

    def test_identical_strings(self, engine):
        assert engine._levenshtein("hello", "hello") == 0

    def test_empty_strings(self, engine):
        assert engine._levenshtein("", "") == 0

    def test_one_empty(self, engine):
        assert engine._levenshtein("abc", "") == 3
        assert engine._levenshtein("", "abc") == 3

    def test_single_insertion(self, engine):
        assert engine._levenshtein("abc", "abcd") == 1

    def test_single_deletion(self, engine):
        assert engine._levenshtein("abcd", "abc") == 1

    def test_single_substitution(self, engine):
        assert engine._levenshtein("abc", "axc") == 1

    def test_symmetric(self, engine):
        assert engine._levenshtein("kitten", "sitting") == engine._levenshtein(
            "sitting", "kitten"
        )

    def test_known_distance(self, engine):
        # "kitten" → "sitting" requires 3 edits
        assert engine._levenshtein("kitten", "sitting") == 3


class TestNormalizeHomoglyphs:
    """Unit tests for homoglyph normalization."""

    def test_no_homoglyphs(self, engine):
        assert engine._normalize_homoglyphs("google") == "google"

    def test_cyrillic_a(self, engine):
        assert engine._normalize_homoglyphs("\u0430bc") == "abc"

    def test_multiple_homoglyphs(self, engine):
        # Cyrillic а, е, о
        result = engine._normalize_homoglyphs("\u0430\u0435\u043e")
        assert result == "aeo"

    def test_digit_substitutions(self, engine):
        assert engine._normalize_homoglyphs("g00gle") == "google"
        assert engine._normalize_homoglyphs("paypa1") == "paypal"

    def test_rn_to_m(self, engine):
        """Multi-character 'rn' should normalize to 'm'."""
        assert engine._normalize_homoglyphs("arnazon") == "amazon"

    def test_rn_multiple_occurrences(self, engine):
        """Multiple 'rn' sequences should all be normalized."""
        assert engine._normalize_homoglyphs("rnrn") == "mm"
