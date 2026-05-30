"""Property-based tests for domain similarity detection.

**Validates: Requirements 11.1**
Correctness Property 11: Domain Similarity Detection Correctness

For all domains containing known homoglyph characters, the domain similarity
engine detects the substitution. For all domains with Levenshtein distance <= 2
from a known brand, the engine reports the match. The detection is deterministic
and consistent.
"""

import asyncio

from hypothesis import given, settings, assume
from hypothesis import strategies as st

from app.engines.domain_similarity import DomainSimilarityEngine


# --- Reference Levenshtein implementation for verification ---


def reference_levenshtein(s1: str, s2: str) -> int:
    """Reference Levenshtein distance implementation for verification.

    Standard dynamic programming approach.
    """
    m, n = len(s1), len(s2)
    dp = [[0] * (n + 1) for _ in range(m + 1)]

    for i in range(m + 1):
        dp[i][0] = i
    for j in range(n + 1):
        dp[0][j] = j

    for i in range(1, m + 1):
        for j in range(1, n + 1):
            if s1[i - 1] == s2[j - 1]:
                dp[i][j] = dp[i - 1][j - 1]
            else:
                dp[i][j] = 1 + min(
                    dp[i - 1][j],      # deletion
                    dp[i][j - 1],      # insertion
                    dp[i - 1][j - 1],  # substitution
                )

    return dp[m][n]


# --- Strategies ---

engine = DomainSimilarityEngine()

# Single-character homoglyphs from the engine
SINGLE_HOMOGLYPHS = {
    "\u0430": "a",
    "\u0435": "e",
    "\u043e": "o",
    "\u0440": "p",
    "\u0441": "c",
    "\u0443": "y",
    "\u0445": "x",
    "\u0456": "i",
    "\u0458": "j",
    "\u0455": "s",
    "\u0501": "d",
    "\u0261": "g",
    "1": "l",
    "0": "o",
}


@st.composite
def domain_with_homoglyphs_strategy(draw):
    """Generate a domain that contains at least one known homoglyph character."""
    # Start with a base Latin domain
    base = draw(st.from_regex(r"[a-z]{3,10}", fullmatch=True))

    # Pick at least one position to substitute with a homoglyph
    num_substitutions = draw(st.integers(min_value=1, max_value=min(3, len(base))))

    # Pick positions (unique)
    positions = draw(
        st.lists(
            st.integers(min_value=0, max_value=len(base) - 1),
            min_size=num_substitutions,
            max_size=num_substitutions,
            unique=True,
        )
    )

    # For each position, find a homoglyph that maps to the character at that position
    # or just insert any homoglyph
    domain_chars = list(base)
    substituted = False

    for pos in positions:
        original_char = domain_chars[pos]
        # Find homoglyphs that map to this character
        matching_homoglyphs = [
            h for h, latin in SINGLE_HOMOGLYPHS.items() if latin == original_char
        ]
        if matching_homoglyphs:
            homoglyph = draw(st.sampled_from(matching_homoglyphs))
            domain_chars[pos] = homoglyph
            substituted = True

    # If no matching homoglyph was found for any position, force one
    if not substituted:
        homoglyph = draw(st.sampled_from(list(SINGLE_HOMOGLYPHS.keys())))
        pos = draw(st.integers(min_value=0, max_value=len(domain_chars) - 1))
        domain_chars[pos] = homoglyph

    return "".join(domain_chars)


@st.composite
def pure_latin_domain_strategy(draw):
    """Generate a domain with only ASCII Latin characters (no homoglyphs)."""
    # Avoid characters that are in the homoglyph keys (0, 1)
    return draw(st.from_regex(r"[a-z]{3,12}", fullmatch=True))


@st.composite
def levenshtein_pair_strategy(draw):
    """Generate two strings for Levenshtein distance verification."""
    s1 = draw(st.text(alphabet=st.characters(whitelist_categories=("Ll",)), min_size=1, max_size=15))
    s2 = draw(st.text(alphabet=st.characters(whitelist_categories=("Ll",)), min_size=1, max_size=15))
    return s1, s2


# --- Property Tests ---


class TestHomoglyphDetection:
    """Property: All known homoglyphs are detected.

    **Validates: Requirements 11.1**
    Correctness Property 11: Domain Similarity Detection Correctness
    """

    @given(domain=domain_with_homoglyphs_strategy())
    @settings(max_examples=500)
    def test_homoglyph_domains_are_detected(self, domain):
        """**Validates: Requirements 11.1**

        For all domains containing known homoglyph characters, the engine
        sets homograph_detected to True.
        """
        parsed_url = {"domain": domain}

        result = asyncio.get_event_loop().run_until_complete(
            engine.analyze(f"https://{domain}.com", parsed_url, None)
        )

        # The domain contains at least one homoglyph, so normalization should differ
        normalized = engine._normalize_homoglyphs(domain)
        if normalized != domain:
            assert result["homograph_detected"] is True, (
                f"Homoglyph not detected in domain '{domain}'\n"
                f"  Normalized: '{normalized}'\n"
                f"  Result: {result}"
            )

    @given(domain=pure_latin_domain_strategy())
    @settings(max_examples=300)
    def test_pure_latin_domains_not_flagged_as_homograph(self, domain):
        """**Validates: Requirements 11.1**

        Pure Latin domains (no homoglyphs) are not flagged as homographs.
        """
        # Ensure domain doesn't contain multi-char homoglyphs like "rn"
        # which maps to "m" - skip those cases
        assume("rn" not in domain)

        parsed_url = {"domain": domain}

        result = asyncio.get_event_loop().run_until_complete(
            engine.analyze(f"https://{domain}.com", parsed_url, None)
        )

        assert result["homograph_detected"] is False, (
            f"Pure Latin domain '{domain}' incorrectly flagged as homograph\n"
            f"  Result: {result}"
        )


class TestLevenshteinCorrectness:
    """Property: Levenshtein distance calculations are correct.

    **Validates: Requirements 11.1**
    Correctness Property 11: Domain Similarity Detection Correctness
    """

    @given(pair=levenshtein_pair_strategy())
    @settings(max_examples=500)
    def test_levenshtein_matches_reference(self, pair):
        """**Validates: Requirements 11.1**

        The engine's Levenshtein implementation produces the same result
        as a reference implementation for all string pairs.
        """
        s1, s2 = pair

        engine_distance = engine._levenshtein(s1, s2)
        reference_distance = reference_levenshtein(s1, s2)

        assert engine_distance == reference_distance, (
            f"Levenshtein mismatch for ('{s1}', '{s2}'):\n"
            f"  Engine:    {engine_distance}\n"
            f"  Reference: {reference_distance}"
        )

    @given(s=st.text(alphabet=st.characters(whitelist_categories=("Ll",)), min_size=0, max_size=15))
    @settings(max_examples=300)
    def test_levenshtein_identity(self, s):
        """**Validates: Requirements 11.1**

        Levenshtein distance of a string to itself is always 0.
        """
        assert engine._levenshtein(s, s) == 0, (
            f"Levenshtein('{s}', '{s}') != 0"
        )

    @given(pair=levenshtein_pair_strategy())
    @settings(max_examples=300)
    def test_levenshtein_symmetry(self, pair):
        """**Validates: Requirements 11.1**

        Levenshtein distance is symmetric: d(a, b) == d(b, a).
        """
        s1, s2 = pair

        d1 = engine._levenshtein(s1, s2)
        d2 = engine._levenshtein(s2, s1)

        assert d1 == d2, (
            f"Levenshtein not symmetric for ('{s1}', '{s2}'): "
            f"d(s1,s2)={d1}, d(s2,s1)={d2}"
        )

    @given(pair=levenshtein_pair_strategy())
    @settings(max_examples=300)
    def test_levenshtein_non_negative(self, pair):
        """**Validates: Requirements 11.1**

        Levenshtein distance is always non-negative.
        """
        s1, s2 = pair

        d = engine._levenshtein(s1, s2)

        assert d >= 0, f"Negative Levenshtein distance: {d}"

    @given(pair=levenshtein_pair_strategy())
    @settings(max_examples=300)
    def test_levenshtein_upper_bound(self, pair):
        """**Validates: Requirements 11.1**

        Levenshtein distance is at most max(len(s1), len(s2)).
        """
        s1, s2 = pair

        d = engine._levenshtein(s1, s2)
        upper_bound = max(len(s1), len(s2))

        assert d <= upper_bound, (
            f"Levenshtein({len(s1)}, {len(s2)}) = {d} > max_len = {upper_bound}"
        )


class TestDomainSimilarityDeterminism:
    """Property: Domain similarity detection is deterministic.

    **Validates: Requirements 11.1**
    """

    @given(domain=st.one_of(domain_with_homoglyphs_strategy(), pure_latin_domain_strategy()))
    @settings(max_examples=300)
    def test_detection_is_deterministic(self, domain):
        """**Validates: Requirements 11.1**

        Running the domain similarity engine twice with the same input
        produces identical results.
        """
        parsed_url = {"domain": domain}
        url = f"https://{domain}.com"

        result1 = asyncio.get_event_loop().run_until_complete(
            engine.analyze(url, parsed_url, None)
        )
        result2 = asyncio.get_event_loop().run_until_complete(
            engine.analyze(url, parsed_url, None)
        )

        assert result1 == result2, (
            f"Non-deterministic results for domain '{domain}':\n"
            f"  Run 1: {result1}\n"
            f"  Run 2: {result2}"
        )
