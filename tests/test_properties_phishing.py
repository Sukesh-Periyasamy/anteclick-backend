"""Property-based tests for phishing heuristic determinism.

**Validates: Requirements 11.1, 11.2**
Correctness Property 6: Phishing Heuristic Determinism

For all URLs, the phishing detection produces deterministic results: the same
URL always triggers the same set of heuristics. Each triggered heuristic is
recorded with its score contribution.
"""

import asyncio

from hypothesis import given, settings
from hypothesis import strategies as st

from app.engines.phishing_detection import PhishingDetectionEngine


# --- Strategies for generating URLs and parsed_url dicts ---

# Generate domain names that may contain suspicious keywords or homoglyphs
domains = st.one_of(
    st.from_regex(r"[a-z][a-z0-9]{2,12}", fullmatch=True),
    st.sampled_from([
        "login-verify", "paypal-secure", "account-update",
        "google", "example", "mybank", "netflix-login",
    ]),
)

subdomains = st.one_of(
    st.just(""),
    st.just("www"),
    st.from_regex(r"[a-z]{2,8}", fullmatch=True),
)

suffixes = st.sampled_from(["com", "org", "net", "io", "xyz", "info"])

# Paths that may contain suspicious keywords
paths = st.one_of(
    st.just(""),
    st.just("/"),
    st.from_regex(r"/[a-z0-9/]{1,30}", fullmatch=True),
    st.sampled_from([
        "/login", "/verify-account", "/secure/update",
        "/password-reset", "/signin", "/confirm",
    ]),
)

# Domain age (may or may not trigger new_domain heuristic)
domain_ages = st.one_of(
    st.none(),
    st.integers(min_value=0, max_value=365),
)


@st.composite
def url_and_parsed_strategy(draw):
    """Generate a URL and its corresponding parsed_url dict."""
    domain = draw(domains)
    subdomain = draw(subdomains)
    suffix = draw(suffixes)
    path = draw(paths)
    domain_age = draw(domain_ages)

    registered_domain = f"{domain}.{suffix}"
    if subdomain:
        host = f"{subdomain}.{registered_domain}"
    else:
        host = registered_domain

    url = f"https://{host}{path}"

    parsed_url = {
        "domain": domain,
        "subdomain": subdomain,
        "suffix": suffix,
        "registered_domain": registered_domain,
        "url": url,
    }

    if domain_age is not None:
        parsed_url["domain_age_days"] = domain_age

    return url, parsed_url


@st.composite
def url_with_homoglyphs_strategy(draw):
    """Generate URLs with potential homoglyph characters in domain."""
    # Mix of ASCII and non-ASCII characters that look like Latin letters
    homoglyph_chars = [
        "\u0430",  # Cyrillic а (looks like Latin a)
        "\u0435",  # Cyrillic е (looks like Latin e)
        "\u043e",  # Cyrillic о (looks like Latin o)
    ]

    base_domain = draw(st.from_regex(r"[a-z]{3,8}", fullmatch=True))
    # Optionally inject a homoglyph
    inject = draw(st.booleans())
    if inject and len(base_domain) > 1:
        pos = draw(st.integers(min_value=0, max_value=len(base_domain) - 1))
        char = draw(st.sampled_from(homoglyph_chars))
        domain = base_domain[:pos] + char + base_domain[pos + 1:]
    else:
        domain = base_domain

    suffix = draw(suffixes)
    registered_domain = f"{domain}.{suffix}"
    url = f"https://{registered_domain}"

    parsed_url = {
        "domain": domain,
        "subdomain": "",
        "suffix": suffix,
        "registered_domain": registered_domain,
        "url": url,
    }

    return url, parsed_url


# --- Property Tests ---

engine = PhishingDetectionEngine()


class TestPhishingHeuristicDeterminism:
    """Property: Same URL always triggers same heuristics.

    **Validates: Requirements 11.1, 11.2**
    Correctness Property 6: Phishing Heuristic Determinism
    """

    @given(url_parsed=url_and_parsed_strategy())
    @settings(max_examples=500)
    def test_same_input_produces_identical_results(self, url_parsed):
        """**Validates: Requirements 11.1, 11.2**

        Running the phishing engine twice with the same input produces
        identical results. The engine is deterministic.
        """
        url, parsed_url = url_parsed

        # Run twice
        result1 = asyncio.get_event_loop().run_until_complete(
            engine.analyze(url, parsed_url, None)
        )
        result2 = asyncio.get_event_loop().run_until_complete(
            engine.analyze(url, parsed_url, None)
        )

        assert result1 == result2, (
            f"Phishing engine produced different results for same input:\n"
            f"  URL: {url}\n"
            f"  Run 1: {result1}\n"
            f"  Run 2: {result2}"
        )

    @given(url_parsed=url_with_homoglyphs_strategy())
    @settings(max_examples=300)
    def test_homoglyph_urls_deterministic(self, url_parsed):
        """**Validates: Requirements 11.1**

        Phishing detection is deterministic even for URLs with homoglyph
        characters.
        """
        url, parsed_url = url_parsed

        result1 = asyncio.get_event_loop().run_until_complete(
            engine.analyze(url, parsed_url, None)
        )
        result2 = asyncio.get_event_loop().run_until_complete(
            engine.analyze(url, parsed_url, None)
        )

        assert result1 == result2, (
            f"Non-deterministic results for homoglyph URL:\n"
            f"  URL: {url}\n"
            f"  Run 1: {result1}\n"
            f"  Run 2: {result2}"
        )

    @given(url_parsed=url_and_parsed_strategy())
    @settings(max_examples=500)
    def test_result_structure_is_valid(self, url_parsed):
        """**Validates: Requirements 11.2**

        The phishing engine always returns a valid result structure with
        required fields and correct types.
        """
        url, parsed_url = url_parsed

        result = asyncio.get_event_loop().run_until_complete(
            engine.analyze(url, parsed_url, None)
        )

        # Required fields
        assert "heuristics_triggered" in result
        assert "total_score" in result
        assert "phishing_probability" in result
        assert "details" in result

        # Type checks
        assert isinstance(result["heuristics_triggered"], list)
        assert isinstance(result["total_score"], int)
        assert result["phishing_probability"] in ("low", "medium", "high")
        assert isinstance(result["details"], dict)

        # Score is sum of triggered heuristic contributions
        expected_score = sum(
            h["score_contribution"] for h in result["heuristics_triggered"]
        )
        assert result["total_score"] == expected_score, (
            f"total_score {result['total_score']} != sum of contributions "
            f"{expected_score}"
        )

    @given(url_parsed=url_and_parsed_strategy())
    @settings(max_examples=300)
    def test_each_heuristic_has_required_fields(self, url_parsed):
        """**Validates: Requirements 11.2**

        Each triggered heuristic has name, description, and score_contribution.
        """
        url, parsed_url = url_parsed

        result = asyncio.get_event_loop().run_until_complete(
            engine.analyze(url, parsed_url, None)
        )

        for heuristic in result["heuristics_triggered"]:
            assert "name" in heuristic, f"Heuristic missing 'name': {heuristic}"
            assert "description" in heuristic, f"Heuristic missing 'description': {heuristic}"
            assert "score_contribution" in heuristic, (
                f"Heuristic missing 'score_contribution': {heuristic}"
            )
            assert isinstance(heuristic["score_contribution"], int)
            assert heuristic["score_contribution"] > 0
