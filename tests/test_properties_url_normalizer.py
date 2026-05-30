"""Property-based tests for URL normalization and cache key generation.

**Validates: Requirements 16.1, 16.3**
Correctness Property 7: Cache Key Normalization Equivalence

For all URL variants that are semantically equivalent, the cache key function
produces the same SHA256 hash. The normalization function is idempotent.
"""

from hypothesis import given, settings, assume
from hypothesis import strategies as st

from app.utils.url_normalizer import normalize_url, url_to_cache_key


# --- Strategies for generating valid URLs ---

schemes = st.sampled_from(["http", "https"])
hosts = st.from_regex(r"[a-z][a-z0-9]{1,10}\.(com|org|net|io|dev)", fullmatch=True)
ports = st.one_of(st.none(), st.integers(min_value=1, max_value=65535))
paths = st.from_regex(r"(/[a-z0-9]{1,8}){0,3}", fullmatch=True)


@st.composite
def valid_url_strategy(draw):
    """Generate valid URLs with various schemes, hosts, ports, and paths."""
    scheme = draw(schemes)
    host = draw(hosts)
    port = draw(ports)
    path = draw(paths)

    # Build URL
    if port is not None:
        url = f"{scheme}://{host}:{port}{path}"
    else:
        url = f"{scheme}://{host}{path}"

    return url


@st.composite
def url_with_case_variations(draw):
    """Generate a URL and a case-variant that should normalize to the same key."""
    scheme = draw(schemes)
    host = draw(hosts)
    path = draw(paths)

    # Original: lowercase
    original = f"{scheme}://{host}{path}"

    # Variant: uppercase scheme and/or host
    variant_scheme = scheme.upper()
    variant_host = host.upper()
    variant = f"{variant_scheme}://{variant_host}{path}"

    return original, variant


@st.composite
def url_with_trailing_slash_variations(draw):
    """Generate URL pairs differing only in trailing slash."""
    scheme = draw(schemes)
    host = draw(hosts)
    # Generate a non-empty path to test trailing slash removal
    path_segment = draw(st.from_regex(r"/[a-z0-9]{1,8}(/[a-z0-9]{1,8}){0,2}", fullmatch=True))

    base = f"{scheme}://{host}{path_segment}"
    with_slash = f"{scheme}://{host}{path_segment}/"

    return base, with_slash


@st.composite
def url_with_default_port_variations(draw):
    """Generate URL pairs differing only in explicit default port."""
    scheme = draw(schemes)
    host = draw(hosts)
    path = draw(paths)

    # Default port for the scheme
    default_port = 80 if scheme == "http" else 443

    without_port = f"{scheme}://{host}{path}"
    with_port = f"{scheme}://{host}:{default_port}{path}"

    return without_port, with_port


# --- Property Tests ---


class TestUrlNormalizationIdempotence:
    """Property: normalizing twice equals normalizing once.

    **Validates: Requirements 16.1, 16.3**
    Correctness Property 7: Cache Key Normalization Equivalence (idempotence)
    """

    @given(url=valid_url_strategy())
    @settings(max_examples=500)
    def test_normalize_is_idempotent(self, url):
        """**Validates: Requirements 16.1**

        For all valid URLs, normalize_url(normalize_url(url)) == normalize_url(url).
        Normalizing an already-normalized URL produces the same result.
        """
        once = normalize_url(url)
        twice = normalize_url(once)

        assert twice == once, (
            f"Normalization is not idempotent:\n"
            f"  Original: {url}\n"
            f"  Once:     {once}\n"
            f"  Twice:    {twice}"
        )

    @given(url=valid_url_strategy())
    @settings(max_examples=500)
    def test_normalized_url_is_lowercase_scheme_and_host(self, url):
        """**Validates: Requirements 16.1**

        Normalized URLs always have lowercase scheme and host.
        """
        normalized = normalize_url(url)

        # Extract scheme and host from normalized URL
        scheme_end = normalized.index("://")
        scheme = normalized[:scheme_end]
        rest = normalized[scheme_end + 3:]
        # Host is everything before the first / in the rest
        if "/" in rest:
            host_part = rest[:rest.index("/")]
        else:
            host_part = rest

        # Remove port if present
        if ":" in host_part:
            host = host_part[:host_part.index(":")]
        else:
            host = host_part

        assert scheme == scheme.lower(), f"Scheme not lowercase: {scheme}"
        assert host == host.lower(), f"Host not lowercase: {host}"


class TestCacheKeyEquivalence:
    """Property: semantically equivalent URLs produce same SHA256 key.

    **Validates: Requirements 16.3**
    Correctness Property 7: Cache Key Normalization Equivalence
    """

    @given(pair=url_with_case_variations())
    @settings(max_examples=300)
    def test_case_insensitive_urls_same_cache_key(self, pair):
        """**Validates: Requirements 16.3**

        URLs differing only in scheme/host case produce the same cache key.
        """
        original, variant = pair

        key_original = url_to_cache_key(original)
        key_variant = url_to_cache_key(variant)

        assert key_original == key_variant, (
            f"Case-variant URLs produced different cache keys:\n"
            f"  Original: {original} -> {key_original}\n"
            f"  Variant:  {variant} -> {key_variant}"
        )

    @given(pair=url_with_trailing_slash_variations())
    @settings(max_examples=300)
    def test_trailing_slash_urls_same_cache_key(self, pair):
        """**Validates: Requirements 16.3**

        URLs differing only in trailing slash produce the same cache key.
        """
        without_slash, with_slash = pair

        key_without = url_to_cache_key(without_slash)
        key_with = url_to_cache_key(with_slash)

        assert key_without == key_with, (
            f"Trailing-slash URLs produced different cache keys:\n"
            f"  Without: {without_slash} -> {key_without}\n"
            f"  With:    {with_slash} -> {key_with}"
        )

    @given(pair=url_with_default_port_variations())
    @settings(max_examples=300)
    def test_default_port_urls_same_cache_key(self, pair):
        """**Validates: Requirements 16.3**

        URLs with explicit default port produce the same cache key as
        URLs without port.
        """
        without_port, with_port = pair

        key_without = url_to_cache_key(without_port)
        key_with = url_to_cache_key(with_port)

        assert key_without == key_with, (
            f"Default-port URLs produced different cache keys:\n"
            f"  Without port: {without_port} -> {key_without}\n"
            f"  With port:    {with_port} -> {key_with}"
        )

    @given(url=valid_url_strategy())
    @settings(max_examples=300)
    def test_cache_key_is_64_char_hex(self, url):
        """**Validates: Requirements 16.3**

        Cache keys are always valid 64-character hex strings (SHA256).
        """
        key = url_to_cache_key(url)

        assert len(key) == 64, f"Cache key length is {len(key)}, expected 64"
        assert all(c in "0123456789abcdef" for c in key), (
            f"Cache key contains non-hex characters: {key}"
        )
