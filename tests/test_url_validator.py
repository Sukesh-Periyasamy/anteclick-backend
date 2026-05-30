"""Tests for URL validation helpers."""

import pytest
from hypothesis import given, settings, HealthCheck, strategies as st

from app.utils.url_validator import (
    validate_url_scheme,
    validate_url_length,
    validate_url,
    ALLOWED_SCHEMES,
    DEFAULT_MAX_URL_LENGTH,
)


# --- Unit Tests ---


class TestValidateUrlScheme:
    """Tests for validate_url_scheme."""

    def test_http_scheme_is_valid(self):
        assert validate_url_scheme("http://example.com") is True

    def test_https_scheme_is_valid(self):
        assert validate_url_scheme("https://example.com") is True

    def test_ftp_scheme_is_rejected(self):
        assert validate_url_scheme("ftp://example.com") is False

    def test_file_scheme_is_rejected(self):
        assert validate_url_scheme("file:///etc/passwd") is False

    def test_javascript_scheme_is_rejected(self):
        assert validate_url_scheme("javascript:alert(1)") is False

    def test_data_scheme_is_rejected(self):
        assert validate_url_scheme("data:text/html,<h1>hi</h1>") is False

    def test_empty_string_is_rejected(self):
        assert validate_url_scheme("") is False

    def test_no_scheme_is_rejected(self):
        assert validate_url_scheme("example.com") is False

    def test_uppercase_http_is_valid(self):
        assert validate_url_scheme("HTTP://example.com") is True

    def test_uppercase_https_is_valid(self):
        assert validate_url_scheme("HTTPS://example.com") is True

    def test_mixed_case_scheme_is_valid(self):
        assert validate_url_scheme("HtTpS://example.com") is True


class TestValidateUrlLength:
    """Tests for validate_url_length."""

    def test_short_url_is_valid(self):
        assert validate_url_length("https://example.com") is True

    def test_url_at_max_length_is_valid(self):
        url = "https://example.com/" + "a" * (2048 - len("https://example.com/"))
        assert validate_url_length(url) is True

    def test_url_exceeding_max_length_is_rejected(self):
        url = "https://example.com/" + "a" * 2049
        assert validate_url_length(url) is False

    def test_custom_max_length(self):
        url = "https://example.com/path"
        assert validate_url_length(url, max_length=10) is False
        assert validate_url_length(url, max_length=100) is True

    def test_empty_string_is_valid(self):
        assert validate_url_length("") is True


class TestValidateUrl:
    """Tests for the combined validate_url function."""

    def test_valid_http_url(self):
        is_valid, error = validate_url("http://example.com")
        assert is_valid is True
        assert error is None

    def test_valid_https_url(self):
        is_valid, error = validate_url("https://example.com/path?q=1")
        assert is_valid is True
        assert error is None

    def test_empty_url_returns_error(self):
        is_valid, error = validate_url("")
        assert is_valid is False
        assert error == "URL must not be empty"

    def test_invalid_scheme_returns_error(self):
        is_valid, error = validate_url("ftp://example.com")
        assert is_valid is False
        assert "scheme must be http or https" in error

    def test_too_long_url_returns_error(self):
        url = "https://example.com/" + "a" * 2049
        is_valid, error = validate_url(url)
        assert is_valid is False
        assert "exceeds maximum length" in error

    def test_length_checked_before_scheme(self):
        """Length is checked first, so an overly long ftp URL gets length error."""
        url = "ftp://" + "a" * 2049
        is_valid, error = validate_url(url)
        assert is_valid is False
        assert "exceeds maximum length" in error


# --- Property-Based Tests ---


@given(st.sampled_from(["http", "https"]), st.from_regex(r"[a-z0-9\-\.]+\.[a-z]{2,}", fullmatch=True))
def test_property_allowed_schemes_always_valid(scheme, domain):
    """Any URL with http or https scheme passes scheme validation."""
    url = f"{scheme}://{domain}"
    assert validate_url_scheme(url) is True


@given(st.text(min_size=0, max_size=2048))
def test_property_url_within_max_length_is_valid(text):
    """Any string of length <= 2048 passes length validation."""
    assert validate_url_length(text) is True


@given(st.text(alphabet=st.characters(codec="ascii"), min_size=2049, max_size=2200))
@settings(suppress_health_check=[HealthCheck.large_base_example, HealthCheck.too_slow])
def test_property_url_exceeding_max_length_is_rejected(text):
    """Any string of length > 2048 fails length validation."""
    assert validate_url_length(text) is False


@given(
    st.sampled_from(["ftp", "file", "data", "javascript", "ssh", "telnet", "mailto"]),
    st.from_regex(r"[a-z0-9]+", fullmatch=True),
)
def test_property_disallowed_schemes_always_rejected(scheme, rest):
    """Any URL with a non-http/https scheme fails scheme validation."""
    url = f"{scheme}://{rest}"
    assert validate_url_scheme(url) is False
