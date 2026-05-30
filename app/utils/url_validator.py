"""URL validation helpers beyond Pydantic's HttpUrl.

Provides additional safety checks for URL scheme whitelisting and length limits,
used in the API endpoint for extra validation before initiating analysis.
"""

from urllib.parse import urlparse

# Only HTTP and HTTPS schemes are allowed for analysis
ALLOWED_SCHEMES = {"http", "https"}

# Maximum URL length to prevent abuse and buffer overflow attacks
DEFAULT_MAX_URL_LENGTH = 2048


def validate_url_scheme(url: str) -> bool:
    """Validate that the URL uses an allowed scheme (http or https only).

    Args:
        url: The URL string to validate.

    Returns:
        True if the scheme is http or https, False otherwise.
    """
    try:
        parsed = urlparse(url)
        return parsed.scheme.lower() in ALLOWED_SCHEMES
    except Exception:
        return False


def validate_url_length(url: str, max_length: int = DEFAULT_MAX_URL_LENGTH) -> bool:
    """Validate that the URL does not exceed the maximum allowed length.

    Args:
        url: The URL string to validate.
        max_length: Maximum allowed URL length in characters. Defaults to 2048.

    Returns:
        True if the URL length is within limits, False otherwise.
    """
    return len(url) <= max_length


def validate_url(url: str) -> tuple[bool, str | None]:
    """Perform combined URL validation checks.

    Runs scheme validation and length validation, returning the first
    error encountered or success.

    Args:
        url: The URL string to validate.

    Returns:
        A tuple of (is_valid, error_message). If valid, error_message is None.
    """
    if not url:
        return False, "URL must not be empty"

    if not validate_url_length(url):
        return False, f"URL exceeds maximum length of {DEFAULT_MAX_URL_LENGTH} characters"

    if not validate_url_scheme(url):
        return False, "URL scheme must be http or https"

    return True, None
