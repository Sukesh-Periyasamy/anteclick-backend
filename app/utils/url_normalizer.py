import hashlib
from urllib.parse import urlparse


def normalize_url(url: str) -> str:
    """Normalize URL to prevent duplicate cache entries.

    Applies the following normalizations:
    - Lowercase scheme and host
    - Remove default ports (80 for HTTP, 443 for HTTPS)
    - Strip trailing slash from path (preserving root "/")
    """
    parsed = urlparse(url)
    # Lowercase scheme and host
    scheme = parsed.scheme.lower()
    host = parsed.hostname.lower() if parsed.hostname else ""
    # Remove default ports
    port = parsed.port
    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        port = None
    # Remove trailing slash from path
    path = parsed.path.rstrip("/") or "/"
    # Reconstruct
    netloc = host + (f":{port}" if port else "")
    return f"{scheme}://{netloc}{path}"


def url_to_cache_key(url: str) -> str:
    """Generate SHA256 cache key from normalized URL."""
    normalized = normalize_url(url)
    return hashlib.sha256(normalized.encode()).hexdigest()
