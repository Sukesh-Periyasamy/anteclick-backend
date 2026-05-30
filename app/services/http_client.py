"""Global HTTP client with connection pooling for all analysis engines."""

import httpx

http_client: httpx.AsyncClient | None = None


async def get_http_client() -> httpx.AsyncClient:
    """Return the shared httpx.AsyncClient instance, creating it if needed."""
    global http_client
    if http_client is None:
        http_client = httpx.AsyncClient(
            timeout=5.0,
            follow_redirects=True,
            limits=httpx.Limits(
                max_keepalive_connections=20,
                max_connections=50,
            ),
        )
    return http_client


async def close_http_client() -> None:
    """Close the shared httpx.AsyncClient and release resources."""
    global http_client
    if http_client:
        await http_client.aclose()
        http_client = None
