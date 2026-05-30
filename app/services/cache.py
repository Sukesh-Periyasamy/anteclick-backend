"""Redis cache service for URL analysis reports."""

import json

import redis.asyncio as redis

from app.utils.url_normalizer import url_to_cache_key


class CacheService:
    """Cache service using Redis with SHA256-keyed URL lookups.

    Keys follow the pattern `scan:{sha256_of_normalized_url}` and
    store JSON-serialized analysis reports with a configurable TTL.
    """

    def __init__(self, redis_url: str, ttl: int = 3600):
        """Initialize the cache service.

        Args:
            redis_url: Redis connection URL (e.g. redis://localhost:6379).
            ttl: Time-to-live in seconds for cached entries. Defaults to 3600 (1 hour).
        """
        self.client = redis.from_url(redis_url)
        self.ttl = ttl

    async def get(self, url: str) -> dict | None:
        """Retrieve a cached report for the given URL.

        Args:
            url: The URL to look up (will be normalized for key generation).

        Returns:
            The cached report dict with `cached=True` added, or None if not found.
        """
        key = f"scan:{url_to_cache_key(url)}"
        data = await self.client.get(key)
        if data:
            result = json.loads(data)
            result["cached"] = True
            return result
        return None

    async def set(self, url: str, report: dict) -> None:
        """Store a report in the cache with the configured TTL.

        Args:
            url: The URL to cache (will be normalized for key generation).
            report: The analysis report dict to store.
        """
        key = f"scan:{url_to_cache_key(url)}"
        await self.client.setex(
            key,
            self.ttl,
            json.dumps(report, default=str),
        )

    async def close(self) -> None:
        """Close the Redis connection and release resources."""
        await self.client.aclose()
