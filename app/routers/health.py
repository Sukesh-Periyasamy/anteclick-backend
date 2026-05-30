"""Health check router for monitoring service status and connectivity."""

from datetime import datetime, timezone

from fastapi import APIRouter, Depends

from app.config import Settings, get_settings

router = APIRouter()


async def _check_mongodb(settings: Settings) -> bool:
    """Ping MongoDB to verify connectivity."""
    try:
        from motor.motor_asyncio import AsyncIOMotorClient

        client = AsyncIOMotorClient(
            settings.mongodb_url,
            serverSelectionTimeoutMS=2000,
        )
        await client.admin.command("ping")
        client.close()
        return True
    except Exception:
        return False


async def _check_redis(settings: Settings) -> bool:
    """Ping Redis to verify connectivity."""
    try:
        import redis.asyncio as redis

        client = redis.from_url(
            settings.redis_url,
            socket_connect_timeout=2,
        )
        await client.ping()
        await client.aclose()
        return True
    except Exception:
        return False


@router.get("/health")
async def health_check(settings: Settings = Depends(get_settings)):
    """Return service health status including DB and cache connectivity.

    - "healthy": both MongoDB and Redis are connected
    - "degraded": one of them is down
    - "unhealthy": both are down
    """
    db_connected = await _check_mongodb(settings)
    redis_connected = await _check_redis(settings)

    if db_connected and redis_connected:
        status = "healthy"
    elif db_connected or redis_connected:
        status = "degraded"
    else:
        status = "unhealthy"

    return {
        "status": status,
        "database": "connected" if db_connected else "disconnected",
        "cache": "connected" if redis_connected else "disconnected",
        "version": "1.0.0",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
