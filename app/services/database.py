"""MongoDB database service for persistent storage of analysis reports."""

from datetime import datetime, timezone

from motor.motor_asyncio import AsyncIOMotorClient

from app.utils.url_normalizer import normalize_url, url_to_cache_key


class DatabaseService:
    """Async MongoDB service for CRUD operations on analysis reports."""

    def __init__(self, mongo_url: str, db_name: str = "trustshield"):
        self.client = AsyncIOMotorClient(mongo_url)
        self.db = self.client[db_name]
        self.reports = self.db["reports"]

    async def ensure_indexes(self):
        """Create indexes at startup for query performance."""
        await self.reports.create_index("analysis_id", unique=True)
        await self.reports.create_index("url")
        await self.reports.create_index("url_hash")
        await self.reports.create_index("created_at")

    async def create_report(self, analysis_id: str, url: str) -> dict:
        """Create a new analysis report document with all fields initialized."""
        doc = {
            "analysis_id": analysis_id,
            "url": url,
            "normalized_url": normalize_url(url),
            "url_hash": url_to_cache_key(url),
            "status": "processing",
            "risk_score": None,
            "risk_level": None,
            "scan_time_ms": None,
            "cached": False,
            "created_at": datetime.now(timezone.utc),
            # Stage 1 engine results
            "whois": None,
            "dns": None,
            "ssl": None,
            "ip": None,
            "geo": None,
            "security": None,
            "content": None,
            "redirects": None,
            "domain_similarity": None,
            # Stage 2 engine results
            "reputation": None,
            "ai_summary": None,
            # Error tracking
            "errors": {},
            # Future v2/v3 fields (reserved)
            "brand_impersonation": None,
            "banking_risk": None,
            "screenshot_url": None,
            "historical_changes": None,
            "watchlist_enabled": False,
        }
        await self.reports.insert_one(doc)
        return doc

    async def get_report(self, analysis_id: str) -> dict | None:
        """Find a report by analysis_id. Returns None if not found."""
        return await self.reports.find_one({"analysis_id": analysis_id})

    async def update_report(self, analysis_id: str, update: dict):
        """Update a report using $set with the provided fields."""
        await self.reports.update_one(
            {"analysis_id": analysis_id},
            {"$set": update},
        )
