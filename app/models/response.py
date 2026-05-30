from pydantic import BaseModel
from typing import Optional
from datetime import datetime


class AnalyzeResponse(BaseModel):
    analysis_id: str
    status: str  # "processing"


class ReportResponse(BaseModel):
    analysis_id: str
    url: str
    status: str  # "processing" | "partial" | "complete"
    risk_score: Optional[int] = None
    risk_level: Optional[str] = None  # "Safe" | "Warning" | "Dangerous"
    scan_time_ms: Optional[int] = None
    cached: bool = False
    created_at: datetime
    whois: Optional[dict] = None
    dns: Optional[dict] = None
    ssl: Optional[dict] = None
    ip: Optional[dict] = None
    geo: Optional[dict] = None
    security: Optional[dict] = None
    content: Optional[dict] = None
    redirects: Optional[dict] = None
    domain_similarity: Optional[dict] = None
    reputation: Optional[dict] = None
    ai_summary: Optional[str] = None
