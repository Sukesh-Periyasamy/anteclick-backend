# Implementation Plan

## Overview

This document describes the technical design for the URL Intelligence & Risk Analysis Engine — a FastAPI backend that performs deep URL analysis through 12 specialized engines (plus 2 new engines: Redirect Analysis and Domain Similarity), producing risk scores and detailed reports. The system uses a two-stage sequential pipeline (fast scan → background deep analysis) with SHA256-keyed caching, designed to run within Render free tier constraints.

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                        FastAPI Application                        │
├─────────────────────────────────────────────────────────────────┤
│  POST /analyze          GET /report/{id}                         │
│       │                       │                                  │
│       ▼                       ▼                                  │
│  ┌──────────┐          ┌──────────────┐                         │
│  │ Validator │          │ Cache Check  │                         │
│  └────┬─────┘          └──────┬───────┘                         │
│       │                       │                                  │
│       ▼                       ▼ (miss)                           │
│  ┌──────────────────────────────────────────┐                   │
│  │     Sequential Pipeline (background)      │                   │
│  ├──────────────────────────────────────────┤                   │
│  │  Stage 1 (Concurrent, 0-3s max)          │                   │
│  │  ┌─────┬─────┬────┬────┬─────┬───────┐  │                   │
│  │  │WHOIS│ DNS │SSL │ IP │ Geo │Redirect│  │                   │
│  │  ├─────┼─────┼────┼────┼─────┼───────┤  │                   │
│  │  │Scrape│Tech │Sec │Phish│Score│DomSim │  │                   │
│  │  └─────┴─────┴────┴────┴─────┴───────┘  │                   │
│  │              ↓ (await)                    │                   │
│  │  Stage 2 (Concurrent, 10-20s)            │                   │
│  │  ┌──────────┬──────────────────┐         │                   │
│  │  │Reputation│   AI Summary     │         │                   │
│  │  └──────────┴──────────────────┘         │                   │
│  └──────────────────────────────────────────┘                   │
│       │                                                          │
│       ▼                                                          │
│  ┌──────────┐     ┌──────────────┐                              │
│  │  Redis   │     │   MongoDB    │                              │
│  │ (Cache)  │     │  (Persist)   │                              │
│  └──────────┘     └──────────────┘                              │
└─────────────────────────────────────────────────────────────────┘
```

**Key Design Decision:** Stage 1 and Stage 2 run sequentially within a single
background task (`full_pipeline`), ensuring Stage 2 never starts before Stage 1
completes. Both stages run their internal engines concurrently via asyncio.gather.

## Components and Interfaces

### Technology Stack

| Component | Technology | Rationale |
|-----------|-----------|-----------|
| Web Framework | FastAPI | Async-native, auto-docs, Pydantic validation |
| Database | MongoDB Atlas (motor) | Flexible schema for variable analysis data |
| Cache | Upstash Redis (redis-py) | Serverless Redis, free tier available |
| HTTP Client | httpx (global pool) | Async HTTP, shared connection pool across engines |
| DNS | dnspython | Async DNS resolution |
| WHOIS | python-whois | Domain registration data |
| URL Parsing | tldextract | Accurate TLD extraction |
| HTML Parsing | BeautifulSoup4 + lxml | Fast HTML parsing |
| SSL | ssl, socket, cryptography | Certificate inspection |

### Global HTTP Client (Shared)

```python
# app/services/http_client.py
import httpx

http_client: httpx.AsyncClient = None

async def get_http_client() -> httpx.AsyncClient:
    global http_client
    if http_client is None:
        http_client = httpx.AsyncClient(
            timeout=5.0,
            follow_redirects=True,
            limits=httpx.Limits(
                max_keepalive_connections=20,
                max_connections=50
            )
        )
    return http_client

async def close_http_client():
    global http_client
    if http_client:
        await http_client.aclose()
        http_client = None
```

All engines receive the shared `httpx.AsyncClient` instance via dependency injection
rather than creating their own clients.

### Project Structure

```
app/
├── main.py                    # FastAPI app, startup/shutdown, CORS
├── config.py                  # Settings via pydantic-settings (env vars)
├── models/
│   ├── __init__.py
│   ├── request.py             # AnalyzeRequest (URL validation)
│   └── response.py            # AnalysisResponse, ReportResponse
├── routers/
│   ├── __init__.py
│   └── analyze.py             # POST /analyze, GET /report/{id}
├── services/
│   ├── __init__.py
│   ├── orchestrator.py        # Sequential pipeline, asyncio.gather
│   ├── cache.py               # Redis get/set with SHA256 keys
│   ├── database.py            # MongoDB CRUD + index creation
│   └── http_client.py         # Global httpx.AsyncClient pool
├── engines/
│   ├── __init__.py
│   ├── base.py                # BaseEngine abstract class
│   ├── domain_intel.py        # WHOIS analysis
│   ├── dns_intel.py           # DNS record queries
│   ├── ssl_analysis.py        # SSL certificate inspection
│   ├── ip_intel.py            # IP/ASN/ISP lookup
│   ├── geo_location.py        # Server geolocation
│   ├── web_scraper.py         # Homepage content extraction
│   ├── tech_detection.py      # Technology fingerprinting
│   ├── content_analysis.py    # Content/keyword analysis
│   ├── security_analysis.py   # Security header checks
│   ├── phishing_detection.py  # Phishing heuristics
│   ├── redirect_analysis.py   # Redirect chain tracking
│   ├── domain_similarity.py   # Homograph/typosquat detection
│   ├── reputation.py          # External threat DB queries (Stage 2)
│   └── ai_summary.py          # LLM-powered summary (Stage 2)
├── scoring/
│   ├── __init__.py
│   └── risk_calculator.py     # Weighted risk score computation
└── utils/
    ├── __init__.py
    ├── url_normalizer.py       # URL normalization + SHA256 hashing
    └── url_validator.py        # URL format validation helpers
```

## Data Models

### Request Model

```python
from pydantic import BaseModel, HttpUrl

class AnalyzeRequest(BaseModel):
    url: HttpUrl
```

### Response Models

```python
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
```

### MongoDB Document Schema

```python
{
    "_id": ObjectId,
    "analysis_id": str,          # UUID4
    "url": str,
    "normalized_url": str,       # Normalized for deduplication
    "url_hash": str,             # SHA256 of normalized URL (indexed)
    "status": str,               # "processing" | "partial" | "complete"
    "risk_score": int | None,
    "risk_level": str | None,
    "scan_time_ms": int | None,
    "cached": bool,
    "created_at": datetime,
    # Stage 1 engine results
    "whois": dict | None,
    "dns": dict | None,
    "ssl": dict | None,
    "ip": dict | None,
    "geo": dict | None,
    "security": dict | None,
    "content": dict | None,
    "redirects": dict | None,
    "domain_similarity": dict | None,
    # Stage 2 engine results
    "reputation": dict | None,
    "ai_summary": str | None,
    # Error tracking
    "errors": dict,
    # Future v2/v3 fields (reserved)
    "brand_impersonation": dict | None,
    "banking_risk": dict | None,
    "screenshot_url": str | None,
    "historical_changes": dict | None,
    "watchlist_enabled": bool
}
```

### Core Component Designs

#### 1. Base Engine (Abstract)

```python
import asyncio
from abc import ABC, abstractmethod
import httpx

class BaseEngine(ABC):
    name: str
    timeout: float  # Per-engine timeout (tight for Render free tier)

    @abstractmethod
    async def analyze(self, url: str, parsed_url: dict, client: httpx.AsyncClient) -> dict:
        """Run analysis and return results dict."""
        pass

    async def safe_analyze(self, url: str, parsed_url: dict, client: httpx.AsyncClient) -> dict:
        """Wrap analyze with timeout and error handling."""
        try:
            return await asyncio.wait_for(
                self.analyze(url, parsed_url, client),
                timeout=self.timeout
            )
        except asyncio.TimeoutError:
            return {"error": f"{self.name} timed out after {self.timeout}s"}
        except Exception as e:
            return {"error": f"{self.name} failed: {str(e)}"}
```

**Engine Timeout Budget (Stage 1 must complete in ≤3s):**

| Engine | Timeout |
|--------|---------|
| DNS | 2s |
| SSL | 2s |
| WHOIS | 3s |
| IP/Geo | 2s |
| Web Scraper | 3s |
| Security Headers | 2s |
| Redirect Analysis | 3s |
| Domain Similarity | 1s (CPU-only) |
| Phishing Detection | 1s (CPU-only) |
| Tech Detection | 2s |

Since engines run concurrently, the Stage 1 wall-clock time is bounded by the
slowest engine (3s max), not the sum.

#### 2. Analysis Orchestrator (Sequential Pipeline)

```python
import asyncio
import time

class AnalysisOrchestrator:
    def __init__(self, stage1_engines, stage2_engines, db, cache, scorer, http_client):
        self.stage1_engines = stage1_engines
        self.stage2_engines = stage2_engines
        self.db = db
        self.cache = cache
        self.scorer = scorer
        self.http_client = http_client

    async def full_pipeline(self, analysis_id: str, url: str):
        """Sequential pipeline: Stage 1 completes before Stage 2 starts."""
        await self.run_stage1(analysis_id, url)
        await self.run_stage2(analysis_id, url)

    async def run_stage1(self, analysis_id: str, url: str) -> dict:
        """Run all Stage 1 engines concurrently."""
        parsed_url = self._parse_url(url)
        start = time.time()

        results = await asyncio.gather(
            *[engine.safe_analyze(url, parsed_url, self.http_client)
              for engine in self.stage1_engines],
            return_exceptions=True
        )

        report = self._build_report(results, analysis_id, url)
        report["risk_score"] = self.scorer.calculate(report)
        report["risk_level"] = self.scorer.classify(report["risk_score"])
        report["scan_time_ms"] = int((time.time() - start) * 1000)
        report["status"] = "partial"

        await self.db.update_report(analysis_id, report)
        await self.cache.set(url, report)
        return report

    async def run_stage2(self, analysis_id: str, url: str):
        """Run Stage 2 engines concurrently (only after Stage 1 completes)."""
        parsed_url = self._parse_url(url)

        results = await asyncio.gather(
            *[engine.safe_analyze(url, parsed_url, self.http_client)
              for engine in self.stage2_engines],
            return_exceptions=True
        )

        update = self._build_stage2_update(results)
        update["status"] = "complete"
        full_report = await self.db.get_report(analysis_id)
        full_report.update(update)
        update["risk_score"] = self.scorer.calculate(full_report)
        update["risk_level"] = self.scorer.classify(update["risk_score"])

        await self.db.update_report(analysis_id, update)
        await self.cache.set(url, full_report)
```

#### 3. URL Normalizer and Cache Key Generation

```python
import hashlib
from urllib.parse import urlparse
import tldextract

def normalize_url(url: str) -> str:
    """Normalize URL to prevent duplicate cache entries."""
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
```

This ensures `https://google.com`, `https://google.com/`, and
`https://GOOGLE.COM` all map to the same cache key.

#### 4. Cache Service (SHA256 Keys)

```python
import redis.asyncio as redis
import json

class CacheService:
    def __init__(self, redis_url: str, ttl: int = 3600):
        self.client = redis.from_url(redis_url)
        self.ttl = ttl

    async def get(self, url: str) -> dict | None:
        key = f"scan:{url_to_cache_key(url)}"
        data = await self.client.get(key)
        if data:
            result = json.loads(data)
            result["cached"] = True
            return result
        return None

    async def set(self, url: str, report: dict):
        key = f"scan:{url_to_cache_key(url)}"
        await self.client.setex(
            key,
            self.ttl,
            json.dumps(report, default=str)
        )
```

#### 5. Database Service (with Indexes)

```python
from motor.motor_asyncio import AsyncIOMotorClient
from datetime import datetime

class DatabaseService:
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
            "created_at": datetime.utcnow(),
            "whois": None, "dns": None, "ssl": None,
            "ip": None, "geo": None, "security": None,
            "content": None, "redirects": None,
            "domain_similarity": None,
            "reputation": None, "ai_summary": None,
            "errors": {},
            # Future fields (reserved)
            "brand_impersonation": None,
            "banking_risk": None,
            "screenshot_url": None,
            "historical_changes": None,
            "watchlist_enabled": False,
        }
        await self.reports.insert_one(doc)
        return doc

    async def get_report(self, analysis_id: str) -> dict | None:
        return await self.reports.find_one({"analysis_id": analysis_id})

    async def update_report(self, analysis_id: str, update: dict):
        await self.reports.update_one(
            {"analysis_id": analysis_id},
            {"$set": update}
        )
```

#### 6. Risk Score Calculator

```python
class RiskCalculator:
    WEIGHTS = {
        "new_domain": 30,           # Domain < 30 days old
        "no_ssl": 20,               # No SSL certificate
        "suspicious_keywords": 15,  # Suspicious keywords in URL/content
        "missing_headers": 10,      # Missing security headers
        "abuse_asn": 15,            # Known abuse hosting ASN
        "suspicious_redirects": 15, # Multiple redirects or cross-domain
        "domain_similarity": 20,    # Homograph/typosquat match
    }

    CLASSIFICATIONS = [
        (30, "Safe"),
        (60, "Warning"),
        (100, "Dangerous"),
    ]

    def calculate(self, report: dict) -> int:
        score = 0
        score += self._check_domain_age(report.get("whois"))
        score += self._check_ssl(report.get("ssl"))
        score += self._check_keywords(report.get("content"), report.get("security"))
        score += self._check_headers(report.get("security"))
        score += self._check_asn(report.get("ip"))
        score += self._check_redirects(report.get("redirects"))
        score += self._check_domain_similarity(report.get("domain_similarity"))
        score += self._check_reputation(report.get("reputation"))
        return min(score, 100)

    def classify(self, score: int) -> str:
        for threshold, label in self.CLASSIFICATIONS:
            if score <= threshold:
                return label
        return "Dangerous"
```

#### 7. Redirect Analysis Engine (New)

```python
class RedirectAnalysisEngine(BaseEngine):
    name = "redirect_analysis"
    timeout = 3.0

    async def analyze(self, url: str, parsed_url: dict, client: httpx.AsyncClient) -> dict:
        """Follow redirect chain without auto-follow, recording each hop."""
        chain = []
        current_url = url
        max_redirects = 10

        temp_client = httpx.AsyncClient(
            follow_redirects=False,
            timeout=self.timeout
        )
        try:
            for i in range(max_redirects):
                response = await temp_client.head(current_url)
                chain.append({
                    "url": current_url,
                    "status_code": response.status_code,
                    "hop": i
                })
                if response.status_code not in (301, 302, 303, 307, 308):
                    break
                current_url = response.headers.get("location", "")
                if not current_url:
                    break
        finally:
            await temp_client.aclose()

        return {
            "chain": chain,
            "total_redirects": len(chain) - 1,
            "final_url": chain[-1]["url"] if chain else url,
            "cross_domain": self._is_cross_domain(chain),
        }
```

#### 8. Domain Similarity Engine (New)

```python
class DomainSimilarityEngine(BaseEngine):
    name = "domain_similarity"
    timeout = 1.0  # CPU-only, no network

    # Known brands to check against
    BRANDS = ["paypal", "google", "apple", "microsoft", "amazon",
              "facebook", "netflix", "instagram", "twitter", "linkedin",
              "chase", "wellsfargo", "bankofamerica", "citibank"]

    # Homograph character mappings (Cyrillic/Latin lookalikes)
    HOMOGLYPHS = {
        "а": "a", "е": "e", "о": "o", "р": "p",
        "с": "c", "у": "y", "х": "x", "і": "i",
        "ј": "j", "ѕ": "s", "ԁ": "d", "ɡ": "g",
        "1": "l", "0": "o", "rn": "m",
    }

    async def analyze(self, url: str, parsed_url: dict, client: httpx.AsyncClient) -> dict:
        domain = parsed_url.get("domain", "")
        results = {
            "homograph_detected": False,
            "similar_brands": [],
            "confusable_chars": [],
            "levenshtein_matches": [],
        }

        # Check homograph attacks
        normalized = self._normalize_homoglyphs(domain)
        if normalized != domain:
            results["homograph_detected"] = True
            results["confusable_chars"] = self._find_confusables(domain)

        # Check brand similarity (Levenshtein distance)
        for brand in self.BRANDS:
            distance = self._levenshtein(normalized, brand)
            if 0 < distance <= 2:
                results["similar_brands"].append({
                    "brand": brand,
                    "distance": distance
                })
                results["levenshtein_matches"].append(brand)

        return results
```

### API Endpoints

#### POST /analyze (Fixed Pipeline)

```python
@router.post("/analyze", response_model=AnalyzeResponse)
async def analyze_url(
    request: AnalyzeRequest,
    background_tasks: BackgroundTasks,
    orchestrator: AnalysisOrchestrator = Depends(get_orchestrator),
    cache: CacheService = Depends(get_cache),
    db: DatabaseService = Depends(get_db),
):
    url = str(request.url)

    # Check cache first (SHA256 key lookup)
    cached = await cache.get(url)
    if cached:
        return cached

    # Create tracking record
    analysis_id = str(uuid4())
    await db.create_report(analysis_id, url)

    # Single background task: Stage 1 → await → Stage 2
    background_tasks.add_task(orchestrator.full_pipeline, analysis_id, url)

    return AnalyzeResponse(analysis_id=analysis_id, status="processing")
```

#### GET /report/{analysis_id}

```python
@router.get("/report/{analysis_id}", response_model=ReportResponse)
async def get_report(
    analysis_id: str,
    db: DatabaseService = Depends(get_db),
):
    report = await db.get_report(analysis_id)
    if not report:
        raise HTTPException(status_code=404, detail="Analysis not found")
    return ReportResponse(**report)
```

### Configuration

```python
from pydantic_settings import BaseSettings

class Settings(BaseSettings):
    # MongoDB
    mongodb_url: str
    mongodb_db_name: str = "trustshield"

    # Redis
    redis_url: str
    cache_ttl: int = 3600  # 1 hour default

    # Engine timeouts (tight for Render free tier)
    dns_timeout: float = 2.0
    ssl_timeout: float = 2.0
    whois_timeout: float = 3.0
    ip_timeout: float = 2.0
    geo_timeout: float = 2.0
    scraper_timeout: float = 3.0
    security_timeout: float = 2.0
    redirect_timeout: float = 3.0
    domain_sim_timeout: float = 1.0
    phishing_timeout: float = 1.0
    tech_timeout: float = 2.0
    # Stage 2
    reputation_timeout: float = 10.0
    ai_timeout: float = 15.0

    # External APIs (optional, for Stage 2)
    virustotal_api_key: str = ""
    ipinfo_token: str = ""
    openai_api_key: str = ""

    class Config:
        env_file = ".env"
```

## Error Handling

### Strategy

1. **Per-Engine Isolation**: Each engine runs inside `safe_analyze()` which catches
   all exceptions and timeouts, returning an error dict instead of propagating.
2. **Partial Results**: If any engine fails, the orchestrator continues with
   remaining engines and stores partial results.
3. **Error Recording**: Each engine failure is recorded in the `errors` dict field
   with engine name as key and error message as value.
4. **Connection Resilience**: motor and redis-py auto-reconnect after Render sleep.
   The app wraps DB/Redis calls with retry logic for transient connection errors.
5. **Graceful Degradation**: If Redis is unavailable, the app bypasses cache and
   queries MongoDB directly. If MongoDB is unavailable, the API returns 503.

### Error Response Codes

| Scenario | HTTP Code | Body |
|----------|-----------|------|
| Invalid URL format | 422 | `{"detail": "Invalid URL format"}` |
| Analysis not found | 404 | `{"detail": "Analysis not found"}` |
| MongoDB unavailable | 503 | `{"detail": "Service temporarily unavailable"}` |
| Rate limit exceeded | 429 | `{"detail": "Too many requests"}` |

## Render Free Tier Considerations

1. **Memory Management**: All engines use streaming/async patterns, no large in-memory buffers
2. **Cold Start**: App startup initializes DB/Redis connections lazily; `ensure_indexes()` runs on first request
3. **No Heavy Dependencies**: Explicitly avoid Selenium, Playwright, Scrapy
4. **Connection Pooling**: Global httpx.AsyncClient with 50 max connections, motor and redis-py handle their own pools
5. **Graceful Reconnection**: On wake from sleep, motor and redis-py auto-reconnect; httpx pool recreates as needed
6. **Tight Timeouts**: All Stage 1 engines have 1-3s individual timeouts to prevent resource exhaustion

## Testing Strategy

### Unit Tests
- Risk score calculator (property-based: bounds, monotonicity, additivity)
- URL normalizer (property-based: idempotence, equivalence classes)
- Phishing heuristics (property-based: determinism, known patterns)
- Domain similarity (property-based: homograph detection, Levenshtein correctness)

### Integration Tests
- API endpoint responses (valid/invalid URLs, 404 for missing IDs)
- Cache hit/miss behavior with Redis
- MongoDB document creation and retrieval
- Sequential pipeline ordering (Stage 2 after Stage 1)

### Engine Tests (Mocked)
- Each engine tested with mocked HTTP responses
- Error handling paths (timeout, connection error, invalid response)
- Redirect chain following with mocked responses

## Versioning Scope

### v1 (Current Implementation)
- WHOIS, DNS, SSL, IP, Geo, Scraper, Headers, Redirect Analysis, Domain Similarity, Phishing Heuristics, Tech Detection
- Risk Score calculation
- MongoDB + Redis infrastructure
- Sequential pipeline

### v2 (Future)
- VirusTotal, OpenPhish, Google Safe Browsing integration
- AI Summary (LLM-powered)

### v3 (Future)
- Brand Impersonation detection
- Banking Fraud detection
- Screenshot Analysis
- Continuous Monitoring / Watchlists

## Correctness Properties

### Property 1: URL Validation Completeness

**Validates: Requirements 1.2, 1.3**

For all strings, the URL validator either accepts valid HTTP/HTTPS URLs or rejects invalid formats with a 422 response. No valid URL is rejected, and no invalid URL is accepted.

### Property 2: Risk Score Bounds and Classification

**Validates: Requirements 14.1, 14.2, 14.3**

For all combinations of analysis signals, the calculated risk score is an integer in [0, 100], and the classification is exactly one of "Safe" (0-30), "Warning" (31-60), or "Dangerous" (61-100). The score equals the sum of applicable weights clamped to 100.

### Property 3: Risk Score Weight Additivity

**Validates: Requirements 14.2**

For all subsets of risk signals, the score equals the sum of the individual signal weights (capped at 100). Adding a signal never decreases the score. Removing a signal never increases the score.

### Property 4: Engine Error Isolation

**Validates: Requirements 19.1**

For all combinations of engine failures (1 to N-1 engines failing), the remaining engines still produce valid results. A single engine failure never prevents other engines from completing.

### Property 5: Security Header Detection Completeness

**Validates: Requirements 10.1, 10.2**

For all HTTP responses with any subset of security headers present, the security analysis correctly identifies each header as present or absent. Missing headers are always flagged as risk signals.

### Property 6: Phishing Heuristic Determinism

**Validates: Requirements 11.1, 11.2**

For all URLs, the phishing detection produces deterministic results: the same URL always triggers the same set of heuristics. Each triggered heuristic is recorded with its score contribution.

### Property 7: Cache Key Normalization Equivalence

**Validates: Requirements 16.1, 16.3**

For all URL variants that are semantically equivalent (differing only in trailing slash, case, or default port), the cache key function produces the same SHA256 hash. The normalization function is idempotent: normalizing an already-normalized URL produces the same result.

### Property 8: HTML Content Extraction Subset

**Validates: Requirements 8.1**

For all valid HTML documents, extracted titles, meta tags, form actions, script sources, and links are subsets of the actual HTML content. No fabricated data appears in extraction results.

### Property 9: Score Classification Monotonicity

**Validates: Requirements 14.3**

For all pairs of scores (a, b) where a < b, the classification of a is never more severe than the classification of b. The classification function is monotonically non-decreasing in severity.

### Property 10: Document Schema Completeness

**Validates: Requirements 17.2**

For all stored analysis documents, the required fields (analysis_id, url, status, created_at, cached) are always present and non-null. Optional engine fields are either null or contain valid dict structures.

### Property 11: Domain Similarity Detection Correctness

**Validates: Requirements 11.1**

For all domains containing known homoglyph characters, the domain similarity engine detects the substitution. For all domains with Levenshtein distance ≤ 2 from a known brand, the engine reports the match. The detection is deterministic and consistent.

### Property 12: Redirect Chain Integrity

**Validates: Requirements 8.1, 11.1**

For all redirect chains, the recorded chain preserves the order of hops, the final URL matches the last non-redirect response, and the total redirect count equals chain length minus one. Cross-domain detection correctly identifies when any hop changes the registered domain.
