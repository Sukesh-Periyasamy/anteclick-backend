# Implementation Plan:

## Overview

Implementation tasks for the URL Intelligence & Risk Analysis Engine. Tasks are ordered by dependency: infrastructure first, then core services, engines, scoring, API layer, and finally testing/deployment.

## Tasks

- [x] 1. Create project directory structure with `app/`, `app/models/`, `app/routers/`, `app/services/`, `app/engines/`, `app/scoring/`, `app/utils/` directories and `__init__.py` files
- [x] 2. Create `requirements.txt` with dependencies: fastapi, uvicorn, motor, redis, httpx, dnspython, python-whois, tldextract, beautifulsoup4, lxml, cryptography, pydantic-settings
- [x] 3. Implement `app/config.py` with `Settings` class using pydantic-settings, including MongoDB URL, Redis URL, cache TTL, per-engine timeouts (DNS 2s, SSL 2s, WHOIS 3s, IP 2s, Geo 2s, Scraper 3s, Security 2s, Redirect 3s, DomainSim 1s, Phishing 1s, Tech 2s, Reputation 10s, AI 15s), and external API keys
- [x] 4. Create `.env.example` with all required environment variables documented
- [x] 5. Implement `app/services/http_client.py` with global `httpx.AsyncClient` (timeout=5s, follow_redirects=True, max_keepalive=20, max_connections=50), `get_http_client()` and `close_http_client()` lifecycle functions
- [x] 6. Implement `app/utils/url_normalizer.py` with `normalize_url()` (lowercase scheme/host, remove default ports, strip trailing slash) and `url_to_cache_key()` (SHA256 of normalized URL)
- [x] 7. Implement `app/services/database.py` with `DatabaseService` class: `ensure_indexes()` (analysis_id unique, url, url_hash, created_at), `create_report()` with all fields including future reserved fields, `get_report()`, `update_report()`
- [x] 8. Implement `app/services/cache.py` with `CacheService` class: `get()` using `scan:{sha256}` key pattern returning cached report with `cached=True`, `set()` with configurable TTL
- [x] 9. Implement `app/models/request.py` with `AnalyzeRequest` Pydantic model using `HttpUrl` field validation
- [x] 10. Implement `app/models/response.py` with `AnalyzeResponse` (analysis_id, status) and `ReportResponse` (all fields including redirects, domain_similarity, and optional engine results)
- [x] 11. Implement `app/utils/url_validator.py` with additional URL validation helpers beyond Pydantic's HttpUrl (scheme whitelist, length limits)
- [x] 12. Implement `app/engines/base.py` with `BaseEngine` abstract class: `name` attribute, configurable `timeout`, abstract `analyze(url, parsed_url, client)` method, `safe_analyze()` wrapper with asyncio.wait_for timeout and exception handling returning error dicts
- [x] 13. Implement `app/services/orchestrator.py` with `AnalysisOrchestrator` class: `full_pipeline()` (sequential Stage1 → Stage2), `run_stage1()` (asyncio.gather all Stage 1 engines, calculate score, set status="partial"), `run_stage2()` (asyncio.gather Stage 2 engines, recalculate score, set status="complete")
- [x] 14. Implement `_parse_url()` helper in orchestrator using tldextract to extract domain, subdomain, suffix, registered_domain for engine consumption
- [x] 15. Implement `_build_report()` and `_build_stage2_update()` methods to map engine results to report fields
- [x] 16. Implement `app/routers/analyze.py` with `POST /analyze` endpoint: validate URL, check cache (return cached if hit), create DB record, launch `full_pipeline` as single background task, return AnalyzeResponse
- [x] 17. Implement `GET /report/{analysis_id}` endpoint: query DB, return 404 if not found, return ReportResponse with current status (processing/partial/complete)
- [x] 18. Wire up dependency injection for orchestrator, cache, database, and HTTP client in the router
- [x] 19. Implement `app/engines/domain_intel.py` (DomainIntelEngine): WHOIS lookup using python-whois, extract domain age, registrar, creation/expiration dates, timeout=3s
- [x] 20. Implement `app/engines/dns_intel.py` (DnsIntelEngine): query A, AAAA, MX, TXT, NS, CNAME records using dnspython async resolver, timeout=2s
- [x] 21. Implement `app/engines/ssl_analysis.py` (SslAnalysisEngine): connect via ssl/socket, extract issuer, validity period, days remaining, cert chain info using cryptography, timeout=2s
- [x] 22. Implement `app/engines/ip_intel.py` (IpIntelEngine): resolve domain to IP, query IPInfo/IPAPI for ASN, ISP, organization data, timeout=2s
- [x] 23. Implement `app/engines/geo_location.py` (GeoLocationEngine): determine country, state, city, datacenter from IP data, timeout=2s
- [x] 24. Implement `app/engines/web_scraper.py` (WebScraperEngine): fetch homepage via shared httpx client, extract title, meta tags, keywords, forms, external scripts, links using BeautifulSoup+lxml, timeout=3s
- [x] 25. Implement `app/engines/tech_detection.py` (TechDetectionEngine): detect web technologies from HTML content and headers using Wappalyzer-compatible pattern matching, timeout=2s
- [x] 26. Implement `app/engines/security_analysis.py` (SecurityAnalysisEngine): check for HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy headers, flag missing as risk signals, timeout=2s
- [x] 27. Implement `app/engines/redirect_analysis.py` (RedirectAnalysisEngine): follow redirect chain up to 10 hops without auto-follow, record each URL/status/hop, detect cross-domain redirects, timeout=3s
- [x] 28. Implement `app/engines/domain_similarity.py` (DomainSimilarityEngine): check homoglyph substitutions (Cyrillic/Latin), calculate Levenshtein distance to known brands, flag matches ≤2 distance, timeout=1s (CPU-only)
- [x] 29. Implement `app/engines/phishing_detection.py` (PhishingDetectionEngine): evaluate domain age rules (<30 days), suspicious keywords, homograph detection, URL shortener detection, record each triggered heuristic with score contribution, timeout=1s
- [x] 30. Implement `app/engines/reputation.py` (ReputationEngine): query Google Safe Browsing, VirusTotal, PhishTank, OpenPhish APIs (gracefully handle unavailable/rate-limited services), timeout=10s
- [x] 31. Implement `app/engines/ai_summary.py` (AiSummaryEngine): generate natural language summary of all findings using LLM API, handle unavailability gracefully, timeout=15s
- [x] 32. Implement `app/scoring/risk_calculator.py` with `RiskCalculator` class: weighted scoring (new_domain +30, no_ssl +20, suspicious_keywords +15, missing_headers +10, abuse_asn +15, suspicious_redirects +15, domain_similarity +20), clamped to [0, 100]
- [x] 33. Implement `classify()` method in RiskCalculator: 0-30 "Safe", 31-60 "Warning", 61-100 "Dangerous"
- [x] 34. Implement individual signal check methods: `_check_domain_age()`, `_check_ssl()`, `_check_keywords()`, `_check_headers()`, `_check_asn()`, `_check_redirects()`, `_check_domain_similarity()`, `_check_reputation()`
- [x] 35. Implement `app/main.py` with FastAPI app instance, CORS middleware, startup event (DB index creation, HTTP client init), shutdown event (HTTP client close), and router inclusion
- [x] 36. Write property test for risk score bounds: for all combinations of signals, score is in [0, 100] and classification is one of "Safe"/"Warning"/"Dangerous"
- [x] 37. Write property test for risk score monotonicity: adding a signal never decreases score, removing never increases
- [x] 38. Write property test for score classification monotonicity: for all score pairs (a < b), severity(a) <= severity(b)
- [x] 39. Write property test for URL normalization idempotence: normalizing twice equals normalizing once
- [x] 40. Write property test for cache key equivalence: semantically equivalent URLs produce same SHA256 key
- [x] 41. Write property test for engine error isolation: for all subsets of failing engines, remaining engines produce valid results
- [x] 42. Write property test for security header detection: for all subsets of headers present, each is correctly reported as present/absent
- [x] 43. Write property test for phishing heuristic determinism: same URL always triggers same heuristics
- [x] 44. Write property test for domain similarity: all known homoglyphs are detected, Levenshtein matches are correct
- [x] 45. Write integration test for POST /analyze with valid URL: returns 200 with analysis_id and status="processing"
- [x] 46. Write integration test for POST /analyze with invalid URL: returns 422 with error detail
- [x] 47. Write integration test for GET /report with valid analysis_id: returns report with correct status progression
- [x] 48. Write integration test for GET /report with non-existent ID: returns 404
- [x] 49. Write integration test for cache hit: second request for same URL returns cached=true within 100ms
- [x] 50. Write integration test for sequential pipeline: verify Stage 2 only runs after Stage 1 completes
- [x] 51. Write integration test for engine failure resilience: mock one engine to fail, verify others still produce results
- [x] 52. Create `Dockerfile` optimized for Render free tier (slim Python base, multi-stage build, minimal layers)
- [x] 53. Create `render.yaml` with service configuration (web service, environment variables, build/start commands)
- [x] 54. Add health check endpoint `GET /health` returning service status and DB/Redis connectivity

## Task Dependency Graph

```json
{
  "waves": [
    {"tasks": [1, 2]},
    {"tasks": [3, 4]},
    {"tasks": [5, 6, 9, 10, 11]},
    {"tasks": [7, 8, 12]},
    {"tasks": [13, 14, 15]},
    {"tasks": [16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31]},
    {"tasks": [32, 33, 34]},
    {"tasks": [35]},
    {"tasks": [36, 37, 38, 39, 40, 41, 42, 43, 44]},
    {"tasks": [45, 46, 47, 48, 49, 50, 51]},
    {"tasks": [52, 53, 54]}
  ]
}
```

## Notes

- Stage 2 engines (tasks 30-31) are v2 scope but included as stubs for the pipeline structure
- All engines receive the shared httpx.AsyncClient via parameter injection, never creating their own
- MongoDB indexes are created at startup via `ensure_indexes()` to prevent slow queries at scale
- Redis keys use `scan:{sha256}` pattern with SHA256 of normalized URL to prevent duplicate cache entries
- The `full_pipeline` background task ensures Stage 2 never starts before Stage 1 completes
- Future fields (brand_impersonation, banking_risk, screenshot_url, historical_changes, watchlist_enabled) are included in the schema now to avoid painful migrations later
