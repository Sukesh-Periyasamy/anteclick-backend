# Requirements Document

## Introduction

The URL Intelligence & Risk Analysis Engine is a FastAPI-based backend service for the TrustShield cybersecurity project. It performs deep URL analysis through 12 specialized analysis engines, producing a comprehensive risk score and detailed report. The system uses a two-stage analysis approach (fast initial scan + background deep analysis) to balance speed with thoroughness, and is designed to run within Render free tier constraints (limited RAM/CPU, instance sleeping).

## Glossary

- **Analysis_Engine**: A modular component that performs a specific type of URL analysis (e.g., DNS lookup, SSL check, phishing detection)
- **Risk_Score**: A numeric value from 0 to 100 representing the threat level of a URL, calculated from weighted signals across all analysis engines
- **Stage_1_Analysis**: The fast analysis phase (0-3 seconds) covering URL parsing, domain age, SSL, DNS, IP, hosting, security headers, homepage scrape, and basic phishing heuristics
- **Stage_2_Analysis**: The background analysis phase (10-20 seconds) covering VirusTotal, OpenPhish, deep crawl, historical analysis, and AI summary
- **Analysis_Report**: The complete JSON document containing results from all analysis engines, risk score, and metadata
- **API_Server**: The FastAPI application serving the URL analysis endpoints
- **Cache_Layer**: The Upstash Redis instance used for caching analysis results
- **Data_Store**: The MongoDB Atlas database used for persistent storage of analysis reports
- **Scan_Time**: The elapsed time in milliseconds from request receipt to response delivery
- **Phishing_Heuristic**: A rule-based check that identifies suspicious URL characteristics (e.g., homograph attacks, suspicious keywords, URL shorteners)
- **Security_Header**: An HTTP response header that provides security controls (e.g., HSTS, CSP, X-Frame-Options)

## Requirements

### Requirement 1: URL Submission and Async Analysis Initiation

**User Story:** As a security analyst, I want to submit a URL for analysis and receive an immediate tracking ID, so that I can retrieve results without waiting for the full analysis to complete.

#### Acceptance Criteria

1. WHEN a valid URL is submitted via POST /analyze, THE API_Server SHALL return a JSON response containing an analysis_id and status field set to "processing" within 500 milliseconds
2. WHEN a URL is submitted, THE API_Server SHALL validate the URL format before initiating analysis
3. IF an invalid URL is submitted, THEN THE API_Server SHALL return an HTTP 422 response with a descriptive error message
4. WHEN a valid URL is submitted, THE API_Server SHALL initiate Stage_1_Analysis asynchronously
5. WHEN Stage_1_Analysis completes, THE API_Server SHALL initiate Stage_2_Analysis as a background task

### Requirement 2: Analysis Report Retrieval

**User Story:** As a security analyst, I want to retrieve the analysis report by ID, so that I can view results as they become available.

#### Acceptance Criteria

1. WHEN a GET request is made to /report/{analysis_id}, THE API_Server SHALL return the Analysis_Report for the specified analysis_id
2. WHILE Stage_1_Analysis is in progress, THE API_Server SHALL return a response with status "processing" and any partial results available
3. WHEN Stage_1_Analysis completes but Stage_2_Analysis is still running, THE API_Server SHALL return Stage_1 results with status "partial" indicating background analysis is ongoing
4. WHEN both Stage_1_Analysis and Stage_2_Analysis complete, THE API_Server SHALL return the full Analysis_Report with status "complete"
5. IF an analysis_id does not exist in the Data_Store, THEN THE API_Server SHALL return an HTTP 404 response

### Requirement 3: Domain Intelligence Analysis

**User Story:** As a security analyst, I want to see WHOIS information for a URL's domain, so that I can assess domain legitimacy based on registration details.

#### Acceptance Criteria

1. WHEN a URL is submitted for analysis, THE Analysis_Engine SHALL retrieve WHOIS data including domain age, registrar, creation date, and expiration date using the python-whois library
2. IF the WHOIS lookup fails or times out, THEN THE Analysis_Engine SHALL record the failure reason and continue with remaining engines
3. WHEN WHOIS data is retrieved, THE Analysis_Engine SHALL store the results in the whois field of the Analysis_Report

### Requirement 4: DNS Intelligence Analysis

**User Story:** As a security analyst, I want to see DNS records for a domain, so that I can identify suspicious DNS configurations.

#### Acceptance Criteria

1. WHEN a URL is submitted for analysis, THE Analysis_Engine SHALL query A, AAAA, MX, TXT, NS, and CNAME records using the dnspython library
2. IF a DNS query fails or times out, THEN THE Analysis_Engine SHALL record the failure reason and continue with remaining record types
3. WHEN DNS records are retrieved, THE Analysis_Engine SHALL store the results in the dns field of the Analysis_Report

### Requirement 5: SSL Certificate Analysis

**User Story:** As a security analyst, I want to see SSL certificate details for a URL, so that I can identify expired, self-signed, or suspicious certificates.

#### Acceptance Criteria

1. WHEN a URL is submitted for analysis, THE Analysis_Engine SHALL retrieve SSL certificate data including issuer, validity period, days remaining, and certificate chain using the ssl, socket, and cryptography libraries
2. IF the target does not have SSL or the connection fails, THEN THE Analysis_Engine SHALL record the absence of SSL as a risk signal
3. WHEN SSL data is retrieved, THE Analysis_Engine SHALL store the results in the ssl field of the Analysis_Report

### Requirement 6: IP Intelligence Analysis

**User Story:** As a security analyst, I want to see IP address details including ASN and ISP information, so that I can identify hosting on known-abuse networks.

#### Acceptance Criteria

1. WHEN a URL is submitted for analysis, THE Analysis_Engine SHALL resolve the domain to an IP address and retrieve ASN, ISP, and organization data
2. IF the IP lookup fails, THEN THE Analysis_Engine SHALL record the failure reason and continue with remaining engines
3. WHEN IP data is retrieved, THE Analysis_Engine SHALL store the results in the ip field of the Analysis_Report

### Requirement 7: Server Geolocation Analysis

**User Story:** As a security analyst, I want to see the geographic location of the hosting server, so that I can identify hosting in unexpected regions.

#### Acceptance Criteria

1. WHEN a URL is submitted for analysis, THE Analysis_Engine SHALL determine the server's country, state, city, and datacenter information
2. IF geolocation data is unavailable, THEN THE Analysis_Engine SHALL record the unavailability and continue with remaining engines
3. WHEN geolocation data is retrieved, THE Analysis_Engine SHALL store the results in the geo field of the Analysis_Report

### Requirement 8: Website Content Scraping

**User Story:** As a security analyst, I want to see the website's content metadata, so that I can identify suspicious page structures and hidden elements.

#### Acceptance Criteria

1. WHEN a URL is submitted for analysis, THE Analysis_Engine SHALL fetch the homepage and extract title, meta tags, keywords, forms, external scripts, and links using BeautifulSoup and lxml
2. THE Analysis_Engine SHALL use httpx for async HTTP requests and avoid Selenium, Playwright, or Scrapy
3. IF the homepage fetch fails or times out, THEN THE Analysis_Engine SHALL record the failure reason and continue with remaining engines
4. WHEN content data is extracted, THE Analysis_Engine SHALL store the results in the content field of the Analysis_Report

### Requirement 9: Technology Detection

**User Story:** As a security analyst, I want to know what technologies a website uses, so that I can identify outdated or vulnerable frameworks.

#### Acceptance Criteria

1. WHEN a URL is submitted for analysis, THE Analysis_Engine SHALL detect web technologies (frameworks, CMS, libraries) using Wappalyzer-compatible detection
2. IF technology detection fails, THEN THE Analysis_Engine SHALL record the failure reason and continue with remaining engines
3. WHEN technology data is detected, THE Analysis_Engine SHALL store the results in the content field of the Analysis_Report

### Requirement 10: Security Header Analysis

**User Story:** As a security analyst, I want to see which security headers are present or missing, so that I can assess the site's security posture.

#### Acceptance Criteria

1. WHEN a URL is submitted for analysis, THE Analysis_Engine SHALL check for the presence and configuration of HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, and Permissions-Policy headers
2. WHEN a Security_Header is missing, THE Analysis_Engine SHALL flag the absence as a risk signal
3. WHEN security header data is collected, THE Analysis_Engine SHALL store the results in the security field of the Analysis_Report

### Requirement 11: Phishing Detection

**User Story:** As a security analyst, I want automated phishing heuristic checks, so that I can quickly identify likely phishing sites.

#### Acceptance Criteria

1. WHEN a URL is submitted for analysis, THE Analysis_Engine SHALL evaluate Phishing_Heuristics including domain age rules (less than 30 days), suspicious keywords in URL/content, homograph domain detection, and URL shortener detection
2. WHEN a Phishing_Heuristic matches, THE Analysis_Engine SHALL record the specific heuristic triggered and its contribution to the Risk_Score
3. WHEN phishing analysis completes, THE Analysis_Engine SHALL store the results in the security field of the Analysis_Report

### Requirement 12: Redirect Chain Analysis

**User Story:** As a security analyst, I want to see the full redirect chain for a URL, so that I can identify URL shorteners and redirects to malicious destinations.

#### Acceptance Criteria

1. WHEN a URL is submitted for analysis, THE Analysis_Engine SHALL follow the redirect chain up to 10 hops, recording each URL, status code, and hop number
2. WHEN the redirect chain crosses domain boundaries, THE Analysis_Engine SHALL flag the cross-domain redirect as a risk signal
3. IF the redirect chain exceeds 10 hops, THEN THE Analysis_Engine SHALL stop following and record the chain as suspicious
4. WHEN redirect data is collected, THE Analysis_Engine SHALL store the results in the redirects field of the Analysis_Report

### Requirement 13: Domain Similarity Detection

**User Story:** As a security analyst, I want to detect domains that visually mimic known brands, so that I can identify homograph attacks and typosquatting.

#### Acceptance Criteria

1. WHEN a URL is submitted for analysis, THE Analysis_Engine SHALL check the domain for homoglyph character substitutions (Cyrillic/Latin lookalikes)
2. WHEN a URL is submitted for analysis, THE Analysis_Engine SHALL calculate Levenshtein distance between the domain and known brand names
3. WHEN a domain has Levenshtein distance of 2 or less from a known brand, THE Analysis_Engine SHALL flag the domain as a potential impersonation
4. WHEN domain similarity data is collected, THE Analysis_Engine SHALL store the results in the domain_similarity field of the Analysis_Report

### Requirement 14: Reputation Analysis (Stage 2)

**User Story:** As a security analyst, I want to check the URL against known threat databases, so that I can identify previously reported malicious sites.

#### Acceptance Criteria

1. WHEN Stage_2_Analysis runs, THE Analysis_Engine SHALL query Google Safe Browsing, VirusTotal, PhishTank, and OpenPhish for the submitted URL
2. IF an external reputation service is unavailable or rate-limited, THEN THE Analysis_Engine SHALL record the service status and continue with available services
3. WHEN reputation data is retrieved, THE Analysis_Engine SHALL store the results in the reputation field of the Analysis_Report

### Requirement 15: AI-Powered Summary (Stage 2)

**User Story:** As a security analyst, I want an AI-generated summary of all findings, so that I can quickly understand the overall risk without reading every detail.

#### Acceptance Criteria

1. WHEN all other Analysis_Engines complete, THE Analysis_Engine SHALL generate a natural language summary of the findings using an LLM
2. IF the LLM service is unavailable, THEN THE Analysis_Engine SHALL record the unavailability and mark the ai_summary field as unavailable
3. WHEN the AI summary is generated, THE Analysis_Engine SHALL store the result in the ai_summary field of the Analysis_Report

### Requirement 16: Risk Score Calculation

**User Story:** As a security analyst, I want a numeric risk score with clear severity levels, so that I can quickly triage URLs by threat level.

#### Acceptance Criteria

1. WHEN Stage_1_Analysis completes, THE API_Server SHALL calculate a Risk_Score from 0 to 100 based on weighted signals from all completed engines
2. THE API_Server SHALL apply the following scoring weights: new domain less than 30 days (+30), no SSL (+20), suspicious keywords (+15), missing security headers (+10), known hosting abuse ASN (+15), suspicious redirects (+15), domain similarity match (+20)
3. THE API_Server SHALL classify Risk_Score ranges as: 0-30 "Safe", 31-60 "Warning", 61-100 "Dangerous"
4. WHEN Stage_2_Analysis completes, THE API_Server SHALL recalculate the Risk_Score incorporating reputation and AI analysis results
5. THE API_Server SHALL store the Risk_Score and classification in the Analysis_Report

### Requirement 17: Concurrent Engine Execution

**User Story:** As a security analyst, I want analysis to complete quickly, so that I can assess threats in near real-time.

#### Acceptance Criteria

1. THE API_Server SHALL execute all Stage_1 Analysis_Engines concurrently using asyncio.gather
2. THE API_Server SHALL execute all Stage_2 Analysis_Engines concurrently using asyncio.gather
3. WHEN all Stage_1 engines complete, THE API_Server SHALL record the total Scan_Time in milliseconds
4. THE API_Server SHALL complete Stage_1_Analysis within 3 seconds for uncached URLs under normal network conditions

### Requirement 18: Response Caching

**User Story:** As a security analyst, I want previously analyzed URLs to return instantly, so that I can avoid redundant analysis of the same URL.

#### Acceptance Criteria

1. WHEN an Analysis_Report exists in the Cache_Layer for a submitted URL, THE API_Server SHALL return the cached report within 100 milliseconds
2. WHEN a new Analysis_Report is generated, THE API_Server SHALL store the report in the Cache_Layer with a configurable TTL
3. THE API_Server SHALL include a "cached" boolean field in the response indicating whether the result was served from cache
4. THE API_Server SHALL use Upstash Redis as the Cache_Layer implementation
5. THE API_Server SHALL normalize URLs before cache key generation to prevent duplicate entries for equivalent URLs (e.g., trailing slash, case differences, default ports)
6. THE API_Server SHALL use SHA256 hashing of the normalized URL as the Redis cache key

### Requirement 19: Persistent Storage

**User Story:** As a security analyst, I want analysis results stored permanently, so that I can access historical data and track URL reputation over time.

#### Acceptance Criteria

1. WHEN an Analysis_Report is generated, THE API_Server SHALL persist the report to the Data_Store (MongoDB Atlas)
2. THE Data_Store SHALL store documents with fields: _id, url, risk_score, scan_time_ms, cached, created_at, whois, dns, ssl, ip, geo, security, content, reputation, ai_summary
3. THE API_Server SHALL use the motor library for async MongoDB operations

### Requirement 20: Render Free Tier Compatibility

**User Story:** As a developer, I want the application to run reliably on Render free tier, so that I can host the service without cost.

#### Acceptance Criteria

1. THE API_Server SHALL operate within Render free tier memory limits (512MB RAM)
2. THE API_Server SHALL handle instance wake-up after sleep periods without data loss
3. THE API_Server SHALL avoid using Selenium, Playwright, or Scrapy due to their memory and CPU requirements
4. IF the API_Server instance wakes from sleep, THEN THE API_Server SHALL reconnect to MongoDB Atlas and Upstash Redis automatically

### Requirement 21: Error Resilience

**User Story:** As a security analyst, I want the system to gracefully handle failures in individual engines, so that partial results are still available when some checks fail.

#### Acceptance Criteria

1. IF any single Analysis_Engine fails or times out, THEN THE API_Server SHALL continue executing remaining engines and return partial results
2. WHEN an Analysis_Engine fails, THE API_Server SHALL record the error details in the corresponding field of the Analysis_Report
3. THE API_Server SHALL apply individual timeouts to each Analysis_Engine to prevent a single slow engine from blocking the entire analysis
