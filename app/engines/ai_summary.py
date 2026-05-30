"""AI Summary Engine — generates natural language summary of findings using LLM API.

This is a Stage 2 engine (v2 scope). It calls the OpenAI chat completions API
to produce a concise summary of the URL analysis results. Handles unavailability
gracefully — if no API key is configured or the API call fails, returns a
descriptive status instead of raising.

Uses the shared httpx client to call the OpenAI API directly (not the openai
Python library) to keep dependencies minimal.
"""

import httpx

from app.engines.base import BaseEngine


class AiSummaryEngine(BaseEngine):
    """Generate a natural language summary of all analysis findings using an LLM.

    This is a Stage 2 engine that calls the OpenAI chat completions API to produce
    a concise summary of the URL analysis results. Handles unavailability gracefully.
    """

    def __init__(self, openai_api_key: str = "") -> None:
        """Initialize the AiSummaryEngine.

        Args:
            openai_api_key: OpenAI API key. If empty, the engine returns
                            a "not_configured" status without making API calls.
        """
        super().__init__(name="ai_summary", timeout=15.0)
        self.openai_api_key = openai_api_key

    async def analyze(
        self, url: str, parsed_url: dict, client: httpx.AsyncClient
    ) -> dict:
        """Generate an AI-powered summary of the analysis findings.

        Args:
            url: The original URL being analyzed.
            parsed_url: Pre-parsed URL components. May contain:
                - domain, subdomain, suffix, registered_domain (standard fields)
                - findings: dict of analysis results from other engines
                - openai_api_key: override API key (optional)
            client: Shared httpx.AsyncClient for making HTTP requests.

        Returns:
            A dict with keys:
                - status: "generated" | "not_configured" | "error"
                - summary: str or None
                - model: str or None
        """
        # Allow API key override via parsed_url
        api_key = parsed_url.get("openai_api_key", self.openai_api_key)

        if not api_key:
            return {
                "status": "not_configured",
                "summary": None,
                "model": None,
            }

        prompt = self._build_prompt(url, parsed_url)

        try:
            response = await client.post(
                "https://api.openai.com/v1/chat/completions",
                headers={
                    "Authorization": f"Bearer {api_key}",
                    "Content-Type": "application/json",
                },
                json={
                    "model": "gpt-3.5-turbo",
                    "messages": [
                        {
                            "role": "system",
                            "content": (
                                "You are a cybersecurity analyst. Summarize the URL "
                                "analysis findings in 2-3 concise sentences, highlighting "
                                "key risk factors and overall safety assessment."
                            ),
                        },
                        {"role": "user", "content": prompt},
                    ],
                    "max_tokens": 200,
                    "temperature": 0.3,
                },
                timeout=14.0,  # Slightly under engine timeout to allow cleanup
            )

            if response.status_code == 429:
                return {
                    "status": "error",
                    "summary": None,
                    "model": None,
                    "detail": "rate limit exceeded",
                }

            if response.status_code == 401:
                return {
                    "status": "error",
                    "summary": None,
                    "model": None,
                    "detail": "invalid API key",
                }

            if response.status_code >= 400:
                return {
                    "status": "error",
                    "summary": None,
                    "model": None,
                    "detail": f"HTTP {response.status_code}",
                }

            data = response.json()

            summary_text = (
                data.get("choices", [{}])[0]
                .get("message", {})
                .get("content", "")
                .strip()
            )

            if not summary_text:
                return {
                    "status": "error",
                    "summary": None,
                    "model": None,
                    "detail": "empty response from API",
                }

            return {
                "status": "generated",
                "summary": summary_text,
                "model": "gpt-3.5-turbo",
            }

        except httpx.TimeoutException:
            return {
                "status": "error",
                "summary": None,
                "model": None,
                "detail": "request timed out",
            }
        except (httpx.RequestError, KeyError, IndexError, ValueError) as e:
            return {
                "status": "error",
                "summary": None,
                "model": None,
                "detail": str(e),
            }

    def _build_prompt(self, url: str, parsed_url: dict) -> str:
        """Build the LLM prompt from URL, parsed data, and analysis findings.

        Args:
            url: The original URL.
            parsed_url: Pre-parsed URL components and optional findings dict.

        Returns:
            A formatted prompt string for the LLM.
        """
        domain = parsed_url.get("registered_domain") or parsed_url.get("domain", "")
        subdomain = parsed_url.get("subdomain", "")
        suffix = parsed_url.get("suffix", "")
        findings = parsed_url.get("findings", {})

        parts = [
            "Analyze the following URL and its metadata:",
            f"URL: {url}",
            f"Domain: {domain}",
        ]

        if subdomain:
            parts.append(f"Subdomain: {subdomain}")
        if suffix:
            parts.append(f"TLD: {suffix}")

        # Include findings from other engines if available
        if findings:
            parts.append("\nAnalysis findings from other engines:")
            for engine_name, result in findings.items():
                if isinstance(result, dict) and "error" not in result:
                    parts.append(f"  {engine_name}: {result}")

        parts.append(
            "\nProvide a brief security assessment based on the domain structure "
            "and any observable risk indicators."
        )

        return "\n".join(parts)
