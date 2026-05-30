import asyncio
from abc import ABC, abstractmethod

import httpx


class BaseEngine(ABC):
    """Abstract base class for all analysis engines.

    All concrete engines inherit from this class and implement the
    `analyze` method. The `safe_analyze` wrapper provides timeout
    enforcement and exception handling so a single engine failure
    never propagates to the orchestrator.
    """

    def __init__(self, name: str, timeout: float = 5.0):
        self.name = name
        self.timeout = timeout

    @abstractmethod
    async def analyze(
        self, url: str, parsed_url: dict, client: httpx.AsyncClient
    ) -> dict:
        """Run analysis and return results dict.

        Args:
            url: The original URL being analyzed.
            parsed_url: Pre-parsed URL components (domain, subdomain, suffix, etc.).
            client: Shared httpx.AsyncClient for making HTTP requests.

        Returns:
            A dict containing the engine's analysis results.
        """
        pass

    async def safe_analyze(
        self, url: str, parsed_url: dict, client: httpx.AsyncClient
    ) -> dict:
        """Wrap analyze with timeout and error handling.

        Ensures that engine failures are isolated — returns an error dict
        instead of raising, so the orchestrator can continue with other engines.

        Args:
            url: The original URL being analyzed.
            parsed_url: Pre-parsed URL components.
            client: Shared httpx.AsyncClient.

        Returns:
            The engine's results dict on success, or an error dict on failure.
        """
        try:
            return await asyncio.wait_for(
                self.analyze(url, parsed_url, client),
                timeout=self.timeout,
            )
        except asyncio.TimeoutError:
            return {"error": f"{self.name} timed out after {self.timeout}s"}
        except Exception as e:
            return {"error": f"{self.name} failed: {str(e)}"}
