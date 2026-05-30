"""DNS Intelligence Engine — queries DNS records for a domain."""

import dns.asyncresolver
import dns.resolver
import httpx

from app.engines.base import BaseEngine


class DnsIntelEngine(BaseEngine):
    """Query A, AAAA, MX, TXT, NS, CNAME records using dnspython async resolver."""

    def __init__(self):
        super().__init__(name="dns_intel", timeout=2.0)

    async def analyze(
        self, url: str, parsed_url: dict, client: httpx.AsyncClient
    ) -> dict:
        """Resolve DNS records for the registered domain.

        Args:
            url: The original URL being analyzed.
            parsed_url: Pre-parsed URL components containing 'registered_domain'.
            client: Shared httpx.AsyncClient (unused for DNS queries).

        Returns:
            Dict with keys: a_records, aaaa_records, mx_records,
            txt_records, ns_records, cname_records — each a list of strings.
        """
        domain = parsed_url.get("registered_domain", "")

        record_types = {
            "a_records": "A",
            "aaaa_records": "AAAA",
            "mx_records": "MX",
            "txt_records": "TXT",
            "ns_records": "NS",
            "cname_records": "CNAME",
        }

        results: dict[str, list[str]] = {key: [] for key in record_types}

        resolver = dns.asyncresolver.Resolver()
        resolver.lifetime = self.timeout

        for result_key, rdtype in record_types.items():
            try:
                answer = await dns.asyncresolver.resolve(domain, rdtype)
                results[result_key] = [rdata.to_text() for rdata in answer]
            except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
                # Domain exists but has no record of this type, or domain doesn't exist
                results[result_key] = []
            except (dns.resolver.NoNameservers, dns.resolver.LifetimeTimeout):
                # No nameservers available or query timed out for this record type
                results[result_key] = []
            except Exception:
                # Catch any other DNS-related exceptions gracefully
                results[result_key] = []

        return results
