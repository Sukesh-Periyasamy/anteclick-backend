"""Domain Similarity Engine — detects homograph attacks and typosquatting.

Checks domains for Cyrillic/Latin homoglyph substitutions and calculates
Levenshtein distance to known brand names. Flags domains that are visually
similar to popular brands, which is a common phishing technique.

This engine is CPU-only (no network calls) with a 1-second timeout.
"""

import httpx

from app.engines.base import BaseEngine


class DomainSimilarityEngine(BaseEngine):
    """Detect homograph attacks and brand typosquatting via domain analysis."""

    # Known brands to check against
    BRANDS = [
        "paypal", "google", "apple", "microsoft", "amazon",
        "facebook", "netflix", "instagram", "twitter", "linkedin",
        "chase", "wellsfargo", "bankofamerica", "citibank",
    ]

    # Homograph character mappings (Cyrillic/Latin lookalikes)
    # Single-character mappings
    HOMOGLYPHS: dict[str, str] = {
        "\u0430": "a",  # Cyrillic а → Latin a
        "\u0435": "e",  # Cyrillic е → Latin e
        "\u043e": "o",  # Cyrillic о → Latin o
        "\u0440": "p",  # Cyrillic р → Latin p
        "\u0441": "c",  # Cyrillic с → Latin c
        "\u0443": "y",  # Cyrillic у → Latin y
        "\u0445": "x",  # Cyrillic х → Latin x
        "\u0456": "i",  # Cyrillic і → Latin i
        "\u0458": "j",  # Cyrillic ј → Latin j
        "\u0455": "s",  # Cyrillic ѕ → Latin s
        "\u0501": "d",  # Cyrillic ԁ → Latin d
        "\u0261": "g",  # Latin ɡ (script g) → Latin g
        "1": "l",       # Digit 1 → Latin l
        "0": "o",       # Digit 0 → Latin o
        "rn": "m",      # Multi-char: rn looks like m
    }

    def __init__(self) -> None:
        super().__init__(name="domain_similarity", timeout=1.0)

    async def analyze(
        self, url: str, parsed_url: dict, client: httpx.AsyncClient
    ) -> dict:
        """Analyze domain for homograph attacks and brand similarity.

        Args:
            url: The original URL being analyzed.
            parsed_url: Pre-parsed URL components (must contain 'domain' key).
            client: Shared httpx client (unused — this engine is CPU-only).

        Returns:
            Dict with homograph_detected, similar_brands, confusable_chars,
            and levenshtein_matches fields.
        """
        domain = parsed_url.get("domain", "")

        results: dict = {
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

        # Check brand similarity using Levenshtein distance
        for brand in self.BRANDS:
            distance = self._levenshtein(normalized, brand)
            if 0 < distance <= 2:
                results["similar_brands"].append({
                    "brand": brand,
                    "distance": distance,
                })
                results["levenshtein_matches"].append(brand)

        return results

    def _normalize_homoglyphs(self, domain: str) -> str:
        """Replace known homoglyph characters with their Latin equivalents.

        Processes multi-character mappings (like 'rn' → 'm') first, then
        single-character mappings to avoid conflicts.

        Args:
            domain: The domain string to normalize.

        Returns:
            Domain with all known homoglyphs replaced by Latin characters.
        """
        normalized = domain

        # Process multi-character homoglyphs first (longer keys first)
        multi_char = {k: v for k, v in self.HOMOGLYPHS.items() if len(k) > 1}
        for homoglyph, latin in sorted(multi_char.items(), key=lambda x: -len(x[0])):
            normalized = normalized.replace(homoglyph, latin)

        # Then process single-character homoglyphs
        single_char = {k: v for k, v in self.HOMOGLYPHS.items() if len(k) == 1}
        for homoglyph, latin in single_char.items():
            normalized = normalized.replace(homoglyph, latin)

        return normalized

    def _find_confusables(self, domain: str) -> list[dict]:
        """Identify which characters in the domain are homoglyph substitutions.

        Handles both single-character and multi-character homoglyphs.

        Args:
            domain: The domain string to inspect.

        Returns:
            List of dicts with 'original', 'replacement', and 'position' for
            each confusable character/sequence found.
        """
        confusables = []
        # Track positions already consumed by multi-char matches
        consumed: set[int] = set()

        # Check multi-character homoglyphs first
        multi_char = {k: v for k, v in self.HOMOGLYPHS.items() if len(k) > 1}
        for homoglyph, latin in sorted(multi_char.items(), key=lambda x: -len(x[0])):
            start = 0
            while True:
                idx = domain.find(homoglyph, start)
                if idx == -1:
                    break
                # Mark all positions in this match as consumed
                positions = set(range(idx, idx + len(homoglyph)))
                if not positions & consumed:
                    confusables.append({
                        "original": homoglyph,
                        "replacement": latin,
                        "position": idx,
                    })
                    consumed.update(positions)
                start = idx + 1

        # Check single-character homoglyphs
        single_char = {k: v for k, v in self.HOMOGLYPHS.items() if len(k) == 1}
        for i, char in enumerate(domain):
            if i in consumed:
                continue
            if char in single_char:
                confusables.append({
                    "original": char,
                    "replacement": single_char[char],
                    "position": i,
                })

        # Sort by position for consistent output
        confusables.sort(key=lambda x: x["position"])
        return confusables

    def _levenshtein(self, s1: str, s2: str) -> int:
        """Calculate the Levenshtein (edit) distance between two strings.

        Uses the standard dynamic programming approach with O(min(m,n)) space.

        Args:
            s1: First string.
            s2: Second string.

        Returns:
            The minimum number of single-character edits (insertions, deletions,
            or substitutions) required to transform s1 into s2.
        """
        if len(s1) < len(s2):
            return self._levenshtein(s2, s1)

        if len(s2) == 0:
            return len(s1)

        previous_row = list(range(len(s2) + 1))

        for i, c1 in enumerate(s1):
            current_row = [i + 1]
            for j, c2 in enumerate(s2):
                # Cost is 0 if characters match, 1 otherwise
                insertions = previous_row[j + 1] + 1
                deletions = current_row[j] + 1
                substitutions = previous_row[j] + (0 if c1 == c2 else 1)
                current_row.append(min(insertions, deletions, substitutions))
            previous_row = current_row

        return previous_row[-1]
