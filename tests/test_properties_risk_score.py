"""Property-based tests for RiskCalculator score bounds and classification.

**Validates: Requirements 14.1, 14.2, 14.3**
Correctness Property 2: Risk Score Bounds and Classification

For all combinations of analysis signals, the calculated risk score is an
integer in [0, 100], and the classification is exactly one of "Safe",
"Warning", or "Dangerous".
"""

from hypothesis import given, settings
from hypothesis import strategies as st

from app.scoring.risk_calculator import RiskCalculator

# --- Strategies for generating engine result dicts ---

SECURITY_HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
]

SUSPICIOUS_KEYWORDS = ["login", "verify", "account", "password", "update"]

BRAND_NAMES = ["paypal", "google", "apple"]


@st.composite
def whois_strategy(draw):
    """Generate whois engine result: None, error dict, or valid data."""
    choice = draw(st.sampled_from(["none", "error", "data"]))
    if choice == "none":
        return None
    if choice == "error":
        return {"error": "whois lookup timed out"}
    domain_age_days = draw(st.integers(min_value=0, max_value=1000))
    return {"domain_age_days": domain_age_days}


@st.composite
def ssl_strategy(draw):
    """Generate ssl engine result: None, error dict, or valid data."""
    choice = draw(st.sampled_from(["none", "error", "data"]))
    if choice == "none":
        return None
    if choice == "error":
        return {"error": "ssl connection failed"}
    valid = draw(st.booleans())
    return {"valid": valid}


@st.composite
def security_strategy(draw):
    """Generate security engine result: None, error dict, or valid data."""
    choice = draw(st.sampled_from(["none", "error", "data"]))
    if choice == "none":
        return None
    if choice == "error":
        return {"error": "security check timed out"}
    num_missing = draw(st.integers(min_value=0, max_value=6))
    headers_missing = draw(
        st.lists(
            st.sampled_from(SECURITY_HEADERS),
            min_size=num_missing,
            max_size=num_missing,
            unique=True,
        )
    )
    return {"headers_missing": headers_missing}


@st.composite
def ip_strategy(draw):
    """Generate ip engine result: None, error dict, or valid data."""
    choice = draw(st.sampled_from(["none", "error", "data"]))
    if choice == "none":
        return None
    if choice == "error":
        return {"error": "ip lookup failed"}
    abuse_asn = draw(st.booleans())
    return {"abuse_asn": abuse_asn}


@st.composite
def redirects_strategy(draw):
    """Generate redirects engine result: None, error dict, or valid data."""
    choice = draw(st.sampled_from(["none", "error", "data"]))
    if choice == "none":
        return None
    if choice == "error":
        return {"error": "redirect analysis timed out"}
    suspicious = draw(st.booleans())
    cross_domain = draw(st.booleans())
    total_redirects = draw(st.integers(min_value=0, max_value=15))
    return {
        "suspicious": suspicious,
        "cross_domain": cross_domain,
        "total_redirects": total_redirects,
    }


@st.composite
def domain_similarity_strategy(draw):
    """Generate domain_similarity engine result: None, error dict, or valid data."""
    choice = draw(st.sampled_from(["none", "error", "data"]))
    if choice == "none":
        return None
    if choice == "error":
        return {"error": "domain similarity check failed"}
    homograph_detected = draw(st.booleans())
    num_brands = draw(st.integers(min_value=0, max_value=3))
    similar_brands = draw(
        st.lists(
            st.fixed_dictionaries(
                {
                    "brand": st.sampled_from(BRAND_NAMES),
                    "distance": st.integers(min_value=1, max_value=2),
                }
            ),
            min_size=num_brands,
            max_size=num_brands,
        )
    )
    return {
        "homograph_detected": homograph_detected,
        "similar_brands": similar_brands,
    }


@st.composite
def reputation_strategy(draw):
    """Generate reputation engine result: None, error dict, or valid data."""
    choice = draw(st.sampled_from(["none", "error", "data"]))
    if choice == "none":
        return None
    if choice == "error":
        return {"error": "reputation service unavailable"}
    blacklisted = draw(st.booleans())
    return {"blacklisted": blacklisted}


@st.composite
def content_strategy(draw):
    """Generate content engine result: None, error dict, or valid data."""
    choice = draw(st.sampled_from(["none", "error", "data"]))
    if choice == "none":
        return None
    if choice == "error":
        return {"error": "content scraping failed"}
    num_keywords = draw(st.integers(min_value=0, max_value=5))
    suspicious_keywords = draw(
        st.lists(
            st.sampled_from(SUSPICIOUS_KEYWORDS),
            min_size=num_keywords,
            max_size=num_keywords,
        )
    )
    return {"suspicious_keywords": suspicious_keywords}


@st.composite
def analysis_report_strategy(draw):
    """Generate a complete analysis report with random engine results."""
    return {
        "whois": draw(whois_strategy()),
        "ssl": draw(ssl_strategy()),
        "security": draw(security_strategy()),
        "ip": draw(ip_strategy()),
        "redirects": draw(redirects_strategy()),
        "domain_similarity": draw(domain_similarity_strategy()),
        "reputation": draw(reputation_strategy()),
        "content": draw(content_strategy()),
    }


# --- Property Tests ---

calculator = RiskCalculator()


class TestRiskScoreBoundsProperty:
    """Property: For all combinations of signals, score is in [0, 100]."""

    @given(report=analysis_report_strategy())
    @settings(max_examples=500)
    def test_score_is_bounded_integer(self, report):
        """**Validates: Requirements 14.1, 14.2**

        For ALL generated reports, calculator.calculate(report) returns
        an int in [0, 100].
        """
        score = calculator.calculate(report)

        assert isinstance(score, int), f"Score must be an integer, got {type(score)}"
        assert 0 <= score <= 100, f"Score must be in [0, 100], got {score}"

    @given(report=analysis_report_strategy())
    @settings(max_examples=500)
    def test_classification_is_valid(self, report):
        """**Validates: Requirements 14.3**

        For ALL generated reports, calculator.classify(score) returns
        exactly one of "Safe", "Warning", or "Dangerous".
        """
        score = calculator.calculate(report)
        classification = calculator.classify(score)

        valid_classifications = {"Safe", "Warning", "Dangerous"}
        assert classification in valid_classifications, (
            f"Classification must be one of {valid_classifications}, "
            f"got '{classification}' for score {score}"
        )

    @given(report=analysis_report_strategy())
    @settings(max_examples=500)
    def test_classification_matches_score_range(self, report):
        """**Validates: Requirements 14.3**

        Classification matches the defined score ranges:
        0-30 = "Safe", 31-60 = "Warning", 61-100 = "Dangerous".
        """
        score = calculator.calculate(report)
        classification = calculator.classify(score)

        if score <= 30:
            assert classification == "Safe", (
                f"Score {score} should be 'Safe', got '{classification}'"
            )
        elif score <= 60:
            assert classification == "Warning", (
                f"Score {score} should be 'Warning', got '{classification}'"
            )
        else:
            assert classification == "Dangerous", (
                f"Score {score} should be 'Dangerous', got '{classification}'"
            )


# --- Property Tests for Correctness Property 3: Risk Score Monotonicity ---
# **Validates: Requirements 14.2**
#
# For any report R and any signal S:
#   score(R + S) >= score(R)   (adding a signal never decreases score)
#   score(R - S) <= score(R)   (removing a signal never increases score)


@st.composite
def base_report_strategy(draw):
    """Generate a base report where all signals are in their 'safe' state.

    This gives us a clean baseline to add individual signals to.
    """
    # whois: domain age >= 30 (safe)
    whois_choice = draw(st.sampled_from(["none", "safe"]))
    if whois_choice == "none":
        whois = None
    else:
        whois = {"domain_age_days": draw(st.integers(min_value=30, max_value=3650))}

    # ssl: valid (safe)
    ssl_choice = draw(st.sampled_from(["valid"]))
    ssl = {"valid": True} if ssl_choice == "valid" else None

    # security: fewer than 3 headers missing (safe)
    num_missing = draw(st.integers(min_value=0, max_value=2))
    headers_missing = draw(
        st.lists(
            st.sampled_from(SECURITY_HEADERS),
            min_size=num_missing,
            max_size=num_missing,
            unique=True,
        )
    )
    security = {"headers_missing": headers_missing}

    # ip: no abuse ASN (safe)
    ip = {"abuse_asn": False}

    # redirects: not suspicious (safe)
    redirects = {
        "suspicious": False,
        "cross_domain": False,
        "total_redirects": draw(st.integers(min_value=0, max_value=5)),
    }

    # domain_similarity: no homograph, no similar brands (safe)
    domain_similarity = {"homograph_detected": False, "similar_brands": []}

    # reputation: not blacklisted (safe)
    reputation = {"blacklisted": False}

    # content: no suspicious keywords (safe)
    content = {"suspicious_keywords": []}

    return {
        "whois": whois,
        "ssl": ssl,
        "security": security,
        "ip": ip,
        "redirects": redirects,
        "domain_similarity": domain_similarity,
        "reputation": reputation,
        "content": content,
    }


class TestRiskScoreMonotonicityProperty:
    """Property: Adding a signal never decreases score; removing never increases.

    **Validates: Requirements 14.2**
    Correctness Property 3: Risk Score Weight Additivity
    """

    @given(report=base_report_strategy())
    @settings(max_examples=200)
    def test_adding_new_domain_signal_never_decreases_score(self, report):
        """**Validates: Requirements 14.2**

        Adding new_domain signal (whois with domain_age_days < 30) never
        decreases the score.
        """
        base_score = calculator.calculate(report)

        # Add new_domain signal: set domain age < 30 days
        report_with_signal = {**report, "whois": {"domain_age_days": 5}}
        signal_score = calculator.calculate(report_with_signal)

        assert signal_score >= base_score, (
            f"Adding new_domain signal decreased score: "
            f"{base_score} -> {signal_score}"
        )

    @given(report=base_report_strategy())
    @settings(max_examples=200)
    def test_removing_new_domain_signal_never_increases_score(self, report):
        """**Validates: Requirements 14.2**

        Removing new_domain signal never increases the score.
        """
        # Start with signal present
        report_with_signal = {**report, "whois": {"domain_age_days": 5}}
        score_with_signal = calculator.calculate(report_with_signal)

        # Remove signal: set domain age >= 30
        report_without_signal = {**report, "whois": {"domain_age_days": 365}}
        score_without_signal = calculator.calculate(report_without_signal)

        assert score_without_signal <= score_with_signal, (
            f"Removing new_domain signal increased score: "
            f"{score_with_signal} -> {score_without_signal}"
        )

    @given(report=base_report_strategy())
    @settings(max_examples=200)
    def test_adding_no_ssl_signal_never_decreases_score(self, report):
        """**Validates: Requirements 14.2**

        Adding no_ssl signal (ssl = None) never decreases the score.
        """
        base_score = calculator.calculate(report)

        # Add no_ssl signal: set ssl to None
        report_with_signal = {**report, "ssl": None}
        signal_score = calculator.calculate(report_with_signal)

        assert signal_score >= base_score, (
            f"Adding no_ssl signal decreased score: "
            f"{base_score} -> {signal_score}"
        )

    @given(report=base_report_strategy())
    @settings(max_examples=200)
    def test_removing_no_ssl_signal_never_increases_score(self, report):
        """**Validates: Requirements 14.2**

        Removing no_ssl signal (ssl becomes valid) never increases the score.
        """
        # Start with signal present
        report_with_signal = {**report, "ssl": None}
        score_with_signal = calculator.calculate(report_with_signal)

        # Remove signal: set ssl to valid
        report_without_signal = {**report, "ssl": {"valid": True}}
        score_without_signal = calculator.calculate(report_without_signal)

        assert score_without_signal <= score_with_signal, (
            f"Removing no_ssl signal increased score: "
            f"{score_with_signal} -> {score_without_signal}"
        )

    @given(report=base_report_strategy())
    @settings(max_examples=200)
    def test_adding_missing_headers_signal_never_decreases_score(self, report):
        """**Validates: Requirements 14.2**

        Adding missing_headers signal (3+ headers missing) never decreases
        the score.
        """
        base_score = calculator.calculate(report)

        # Add missing_headers signal: 3+ headers missing
        report_with_signal = {
            **report,
            "security": {
                "headers_missing": [
                    "Strict-Transport-Security",
                    "Content-Security-Policy",
                    "X-Frame-Options",
                ]
            },
        }
        signal_score = calculator.calculate(report_with_signal)

        assert signal_score >= base_score, (
            f"Adding missing_headers signal decreased score: "
            f"{base_score} -> {signal_score}"
        )

    @given(report=base_report_strategy())
    @settings(max_examples=200)
    def test_removing_missing_headers_signal_never_increases_score(self, report):
        """**Validates: Requirements 14.2**

        Removing missing_headers signal never increases the score.
        """
        # Start with signal present
        report_with_signal = {
            **report,
            "security": {
                "headers_missing": [
                    "Strict-Transport-Security",
                    "Content-Security-Policy",
                    "X-Frame-Options",
                ]
            },
        }
        score_with_signal = calculator.calculate(report_with_signal)

        # Remove signal: fewer than 3 headers missing
        report_without_signal = {**report, "security": {"headers_missing": []}}
        score_without_signal = calculator.calculate(report_without_signal)

        assert score_without_signal <= score_with_signal, (
            f"Removing missing_headers signal increased score: "
            f"{score_with_signal} -> {score_without_signal}"
        )

    @given(report=base_report_strategy())
    @settings(max_examples=200)
    def test_adding_abuse_asn_signal_never_decreases_score(self, report):
        """**Validates: Requirements 14.2**

        Adding abuse_asn signal never decreases the score.
        """
        base_score = calculator.calculate(report)

        # Add abuse_asn signal
        report_with_signal = {**report, "ip": {"abuse_asn": True}}
        signal_score = calculator.calculate(report_with_signal)

        assert signal_score >= base_score, (
            f"Adding abuse_asn signal decreased score: "
            f"{base_score} -> {signal_score}"
        )

    @given(report=base_report_strategy())
    @settings(max_examples=200)
    def test_removing_abuse_asn_signal_never_increases_score(self, report):
        """**Validates: Requirements 14.2**

        Removing abuse_asn signal never increases the score.
        """
        # Start with signal present
        report_with_signal = {**report, "ip": {"abuse_asn": True}}
        score_with_signal = calculator.calculate(report_with_signal)

        # Remove signal
        report_without_signal = {**report, "ip": {"abuse_asn": False}}
        score_without_signal = calculator.calculate(report_without_signal)

        assert score_without_signal <= score_with_signal, (
            f"Removing abuse_asn signal increased score: "
            f"{score_with_signal} -> {score_without_signal}"
        )

    @given(report=base_report_strategy())
    @settings(max_examples=200)
    def test_adding_suspicious_redirects_signal_never_decreases_score(self, report):
        """**Validates: Requirements 14.2**

        Adding suspicious_redirects signal never decreases the score.
        """
        base_score = calculator.calculate(report)

        # Add suspicious_redirects signal
        report_with_signal = {
            **report,
            "redirects": {
                "suspicious": True,
                "cross_domain": False,
                "total_redirects": 2,
            },
        }
        signal_score = calculator.calculate(report_with_signal)

        assert signal_score >= base_score, (
            f"Adding suspicious_redirects signal decreased score: "
            f"{base_score} -> {signal_score}"
        )

    @given(report=base_report_strategy())
    @settings(max_examples=200)
    def test_removing_suspicious_redirects_signal_never_increases_score(self, report):
        """**Validates: Requirements 14.2**

        Removing suspicious_redirects signal never increases the score.
        """
        # Start with signal present
        report_with_signal = {
            **report,
            "redirects": {
                "suspicious": True,
                "cross_domain": False,
                "total_redirects": 2,
            },
        }
        score_with_signal = calculator.calculate(report_with_signal)

        # Remove signal
        report_without_signal = {
            **report,
            "redirects": {
                "suspicious": False,
                "cross_domain": False,
                "total_redirects": 0,
            },
        }
        score_without_signal = calculator.calculate(report_without_signal)

        assert score_without_signal <= score_with_signal, (
            f"Removing suspicious_redirects signal increased score: "
            f"{score_with_signal} -> {score_without_signal}"
        )

    @given(report=base_report_strategy())
    @settings(max_examples=200)
    def test_adding_domain_similarity_signal_never_decreases_score(self, report):
        """**Validates: Requirements 14.2**

        Adding domain_similarity signal never decreases the score.
        """
        base_score = calculator.calculate(report)

        # Add domain_similarity signal: homograph detected
        report_with_signal = {
            **report,
            "domain_similarity": {
                "homograph_detected": True,
                "similar_brands": [],
            },
        }
        signal_score = calculator.calculate(report_with_signal)

        assert signal_score >= base_score, (
            f"Adding domain_similarity signal decreased score: "
            f"{base_score} -> {signal_score}"
        )

    @given(report=base_report_strategy())
    @settings(max_examples=200)
    def test_removing_domain_similarity_signal_never_increases_score(self, report):
        """**Validates: Requirements 14.2**

        Removing domain_similarity signal never increases the score.
        """
        # Start with signal present
        report_with_signal = {
            **report,
            "domain_similarity": {
                "homograph_detected": True,
                "similar_brands": [],
            },
        }
        score_with_signal = calculator.calculate(report_with_signal)

        # Remove signal
        report_without_signal = {
            **report,
            "domain_similarity": {
                "homograph_detected": False,
                "similar_brands": [],
            },
        }
        score_without_signal = calculator.calculate(report_without_signal)

        assert score_without_signal <= score_with_signal, (
            f"Removing domain_similarity signal increased score: "
            f"{score_with_signal} -> {score_without_signal}"
        )

    @given(report=base_report_strategy())
    @settings(max_examples=200)
    def test_adding_reputation_blacklisted_signal_never_decreases_score(self, report):
        """**Validates: Requirements 14.2**

        Adding reputation blacklisted signal never decreases the score.
        """
        base_score = calculator.calculate(report)

        # Add reputation blacklisted signal
        report_with_signal = {**report, "reputation": {"blacklisted": True}}
        signal_score = calculator.calculate(report_with_signal)

        assert signal_score >= base_score, (
            f"Adding reputation blacklisted signal decreased score: "
            f"{base_score} -> {signal_score}"
        )

    @given(report=base_report_strategy())
    @settings(max_examples=200)
    def test_removing_reputation_blacklisted_signal_never_increases_score(self, report):
        """**Validates: Requirements 14.2**

        Removing reputation blacklisted signal never increases the score.
        """
        # Start with signal present
        report_with_signal = {**report, "reputation": {"blacklisted": True}}
        score_with_signal = calculator.calculate(report_with_signal)

        # Remove signal
        report_without_signal = {**report, "reputation": {"blacklisted": False}}
        score_without_signal = calculator.calculate(report_without_signal)

        assert score_without_signal <= score_with_signal, (
            f"Removing reputation blacklisted signal increased score: "
            f"{score_with_signal} -> {score_without_signal}"
        )


# --- Property Tests for Correctness Property 9: Score Classification Monotonicity ---
# **Validates: Requirements 14.3**
#
# For all pairs of scores (a, b) where a < b, the classification of a is never
# more severe than the classification of b. The classification function is
# monotonically non-decreasing in severity.


class TestScoreClassificationMonotonicity:
    """Property: For all score pairs (a < b), severity(a) <= severity(b).

    **Validates: Requirements 14.3**
    Correctness Property 9: Score Classification Monotonicity
    """

    SEVERITY_ORDER = {"Safe": 0, "Warning": 1, "Dangerous": 2}

    @given(
        a=st.integers(min_value=0, max_value=100),
        b=st.integers(min_value=0, max_value=100),
    )
    @settings(max_examples=500)
    def test_classification_monotonicity(self, a, b):
        """**Validates: Requirements 14.3**

        For all score pairs where a < b, the severity of classify(a) is
        never greater than the severity of classify(b).
        """
        from hypothesis import assume

        assume(a < b)

        classification_a = calculator.classify(a)
        classification_b = calculator.classify(b)

        severity_a = self.SEVERITY_ORDER[classification_a]
        severity_b = self.SEVERITY_ORDER[classification_b]

        assert severity_a <= severity_b, (
            f"Classification monotonicity violated: "
            f"score {a} -> '{classification_a}' (severity {severity_a}), "
            f"score {b} -> '{classification_b}' (severity {severity_b})"
        )
