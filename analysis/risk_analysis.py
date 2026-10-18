# ==============================================================================================================
# VULNX-VAPT
# Module: Risk Analysis
# Purpose: Take the OWASP Top 10:2025 findings produced by the live scan
#          (Option 3) and produce a risk assessment of THOSE findings only:
#          CVSS v3.1 scoring, priority ranking, overall target risk, OWASP
#          category breakdown, business impact summary, confidence level and
#          finding-specific remediation guidance.
#
# How scoring works (important):
#   The OWASP scan assigns every finding an evidence-based risk level
#   (Low / Medium / High / Critical, with "(Potential)" when it still needs
#   manual validation). This module converts that level into a representative
#   CVSS v3.1 vector for the finding's OWASP category, so the CVSS score,
#   severity and priority order always agree with what the scan actually
#   detected. These are ESTIMATED scores for a baseline scan - not a confirmed
#   per-instance CVSS rating. A finding that supplies its own "cvss_vector"
#   (for example a CVE match) always overrides the estimate.
# ==============================================================================================================
 
import math
import re
from datetime import datetime, timezone
 
 
MODULE_NAME = "Risk Analysis"
CVSS_VERSION = "3.1"
OWASP_STANDARD = "OWASP Top 10:2025"
 
 
# ==============================================================================================================
# SECTION 1: CVSS CONFIGURATION
# ==============================================================================================================
 
AV_VALUES = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
AC_VALUES = {"L": 0.77, "H": 0.44}
UI_VALUES = {"N": 0.85, "R": 0.62}
CIA_VALUES = {"N": 0.00, "L": 0.22, "H": 0.56}
 
 
# ==============================================================================================================
# SECTION 2: OWASP TOP 10:2025 -> CVSS VECTORS (per category, per risk level)
# ==============================================================================================================
# OWASP Top 10:2025 categories:
#   A01 Broken Access Control (includes SSRF)   A06 Insecure Design
#   A02 Security Misconfiguration               A07 Authentication Failures
#   A03 Software Supply Chain Failures          A08 Software or Data Integrity Failures
#   A04 Cryptographic Failures                  A09 Security Logging & Alerting Failures
#   A05 Injection                               A10 Mishandling of Exceptional Conditions
#
# Each category has a representative vector for each risk level the scan can
# assign. Every vector is checked by the self-test to land inside its band
# (Low 0.1-3.9, Medium 4.0-6.9, High 7.0-8.9, Critical 9.0-10.0).
 
TIER_ORDER = ["Low", "Medium", "High", "Critical"]
 
CVSS_TIER_VECTORS = {
    "A01": {
        "Low": "CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N",
        "Medium": "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:U/C:L/I:L/A:N",
        "High": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
        "Critical": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
    },
    "A02": {
        "Low": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "Medium": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
        "High": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
        "Critical": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    },
    "A03": {
        "Low": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "Medium": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
        "High": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "Critical": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    },
    "A04": {
        "Low": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "Medium": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:N/A:N",
        "High": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "Critical": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
    },
    "A05": {
        "Low": "CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N",
        "Medium": "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:U/C:L/I:L/A:N",
        "High": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
        "Critical": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    },
    "A06": {
        "Low": "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N",
        "Medium": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N",
        "High": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
    },
    "A07": {
        "Low": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "Medium": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:N/A:N",
        "High": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "Critical": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
    },
    "A08": {
        "Low": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "Medium": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:L/A:N",
        "High": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:H/A:N",
        "Critical": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H",
    },
    "A09": {
        "Low": "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:N/I:N/A:L",
        "Medium": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:L",
    },
    "A10": {
        "Low": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "Medium": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "High": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:H",
        "Critical": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    },
}
 
# Highest defined vector per category (kept for compatibility / self-test).
OWASP_CVSS_VECTORS = {
    code: tiers[[t for t in TIER_ORDER if t in tiers][-1]]
    for code, tiers in CVSS_TIER_VECTORS.items()
}
 
OWASP_RECOMMENDATIONS = {
    "A01": (
        "Enforce server-side authorization checks on every protected route "
        "and object reference. Restrict CORS to an explicit list of trusted "
        "origins, and allow-list any server-side fetch/redirect destination "
        "(block internal IP ranges and cloud metadata endpoints)."
    ),
    "A02": (
        "Harden the configuration: set the recommended security headers "
        "(CSP, X-Content-Type-Options, X-Frame-Options/frame-ancestors, "
        "Referrer-Policy, Permissions-Policy, HSTS), remove exposed files "
        "and debug features, and disable directory listing and unneeded "
        "HTTP methods."
    ),
    "A03": (
        "Remove publicly exposed dependency manifests, keep an inventory "
        "(SBOM) of all components and exact versions, hide version banners, "
        "and patch or upgrade any component with a known CVE affecting the "
        "version in use."
    ),
    "A04": (
        "Enforce HTTPS everywhere (redirect HTTP to HTTPS and enable HSTS), "
        "install a valid certificate from a trusted CA and renew it before "
        "expiry, and disable legacy TLS versions and weak cipher suites."
    ),
    "A05": (
        "Use parameterized queries / prepared statements, validate and "
        "contextually encode untrusted input, and run authorized injection "
        "and XSS testing on every input point before go-live."
    ),
    "A06": (
        "Review business workflows and threat models with the development "
        "team and add server-side enforcement for every security-relevant "
        "business rule."
    ),
    "A07": (
        "Set Secure, HttpOnly and SameSite on session cookies, serve login "
        "forms only over HTTPS, enforce strong password policy with "
        "rate-limiting/lockout, and add multi-factor authentication for "
        "sensitive accounts."
    ),
    "A08": (
        "Add Subresource Integrity (integrity attribute) to third-party "
        "scripts and styles, load all resources over HTTPS, and verify "
        "CI/CD and update integrity (signed artifacts, trusted sources)."
    ),
    "A09": (
        "Implement centralized logging for authentication, access-control "
        "and input-validation failures, and configure alerting so attacks "
        "are detected in real time."
    ),
    "A10": (
        "Return generic error pages (no stack traces or framework details), "
        "add a central exception handler that fails safely, and make sure "
        "malformed or oversized requests are rejected cleanly instead of "
        "causing server errors."
    ),
}
 
# Finding-specific advice: if the evidence/summary text contains the keyword,
# the matching sentence is appended to the category recommendation, so the
# advice follows what the scan actually detected.
SPECIFIC_RECOMMENDATIONS = {
    "A01": [
        ("reflects an arbitrary origin",
         "Do not reflect the request Origin; validate it against an "
         "allow-list and never combine it with Allow-Credentials: true."),
        ("access-control-allow-origin",
         "Review the CORS policy and restrict it to trusted origins."),
        ("url/host-accepting",
         "Validate and allow-list values of URL/host/path parameters "
         "(SSRF and open-redirect protection)."),
        ("robots.txt",
         "Do not rely on robots.txt to hide paths; require authentication "
         "and authorization on every sensitive path."),
    ],
    "A02": [
        ("missing headers",
         "Add the missing security headers listed in the evidence."),
        ("directory listing",
         "Disable directory listing on the web server."),
        (".git/head",
         "Remove the .git directory from the web root and rotate any "
         "secrets it may have contained."),
        (".env",
         "Remove the .env file from the web root and rotate every secret "
         "it contains."),
        ("server-status",
         "Restrict the server-status page to trusted internal addresses."),
        ("phpinfo",
         "Remove phpinfo pages from production."),
        ("source map",
         "Remove JavaScript source maps from production builds."),
        ("trace method",
         "Disable the HTTP TRACE method."),
    ],
    "A03": [
        ("exposed manifest",
         "Block public access to dependency manifest and lock files."),
        ("versioned banner",
         "Hide version information in the Server / X-Powered-By headers "
         "and verify the disclosed version against CVE/NVD."),
    ],
    "A04": [
        ("plain http",
         "Serve the site over HTTPS only and redirect all HTTP traffic."),
        ("without redirecting to https",
         "Redirect the HTTP version of the site to HTTPS."),
        ("legacy tls",
         "Disable SSLv3, TLS 1.0 and TLS 1.1 on the server."),
        ("weak cipher",
         "Remove weak cipher suites (RC4, 3DES, NULL, EXPORT) from the "
         "server configuration."),
        ("certificate",
         "Renew or fix the TLS certificate and automate renewal."),
    ],
    "A05": [
        ("forms found",
         "Test every listed form and parameter for injection and XSS "
         "using an authorized tool such as a proxy-based scanner."),
    ],
    "A07": [
        ("cookie",
         "Add the missing Secure / HttpOnly / SameSite attributes to the "
         "cookies listed in the evidence."),
        ("plain http",
         "Move the login form to HTTPS immediately."),
        ("login form",
         "Test lockout, rate-limiting and MFA on the login form."),
    ],
    "A08": [
        ("without integrity",
         "Add integrity and crossorigin attributes to the listed external "
         "resources, or host them yourself."),
        ("mixed content",
         "Load the listed resources over HTTPS."),
    ],
    "A10": [
        ("detailed-error",
         "Disable debug mode and detailed error output in production."),
        ("http 5",
         "Investigate why invalid requests cause server errors and handle "
         "them explicitly."),
    ],
}
 
 
# ==============================================================================================================
# SECTION 3: GENERAL HELPERS
# ==============================================================================================================
 
def utc_timestamp():
    return datetime.now(timezone.utc).isoformat()
 
 
def safe_text(value, default="Not available"):
    if value is None:
        return default
    text = str(value).strip()
    return text if text else default
 
 
def roundup(value):
    """CVSS v3.1 Roundup function."""
    return math.ceil(value * 10) / 10
 
 
def classify_severity(score):
    if score is None:
        return "Unrated"
    if score == 0.0:
        return "None"
    if score < 4.0:
        return "Low"
    if score < 7.0:
        return "Medium"
    if score < 9.0:
        return "High"
    return "Critical"
 
 
SEVERITY_RANK = {
    "Critical": 5, "High": 4, "Medium": 3,
    "Low": 2, "None": 1, "Unrated": 0,
}
 
 
def _load_owasp_reference():
    """Category names and coverage from the OWASP module (with fallback)."""
 
    try:
        from vulnerability.owasp_top10 import OWASP_TOP_10, COVERAGE
        return dict(OWASP_TOP_10), dict(COVERAGE)
    except ImportError:
        return {
            "A01": "Broken Access Control",
            "A02": "Security Misconfiguration",
            "A03": "Software Supply Chain Failures",
            "A04": "Cryptographic Failures",
            "A05": "Injection",
            "A06": "Insecure Design",
            "A07": "Authentication Failures",
            "A08": "Software or Data Integrity Failures",
            "A09": "Security Logging & Alerting Failures",
            "A10": "Mishandling of Exceptional Conditions",
        }, {}
 
 
# ==============================================================================================================
# SECTION 4: CVSS VECTOR PARSING + CALCULATION
# ==============================================================================================================
 
def parse_cvss_vector(vector):
    if not isinstance(vector, str):
        raise ValueError("CVSS vector must be a string.")
 
    vector = vector.strip()
 
    if not vector.startswith("CVSS:3.1/"):
        raise ValueError("Only CVSS v3.1 vectors are supported.")
 
    parts = vector.split("/")
    metrics = {}
 
    for part in parts[1:]:
        if ":" not in part:
            raise ValueError(f"Invalid CVSS metric: {part}")
 
        key, value = part.split(":", 1)
 
        if key in metrics:
            raise ValueError(f"Duplicate CVSS metric: {key}")
 
        metrics[key] = value
 
    required = {"AV", "AC", "PR", "UI", "S", "C", "I", "A"}
 
    if set(metrics) != required:
        missing = required - set(metrics)
        extra = set(metrics) - required
        details = []
 
        if missing:
            details.append("Missing metrics: " + ", ".join(sorted(missing)))
        if extra:
            details.append("Unsupported metrics: " + ", ".join(sorted(extra)))
 
        raise ValueError("; ".join(details))
 
    valid_values = {
        "AV": {"N", "A", "L", "P"}, "AC": {"L", "H"}, "PR": {"N", "L", "H"},
        "UI": {"N", "R"}, "S": {"U", "C"}, "C": {"N", "L", "H"},
        "I": {"N", "L", "H"}, "A": {"N", "L", "H"},
    }
 
    for key, value in metrics.items():
        if value not in valid_values[key]:
            raise ValueError(f"Invalid value for CVSS metric {key}: {value}")
 
    return metrics
 
 
def calculate_cvss_v31(vector):
    """Calculate the real CVSS v3.1 base score. Returns (score, severity)."""
 
    metrics = parse_cvss_vector(vector)
 
    av = AV_VALUES[metrics["AV"]]
    ac = AC_VALUES[metrics["AC"]]
    ui = UI_VALUES[metrics["UI"]]
    scope = metrics["S"]
 
    pr_values = {
        "U": {"N": 0.85, "L": 0.62, "H": 0.27},
        "C": {"N": 0.85, "L": 0.68, "H": 0.50},
    }
    pr = pr_values[scope][metrics["PR"]]
 
    confidentiality = CIA_VALUES[metrics["C"]]
    integrity = CIA_VALUES[metrics["I"]]
    availability = CIA_VALUES[metrics["A"]]
 
    isc_base = 1 - ((1 - confidentiality) * (1 - integrity) * (1 - availability))
 
    if scope == "U":
        impact = 6.42 * isc_base
    else:
        impact = 7.52 * (isc_base - 0.029) - 3.25 * ((isc_base - 0.02) ** 15)
 
    exploitability = 8.22 * av * ac * pr * ui
 
    if impact <= 0:
        score = 0.0
    else:
        impact_factor = impact if scope == "U" else 1.08 * impact
        base_score = min(impact_factor + exploitability, 10.0)
        score = roundup(base_score)
 
    score = round(score, 1)
    return score, classify_severity(score)
 
 
# ==============================================================================================================
# SECTION 5: OWASP FINDING DETECTION, RISK LEVEL AND CONFIDENCE
# ==============================================================================================================
 
# Only findings that the OWASP scan actually raised are analysed.
ANALYSED_STATUSES = ("INDICATOR_DETECTED", "REQUIRES_VALIDATION")
 
 
def get_owasp_id(finding):
    """Extract the OWASP category id (A01..A10) from a finding, however
    main.py tagged it."""
 
    owasp_id = finding.get("owasp_id")
 
    if owasp_id in CVSS_TIER_VECTORS:
        return owasp_id
 
    finding_type = str(finding.get("type", ""))
 
    if finding_type.startswith("OWASP "):
        candidate = finding_type.replace("OWASP ", "").strip()
        if candidate in CVSS_TIER_VECTORS:
            return candidate
 
    return None
 
 
def parse_assessed_level(risk_level):
    """Split the scan's risk_level (e.g. 'High', 'Medium (Potential)') into
    (tier, is_potential). Returns (None, flag) if no usable level."""
 
    text = str(risk_level or "").strip()
    is_potential = "potential" in text.lower()
    base = re.sub(r"\(.*?\)", "", text).strip().title()
 
    return (base if base in TIER_ORDER else None), is_potential
 
 
def select_cvss_vector(owasp_id, tier):
    """Pick the representative vector for a category at a risk level. If the
    category has no vector at that level, use the nearest lower one."""
 
    tiers = CVSS_TIER_VECTORS[owasp_id]
    defined = [name for name in TIER_ORDER if name in tiers]
 
    if tier is None:
        return tiers[defined[-1]], defined[-1]
 
    index = TIER_ORDER.index(tier)
 
    for name in reversed(TIER_ORDER[: index + 1]):
        if name in tiers:
            return tiers[name], name
 
    return tiers[defined[0]], defined[0]
 
 
def get_confidence_level(status):
    """Confidence is about certainty of detection, kept separate from CVSS
    (which describes the technical severity of the vulnerability class)."""
 
    mapping = {
        "INDICATOR_DETECTED": "High - directly observed evidence on the live target",
        "REQUIRES_VALIDATION": "Medium - indicator found, needs manual confirmation",
        "NOT_TESTED": "Unknown - target could not be reached/tested",
        "ERROR": "Unknown - the check failed to complete",
    }
 
    return mapping.get(status, "Medium - needs manual confirmation")
 
 
def build_recommendation(owasp_id, text):
    """Category recommendation plus advice specific to the detected evidence."""
 
    base = OWASP_RECOMMENDATIONS[owasp_id]
    lowered = text.lower()
    extras = []
 
    for keyword, advice in SPECIFIC_RECOMMENDATIONS.get(owasp_id, []):
        if keyword in lowered and advice not in extras:
            extras.append(advice)
 
    if not extras:
        return base
 
    return base + " Specific to this finding: " + " ".join(extras)
 
 
# ==============================================================================================================
# SECTION 6: FINDING PREPARATION
# ==============================================================================================================
 
def prepare_finding(finding):
    """Prepare one OWASP finding for Risk Analysis: attach CVSS score that
    matches the scan's assessed risk level, confidence, impact and
    finding-specific recommendation."""
 
    if not isinstance(finding, dict):
        return None
 
    prepared = dict(finding)
    prepared["title"] = safe_text(prepared.get("title"), "Unspecified finding")
 
    owasp_id = get_owasp_id(prepared)
    status = safe_text(prepared.get("status"), "REQUIRES_VALIDATION")
 
    assessed_tier, is_potential = parse_assessed_level(prepared.get("risk_level"))
 
    # ---- Evidence text (used for display and specific advice) ----
    evidence = prepared.get("evidence", {})
 
    if isinstance(evidence, dict) and "items" in evidence:
        items = evidence.get("items", [])
        prepared["evidence_summary"] = (
            "; ".join(str(item) for item in items)
            if items else "No structured evidence was supplied."
        )
    elif isinstance(evidence, dict):
        prepared["evidence_summary"] = (
            "; ".join(f"{k}: {safe_text(v)}" for k, v in evidence.items())
            or "No structured evidence was supplied."
        )
    else:
        prepared["evidence_summary"] = safe_text(evidence)
 
    # ---- CVSS scoring ----
    vector = prepared.get("cvss_vector")
    score = None
    severity = "Unrated"
    cvss_error = None
    cvss_status = "Not Established"
 
    if vector:
        # An explicit CVE/instance-specific vector always wins.
        try:
            score, severity = calculate_cvss_v31(vector)
            cvss_status = "Calculated from supplied CVSS vector"
        except ValueError as error:
            cvss_error = str(error)
 
    elif owasp_id:
        vector, used_tier = select_cvss_vector(owasp_id, assessed_tier)
 
        try:
            score, severity = calculate_cvss_v31(vector)
            cvss_status = (
                f"Estimated from OWASP {owasp_id} representative vector at "
                f"the scan's assessed '{used_tier}' risk level"
            )
        except ValueError as error:
            cvss_error = str(error)
 
    prepared["cvss_version"] = CVSS_VERSION
    prepared["cvss_vector"] = vector
    prepared["cvss_score"] = score
    prepared["severity"] = severity
    prepared["cvss_error"] = cvss_error
    prepared["cvss_status"] = cvss_status
 
    # ---- Scan-assessed level, potential flag and confidence ----
    prepared["assessed_risk_level"] = safe_text(prepared.get("risk_level"), "Unknown")
    prepared["is_potential"] = is_potential or status == "REQUIRES_VALIDATION"
    prepared["confidence_level"] = get_confidence_level(status)
    prepared["validation_status"] = status
 
    # ---- Risk / impact / reason: reuse owasp_top10.py's own text ----
    prepared["risk_description"] = safe_text(
        prepared.get("reason"),
        "The finding requires evidence-based validation before its "
        "likelihood and impact can be established.",
    )
 
    prepared["impact_description"] = safe_text(
        prepared.get("impact"),
        "Concrete confidentiality, integrity, and availability impacts "
        "have not yet been established.",
    )
 
    # ---- Recommendation (follows the detected evidence) ----
    if owasp_id:
        prepared["recommendation"] = build_recommendation(
            owasp_id,
            prepared["evidence_summary"]
            + " "
            + safe_text(prepared.get("description"), ""),
        )
    else:
        prepared["recommendation"] = (
            "Investigate the finding, gather reproducible evidence, and "
            "apply a remediation appropriate to the confirmed root cause."
        )
 
    prepared["owasp_id"] = owasp_id or prepared.get("owasp_id")
    prepared["owasp_category"] = prepared.get("owasp_category")
    prepared["risk_analysis_time_utc"] = utc_timestamp()
 
    return prepared
 
 
# ==============================================================================================================
# SECTION 7: DEDUPLICATION + EXTRACTION
# ==============================================================================================================
 
def deduplicate_findings(findings):
    unique = []
    seen = set()
 
    for finding in findings:
        if not isinstance(finding, dict):
            continue
 
        key = (
            str(finding.get("owasp_id", finding.get("type", ""))).strip().lower(),
            str(finding.get("title", "")).strip().lower(),
            repr(finding.get("evidence", {})),
        )
 
        if key in seen:
            continue
 
        seen.add(key)
        unique.append(finding)
 
    return unique
 
 
def extract_findings(assessment_results):
    """Accept the assessment result formats used by main.py. Only findings
    that came from the live OWASP Top 10 scan (owasp_id present, or type
    starting with 'OWASP ') and that were actually raised (INDICATOR_DETECTED
    or REQUIRES_VALIDATION) are carried into Risk Analysis."""
 
    if isinstance(assessment_results, list):
        raw = [item for item in assessment_results if isinstance(item, dict)]
 
    elif isinstance(assessment_results, dict):
        findings = assessment_results.get("findings")
        if isinstance(findings, list):
            raw = [item for item in findings if isinstance(item, dict)]
        else:
            weaknesses = assessment_results.get("weaknesses")
            raw = [item for item in weaknesses if isinstance(item, dict)] \
                if isinstance(weaknesses, list) else []
 
    else:
        raise TypeError("assessment_results must be a dictionary or a list.")
 
    return [
        item for item in raw
        if get_owasp_id(item) is not None
        and item.get("status", "REQUIRES_VALIDATION") in ANALYSED_STATUSES
    ]
 
 
# ==============================================================================================================
# SECTION 8: OVERALL RISK + BREAKDOWN
# ==============================================================================================================
 
def calculate_overall_risk(analyzed_findings):
    """Overall target risk is based on OBSERVED findings (INDICATOR_DETECTED).
    Findings that still require validation are counted only when nothing was
    observed, and the basis is stated so the result is never overstated."""
 
    empty = {
        "overall_severity": "None",
        "weighted_risk_score": 0.0,
        "highest_single_finding": None,
        "basis": "No findings",
        "observed_count": 0,
        "potential_count": 0,
    }
 
    if not analyzed_findings:
        return empty
 
    scored = [f for f in analyzed_findings if f.get("cvss_score") is not None]
 
    if not scored:
        empty["overall_severity"] = "Unrated"
        return empty
 
    observed = [f for f in scored if not f.get("is_potential")]
    potential = [f for f in scored if f.get("is_potential")]
 
    basis_set = observed if observed else potential
    basis = (
        "Observed findings (potential findings excluded)"
        if observed else "Potential findings only - nothing confirmed by direct evidence"
    )
 
    highest = max(basis_set, key=lambda f: f["cvss_score"])
    weighted_score = round(
        sum(f["cvss_score"] for f in basis_set) / len(basis_set), 1
    )
 
    return {
        "overall_severity": highest["severity"],
        "weighted_risk_score": weighted_score,
        "highest_single_finding": highest["title"],
        "basis": basis,
        "observed_count": len(observed),
        "potential_count": len(potential),
    }
 
 
def build_owasp_breakdown(analyzed_findings):
    """Count findings per OWASP category, with the worst severity seen in
    that category and the scan's coverage level for that category."""
 
    names, coverage = _load_owasp_reference()
 
    breakdown = {
        code: {
            "category": name,
            "count": 0,
            "worst_severity": "None",
            "coverage": coverage.get(code, "N/A"),
        }
        for code, name in names.items()
    }
 
    for finding in analyzed_findings:
        owasp_id = finding.get("owasp_id")
 
        if owasp_id not in breakdown:
            continue
 
        breakdown[owasp_id]["count"] += 1
 
        current_rank = SEVERITY_RANK.get(breakdown[owasp_id]["worst_severity"], 0)
        new_rank = SEVERITY_RANK.get(finding.get("severity", "Unrated"), 0)
 
        if new_rank > current_rank:
            breakdown[owasp_id]["worst_severity"] = finding.get("severity", "Unrated")
 
    return breakdown
 
 
def build_business_impact_summary(analyzed_findings):
    """Aggregate unique impact statements for findings at Medium severity
    or above. Statements for findings that still need validation are marked
    as potential."""
 
    significant = [
        f for f in analyzed_findings
        if SEVERITY_RANK.get(f.get("severity", "Unrated"), 0) >= SEVERITY_RANK["Medium"]
    ]
 
    seen = []
 
    for finding in significant:
        text = finding.get("impact_description")
 
        if not text:
            continue
 
        if finding.get("is_potential"):
            text = "Potential (needs validation): " + text
 
        if text not in seen:
            seen.append(text)
 
    return seen
 
 
# ==============================================================================================================
# SECTION 9: RISK ANALYSIS EXECUTION
# ==============================================================================================================
 
def run_risk_analysis(assessment_results):
    """
    Analyze OWASP Top 10:2025 findings from the live scan (Option 3).
 
    Compatible with main.py's call:
        run_risk_analysis(assessment_results={"findings": combined_findings})
    """
 
    findings = extract_findings(assessment_results)
    findings = deduplicate_findings(findings)
 
    analyzed_findings = []
    for finding in findings:
        prepared = prepare_finding(finding)
        if prepared is not None:
            analyzed_findings.append(prepared)
 
    # Priority ranking: highest CVSS score first; observed before potential
    # when scores are equal.
    ranked_findings = sorted(
        analyzed_findings,
        key=lambda f: (
            f.get("cvss_score") or 0.0,
            0 if f.get("is_potential") else 1,
        ),
        reverse=True,
    )
 
    def empty_summary():
        return {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "None": 0, "Unrated": 0}
 
    severity_summary = empty_summary()
    observed_summary = empty_summary()
    potential_summary = empty_summary()
 
    for finding in analyzed_findings:
        severity = finding.get("severity", "Unrated")
        if severity not in severity_summary:
            severity = "Unrated"
 
        severity_summary[severity] += 1
 
        if finding.get("is_potential"):
            potential_summary[severity] += 1
        else:
            observed_summary[severity] += 1
 
    overall_risk = calculate_overall_risk(analyzed_findings)
    owasp_breakdown = build_owasp_breakdown(analyzed_findings)
    business_impact_summary = build_business_impact_summary(ranked_findings)
 
    result = {
        "module": MODULE_NAME,
        "standard": OWASP_STANDARD,
        "cvss_version": CVSS_VERSION,
        "analysis_time_utc": utc_timestamp(),
        "total_findings": len(analyzed_findings),
        "severity_summary": severity_summary,
        "observed_severity_summary": observed_summary,
        "potential_severity_summary": potential_summary,
        "overall_risk": overall_risk,
        "owasp_breakdown": owasp_breakdown,
        "business_impact_summary": business_impact_summary,
        "findings": ranked_findings,
        "note": (
            "Only findings raised by the live OWASP Top 10:2025 baseline "
            "scan are analysed here. CVSS scores are ESTIMATES: each "
            "finding's scan-assessed risk level is mapped to a "
            "representative CVSS v3.1 vector for its OWASP category. "
            "Findings marked 'Potential' still need manual validation. "
            "Categories with no findings are not proven safe - see each "
            "category's coverage level."
        ),
    }
 
    # ---------------------------------------------------------------- #
    # Print results for the CLI.
    # ---------------------------------------------------------------- #
    print("\n" + "=" * 65)
    print("              VULNX - RISK ANALYSIS RESULTS")
    print("=" * 65)
 
    print("\nStandard                :", OWASP_STANDARD)
    print("Total findings analyzed :", result["total_findings"])
    print(
        "Observed / Potential    :",
        f'{overall_risk["observed_count"]} / {overall_risk["potential_count"]}',
    )
 
    print("\n--- OVERALL TARGET RISK ---")
    print("Overall severity        :", overall_risk["overall_severity"])
    print("Weighted risk score     :", overall_risk["weighted_risk_score"], "/ 10.0")
    print("Based on                :", overall_risk["basis"])
    if overall_risk["highest_single_finding"]:
        print("Highest single finding  :", overall_risk["highest_single_finding"])
 
    print("\n--- SEVERITY SUMMARY (observed | potential) ---")
    for severity in severity_summary:
        print(
            f"{severity}: {severity_summary[severity]} "
            f"({observed_summary[severity]} observed, "
            f"{potential_summary[severity]} potential)"
        )
 
    print("\n--- OWASP TOP 10:2025 CATEGORY BREAKDOWN ---")
    for code, data in owasp_breakdown.items():
        print(
            f"{code} - {data['category']}: {data['count']} finding(s), "
            f"worst severity = {data['worst_severity']} "
            f"[coverage: {data['coverage']}]"
        )
 
    print("\n--- BUSINESS IMPACT SUMMARY (Medium severity and above) ---")
    if business_impact_summary:
        for index, text in enumerate(business_impact_summary, start=1):
            print(f"{index}. {text}")
    else:
        print("No Medium-or-above severity findings were identified.")
 
    print("\n--- PRIORITY REMEDIATION ORDER ---")
    if ranked_findings:
        for index, finding in enumerate(ranked_findings, start=1):
            score_text = (
                f"{finding['cvss_score']:.1f}" if finding["cvss_score"] is not None
                else "N/A"
            )
            flag = " [potential]" if finding.get("is_potential") else ""
            print(
                f"{index}. [{finding.get('owasp_id', '-')}] {finding['title']} "
                f"- CVSS {score_text} ({finding['severity']}){flag}"
            )
    else:
        print("No findings to prioritize.")
 
    print("\n--- DETAILED FINDINGS ---")
    if not analyzed_findings:
        print("No OWASP findings available for Risk Analysis. Run Option 3 first.")
 
    for index, finding in enumerate(ranked_findings, start=1):
        print("\n" + "-" * 65)
        print(f"[{index}] {finding['title']}")
        print("OWASP category   :", safe_text(finding.get("owasp_category")))
        print("Scan risk level  :", finding["assessed_risk_level"])
        print("Confidence       :", finding["confidence_level"])
        print("CVSS version     :", finding["cvss_version"])
 
        if finding["cvss_score"] is not None:
            print("CVSS score       :", f"{finding['cvss_score']:.1f}")
            print("Severity         :", finding["severity"])
        else:
            print("CVSS score       : Not established")
            print("Severity         : Unrated")
 
        if finding.get("cvss_vector"):
            print("CVSS vector      :", finding["cvss_vector"])
 
        print("CVSS basis       :", finding["cvss_status"])
 
        if finding.get("cvss_error"):
            print("CVSS note        :", finding["cvss_error"])
 
        print("Why flagged      :", finding["risk_description"])
        print("Potential impact :", finding["impact_description"])
        print("Evidence         :", finding["evidence_summary"])
        print("Recommendation   :", finding["recommendation"])
 
    print("\n" + "=" * 65)
    print("Risk Analysis completed.")
    print(result["note"])
    print("=" * 65)
 
    return result
 
 
# ==============================================================================================================
# SECTION 10: CVSS VECTOR EXPLANATION (standalone utility)
# ==============================================================================================================
 
def explain_cvss_vector(vector):
    metrics = parse_cvss_vector(vector)
    score, severity = calculate_cvss_v31(vector)
 
    explanations = {
        "AV": {"N": "Network", "A": "Adjacent Network", "L": "Local", "P": "Physical"},
        "AC": {"L": "Low Complexity", "H": "High Complexity"},
        "PR": {"N": "None Required", "L": "Low Privileges", "H": "High Privileges"},
        "UI": {"N": "No User Interaction", "R": "User Interaction Required"},
        "S": {"U": "Unchanged Scope", "C": "Changed Scope"},
        "C": {"N": "No Confidentiality Impact", "L": "Low Confidentiality Impact", "H": "High Confidentiality Impact"},
        "I": {"N": "No Integrity Impact", "L": "Low Integrity Impact", "H": "High Integrity Impact"},
        "A": {"N": "No Availability Impact", "L": "Low Availability Impact", "H": "High Availability Impact"},
    }
 
    print("\nCVSS v3.1 Vector Explanation")
    print("-" * 40)
    for key, value in metrics.items():
        print(f"{key}: {value} - {explanations[key][value]}")
    print("-" * 40)
    print("Base Score:", score)
    print("Severity:", severity)
 
    return {"vector": vector, "score": score, "severity": severity, "metrics": metrics}
 
 
# ==============================================================================================================
# SECTION 11: SELF-TEST
# ==============================================================================================================
 
if __name__ == "__main__":
    print("VulnX-VAPT Risk Analysis Self-Test")
    print("-" * 45)
 
    # Every representative vector must land inside its own risk band.
    for owasp_id, tiers in CVSS_TIER_VECTORS.items():
        for tier, vector in tiers.items():
            score, severity = calculate_cvss_v31(vector)
            status = "ok" if severity == tier else "MISMATCH"
            print(f"{owasp_id} {tier:<8} {score:>4} ({severity}) {status}")
            assert severity == tier, f"{owasp_id} {tier} -> {severity}"
 
    example_vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    score, severity = calculate_cvss_v31(example_vector)
 
    assert score == 9.8
    assert severity == "Critical"
 
    print("\nCVSS calculator self-test passed.")
 