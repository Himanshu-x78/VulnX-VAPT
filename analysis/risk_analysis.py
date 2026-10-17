# ==============================================================================================================
# VULNX-VAPT
# Module: Risk Analysis
# Purpose: Take OWASP Top 10 findings (from Option 3 live scan) and produce
#          a real risk assessment: CVSS v3.1 scoring, priority ranking,
#          overall target risk, OWASP category breakdown, business impact
#          summary, confidence level, and remediation guidance.
# ==============================================================================================================
 
import math
from datetime import datetime, timezone
 
 
MODULE_NAME = "Risk Analysis"
CVSS_VERSION = "3.1"
 
 
# ==============================================================================================================
# SECTION 1: CVSS CONFIGURATION
# ==============================================================================================================
 
AV_VALUES = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
AC_VALUES = {"L": 0.77, "H": 0.44}
UI_VALUES = {"N": 0.85, "R": 0.62}
CIA_VALUES = {"N": 0.00, "L": 0.22, "H": 0.56}
 
 
# ==============================================================================================================
# SECTION 2: OWASP -> CVSS BASELINE VECTORS
# ==============================================================================================================
# These vectors represent the TYPICAL technical characteristics (attack
# vector, complexity, privileges, impact) of a vulnerability in each OWASP
# Top 10:2021 category. They are used as the default CVSS vector for a
# finding when the scanner did not supply CVE-specific metrics. This is
# standard baseline-VAPT practice: the severity reflects the category of
# weakness, while CONFIDENCE (see confidence_level) separately reflects
# whether this specific instance was actively confirmed or still needs
# manual validation.
 
OWASP_CVSS_VECTORS = {
    "A01": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",   # Broken Access Control
    "A02": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",   # Cryptographic Failures
    "A03": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",   # Injection
    "A04": "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:L/A:N",   # Insecure Design
    "A05": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",   # Security Misconfiguration
    "A06": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",   # Vulnerable/Outdated Components
    "A07": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",   # Auth Failures
    "A08": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",   # Software/Data Integrity Failures
    "A09": "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:N/I:N/A:L",   # Logging & Monitoring Failures
    "A10": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N",   # SSRF
}
 
OWASP_RECOMMENDATIONS = {
    "A01": (
        "Enforce server-side authorization checks on every protected "
        "route and object reference. Restrict CORS to a trusted, explicit "
        "origin list - never combine 'Access-Control-Allow-Origin: *' with "
        "'Access-Control-Allow-Credentials: true'."
    ),
    "A02": (
        "Enforce HTTPS for all traffic (redirect HTTP to HTTPS), install a "
        "valid certificate from a trusted CA, and disable legacy TLS "
        "versions (SSLv2/v3, TLSv1.0/1.1) and weak cipher suites."
    ),
    "A03": (
        "Use parameterized queries / prepared statements for all database "
        "access, validate and encode untrusted input, and run authorized "
        "injection testing (SQLi, command injection, XSS) on every input "
        "point before go-live."
    ),
    "A04": (
        "Review business workflows and threat models with the development "
        "team; add server-side enforcement for every security-relevant "
        "business rule rather than relying on client-side checks."
    ),
    "A05": (
        "Set the missing security headers (CSP, X-Content-Type-Options, "
        "X-Frame-Options, Referrer-Policy, Permissions-Policy, HSTS), "
        "disable debug mode in production, and return generic error pages "
        "instead of stack traces."
    ),
    "A06": (
        "Remove publicly exposed dependency manifest files, inventory all "
        "components and their exact versions, and patch/upgrade any "
        "component with a known CVE affecting the version in use."
    ),
    "A07": (
        "Enforce strong password policy and rate-limiting/lockout on "
        "login, use secure session cookies (HttpOnly, Secure, SameSite), "
        "and add multi-factor authentication for sensitive accounts."
    ),
    "A08": (
        "Remove exposed source maps and build artifacts from production, "
        "verify software and CI/CD pipeline integrity (signed artifacts, "
        "trusted update sources), and avoid insecure deserialization."
    ),
    "A09": (
        "Implement centralized logging for authentication, access-control, "
        "and input-validation failures, and configure alerting so that an "
        "attack would be detected in real time, not discovered after the fact."
    ),
    "A10": (
        "Validate and allow-list any server-side fetch/redirect destination, "
        "block requests to internal/private IP ranges and cloud metadata "
        "endpoints, and avoid letting raw user input decide which host the "
        "server connects to."
    ),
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
# SECTION 5: OWASP FINDING DETECTION + CONFIDENCE
# ==============================================================================================================
 
def get_owasp_id(finding):
    """Extract the OWASP category id (A01..A10) from a finding, however
    main.py tagged it."""
 
    owasp_id = finding.get("owasp_id")
 
    if owasp_id in OWASP_CVSS_VECTORS:
        return owasp_id
 
    finding_type = str(finding.get("type", ""))
 
    if finding_type.startswith("OWASP "):
        candidate = finding_type.replace("OWASP ", "").strip()
        if candidate in OWASP_CVSS_VECTORS:
            return candidate
 
    return None
 
 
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
 
 
# ==============================================================================================================
# SECTION 6: FINDING PREPARATION
# ==============================================================================================================
 
def prepare_finding(finding):
    """Prepare one OWASP finding for Risk Analysis: attach real CVSS score,
    confidence level, risk/impact/recommendation text."""
 
    if not isinstance(finding, dict):
        return None
 
    prepared = dict(finding)
    prepared["title"] = safe_text(prepared.get("title"), "Unspecified finding")
 
    owasp_id = get_owasp_id(prepared)
    status = safe_text(prepared.get("status"), "REQUIRES_VALIDATION")
 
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
        vector = OWASP_CVSS_VECTORS[owasp_id]
        try:
            score, severity = calculate_cvss_v31(vector)
            cvss_status = f"Calculated from OWASP {owasp_id} baseline vector"
        except ValueError as error:
            cvss_error = str(error)
 
    prepared["cvss_version"] = CVSS_VERSION
    prepared["cvss_vector"] = vector
    prepared["cvss_score"] = score
    prepared["severity"] = severity
    prepared["cvss_error"] = cvss_error
    prepared["cvss_status"] = cvss_status
 
    # ---- Confidence (separate from severity) ----
    prepared["confidence_level"] = get_confidence_level(status)
    prepared["validation_status"] = status
 
    # ---- Risk / impact / reason: reuse owasp_top10.py's own text when
    # present, otherwise fall back to a generic message. ----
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
 
    # ---- Recommendation ----
    if owasp_id:
        prepared["recommendation"] = OWASP_RECOMMENDATIONS[owasp_id]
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
    starting with 'OWASP ') are carried into Risk Analysis."""
 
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
 
    return [item for item in raw if get_owasp_id(item) is not None]
 
 
# ==============================================================================================================
# SECTION 8: OVERALL RISK + BREAKDOWN
# ==============================================================================================================
 
def calculate_overall_risk(analyzed_findings):
    """Overall target risk = the highest severity among findings (standard
    VAPT practice) plus a weighted average score for finer comparison
    between targets."""
 
    if not analyzed_findings:
        return {
            "overall_severity": "None",
            "weighted_risk_score": 0.0,
            "highest_single_finding": None,
        }
 
    scored = [f for f in analyzed_findings if f.get("cvss_score") is not None]
 
    if not scored:
        return {
            "overall_severity": "Unrated",
            "weighted_risk_score": 0.0,
            "highest_single_finding": None,
        }
 
    highest = max(scored, key=lambda f: f["cvss_score"])
    weighted_score = round(sum(f["cvss_score"] for f in scored) / len(scored), 1)
 
    return {
        "overall_severity": highest["severity"],
        "weighted_risk_score": weighted_score,
        "highest_single_finding": highest["title"],
    }
 
 
def build_owasp_breakdown(analyzed_findings):
    """Count findings per OWASP category, with the worst severity seen in
    that category."""
 
    from vulnerability.owasp_top10 import OWASP_TOP_10
 
    breakdown = {
        code: {"category": name, "count": 0, "worst_severity": "None"}
        for code, name in OWASP_TOP_10.items()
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
    or above, so a non-technical reader gets a short business-level view."""
 
    significant = [
        f for f in analyzed_findings
        if SEVERITY_RANK.get(f.get("severity", "Unrated"), 0) >= SEVERITY_RANK["Medium"]
    ]
 
    seen = []
    for finding in significant:
        text = finding.get("impact_description")
        if text and text not in seen:
            seen.append(text)
 
    return seen
 
 
# ==============================================================================================================
# SECTION 9: RISK ANALYSIS EXECUTION
# ==============================================================================================================
 
def run_risk_analysis(assessment_results):
    """
    Analyze OWASP Top 10 findings from the live scan (Option 3).
 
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
 
    # Priority ranking: highest CVSS score first.
    ranked_findings = sorted(
        analyzed_findings,
        key=lambda f: (f.get("cvss_score") or 0.0),
        reverse=True,
    )
 
    severity_summary = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "None": 0, "Unrated": 0}
    for finding in analyzed_findings:
        severity = finding.get("severity", "Unrated")
        if severity not in severity_summary:
            severity = "Unrated"
        severity_summary[severity] += 1
 
    overall_risk = calculate_overall_risk(analyzed_findings)
    owasp_breakdown = build_owasp_breakdown(analyzed_findings)
    business_impact_summary = build_business_impact_summary(analyzed_findings)
 
    result = {
        "module": MODULE_NAME,
        "cvss_version": CVSS_VERSION,
        "analysis_time_utc": utc_timestamp(),
        "total_findings": len(analyzed_findings),
        "severity_summary": severity_summary,
        "overall_risk": overall_risk,
        "owasp_breakdown": owasp_breakdown,
        "business_impact_summary": business_impact_summary,
        "findings": ranked_findings,
        "note": (
            "CVSS scores use representative baseline vectors per OWASP "
            "category (technical severity of the vulnerability class), "
            "while confidence_level reflects whether THIS specific finding "
            "was actively observed or still needs manual validation. "
            "Only findings produced by the live OWASP Top 10 scan are "
            "included in this Risk Analysis."
        ),
    }
 
    # ---------------------------------------------------------------- #
    # Print results for the CLI.
    # ---------------------------------------------------------------- #
    print("\n" + "=" * 65)
    print("              VULNX - RISK ANALYSIS RESULTS")
    print("=" * 65)
 
    print("\nTotal findings analyzed:", result["total_findings"])
 
    print("\n--- OVERALL TARGET RISK ---")
    print("Overall severity        :", overall_risk["overall_severity"])
    print("Weighted risk score     :", overall_risk["weighted_risk_score"], "/ 10.0")
    if overall_risk["highest_single_finding"]:
        print("Highest single finding  :", overall_risk["highest_single_finding"])
 
    print("\n--- SEVERITY SUMMARY ---")
    for severity, count in severity_summary.items():
        print(f"{severity}: {count}")
 
    print("\n--- OWASP TOP 10 CATEGORY BREAKDOWN ---")
    for code, data in owasp_breakdown.items():
        print(
            f"{code} - {data['category']}: {data['count']} finding(s), "
            f"worst severity = {data['worst_severity']}"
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
            print(
                f"{index}. [{finding.get('owasp_id', '-')}] {finding['title']} "
                f"- CVSS {score_text} ({finding['severity']})"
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
# SECTION 10: CVSS VECTOR EXPLANATION (standalone utility, unchanged use)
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
 
    for owasp_id, vector in OWASP_CVSS_VECTORS.items():
        score, severity = calculate_cvss_v31(vector)
        print(f"{owasp_id}: {vector} -> {score} ({severity})")
 
    example_vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    score, severity = calculate_cvss_v31(example_vector)
 
    assert score == 9.8
    assert severity == "Critical"
 
    print("\nCVSS calculator self-test passed.")
 