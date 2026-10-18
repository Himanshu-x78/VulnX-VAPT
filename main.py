from urllib.parse import urlparse
 
from cli.menu import display_banner, display_menu
from core.validator import get_menu_choice, get_target
from cli.exit_module import (
    SessionState,
    run_exit,
    install_interrupt_handler,
)
 
from recon.reconnaissance import run_full_reconnaissance
from scanner.port_scanner import run_port_scan
from scanner.host_discovery import run_host_discovery
from scanner.udp_scanner import run_udp_scan
from scanner.os_detection import run_os_detection
 
from analysis.risk_analysis import run_risk_analysis
from vulnerability.owasp_top10 import run_owasp_checks
 
from reports.report_generator import generate_pdf_report
 
 
CYAN = "\033[96m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
RED = "\033[91m"
RESET = "\033[0m"
 
# Colour used for each OWASP baseline status.
STATUS_COLORS = {
    "INDICATOR_DETECTED": RED,
    "REQUIRES_VALIDATION": YELLOW,
    "NOT_TESTED": CYAN,
    "ERROR": YELLOW,
    "NO_ISSUE_OBSERVED": GREEN,
}
 
 
def normalize_target_key(target):
    """Normalize an IP, hostname, or URL for scan-result lookup."""
 
    target = target.strip()
 
    if not target:
        return ""
 
    if "://" in target:
        parsed = urlparse(target)
        host = parsed.hostname or ""
    else:
        host = target.split("/")[0]
 
        if host.count(":") == 1:
            host = host.rsplit(":", 1)[0]
        elif host.startswith("[") and "]" in host:
            host = host[1:host.index("]")]
 
    return host.strip("[]").lower().rstrip(".")
 
 
def owasp_results_to_weaknesses(owasp_scan):
    """Convert a run_owasp_checks() result into the 'weaknesses' shape
    used by risk_analysis.py.
 
    Only INDICATOR_DETECTED and REQUIRES_VALIDATION items are carried
    forward. NOT_TESTED, ERROR and NO_ISSUE_OBSERVED items are not
    weaknesses, so they are skipped here (they stay available in
    owasp_scan_raw for the report's coverage table).
    """
 
    weaknesses = []
 
    for item in owasp_scan.get("results", []):
        if item.get("status") not in ("INDICATOR_DETECTED", "REQUIRES_VALIDATION"):
            continue
 
        weaknesses.append({
            "type": "OWASP " + item["owasp_id"],
            "title": f'{item["owasp_id"]} - {item["owasp_category"]}',
            "description": item.get("summary", ""),
            "evidence": {"items": item.get("evidence", [])},
            "status": item.get("status"),
            "risk_level": item.get("risk_level"),
            "impact": item.get("impact"),
            "reason": item.get("reason"),
            "owasp_id": item.get("owasp_id"),
            "owasp_category": item.get("owasp_category"),
            "coverage": item.get("coverage"),
        })
 
    return weaknesses
 
 
def print_owasp_result(result):
    """Pretty-print a single OWASP finding with risk, impact, and reason."""
 
    status_color = STATUS_COLORS.get(result["status"], GREEN)
 
    print(f'\n{result["owasp_id"]} - {result["owasp_category"]}')
    print("  Status  :", status_color + result["status"] + RESET)
    print("  Coverage:", result.get("coverage", "N/A"))
    print("  Risk    :", result["risk_level"])
    print("  Summary :", result["summary"])
 
    if result["evidence"]:
        print("  Evidence:")
        for evidence in result["evidence"]:
            print("    -", evidence)
 
    print("  Impact  :", result["impact"])
    print("  Reason  :", result["reason"])
 
 
def try_open_file(path):
    """Best-effort: open the generated PDF with the OS default viewer."""
 
    try:
        import platform
        import subprocess
        import os as _os
 
        system = platform.system()
 
        if system == "Windows":
            _os.startfile(path)  # noqa
        elif system == "Darwin":
            subprocess.run(["open", path], check=False)
        else:
            subprocess.run(["xdg-open", path], check=False)
 
        return True
 
    except Exception:
        return False
 
 
def main(session):
    # Display the banner when the application starts.
    display_banner()
 
    # Per-target data stores, kept available for the rest of the session.
    recon_results = {}
    all_scan_results = {}
    assessment_results = {}
 
    while True:
        display_menu()
        choice = get_menu_choice()
 
        # ================================================
        # OPTION 1: RECONNAISSANCE
        # ================================================
 
        if choice == "1":
            target = get_target()
            target_key = normalize_target_key(target)
 
            if not target_key:
                print(RED + "[-] Invalid target." + RESET)
                continue
 
            try:
                # Run all reconnaissance checks.
                full_recon_data = run_full_reconnaissance(target)
 
                # run_full_reconnaissance() returns {"error": ...} for an
                # invalid target instead of raising. Do not store that.
                if full_recon_data.get("error"):
                    print(
                        RED
                        + "\n[-] Reconnaissance error: "
                        + str(full_recon_data["error"])
                        + RESET
                    )
                    continue
 
                # Preserve the structure expected by Module 5.
                # Additional results are stored alongside existing keys.
                recon_results[target_key] = {
                    "target": target,
                    "basic": full_recon_data.get("basic", {}),
                    "web": full_recon_data.get("web", {}),
                    "dns": full_recon_data.get("dns", {}),
                    "technology": full_recon_data.get(
                        "technology", {}
                    ),
 
                    # Additional reconnaissance results.
                    "whois": full_recon_data.get("whois", {}),
                    "subdomains": full_recon_data.get(
                        "subdomains", {}
                    ),
                    "ports": full_recon_data.get("ports", {}),
                    "tls": full_recon_data.get("tls", {}),
                    "sitemap": full_recon_data.get("sitemap", {}),
                    "web_paths": full_recon_data.get(
                        "web_paths", {}
                    ),
                    "links": full_recon_data.get("links", {}),
                    "http_methods": full_recon_data.get(
                        "http_methods", {}
                    ),
                    "dns_security": full_recon_data.get(
                        "dns_security", {}
                    ),
                    "summary": full_recon_data.get("summary", {}),
                    "generated_at_utc": full_recon_data.get(
                        "generated_at_utc"
                    ),
                }
 
                session.target = target
                session.mark_run(
                    "Reconnaissance", recon_results[target_key]
                )
 
                print(
                    GREEN
                    + "\n[+] All reconnaissance results stored in memory."
                    + "\n[+] Data is available for Report Generation (Option 5)."
                    + RESET
                )
 
            except KeyboardInterrupt:
                print(
                    YELLOW
                    + "\n[!] Reconnaissance interrupted."
                    + RESET
                )
 
            except (OSError, ValueError, TypeError, KeyError) as error:
                print(
                    RED
                    + "\n[-] Reconnaissance error: "
                    + str(error)
                    + RESET
                )
 
        # ================================================
        # OPTION 2: SCANNING MODULE
        # ================================================
        elif choice == "2":
            print("\n" + "=" * 45)
            print("          VULNX - SCANNING MODULE")
            print("=" * 45)
 
            print("\n[1] Host Discovery")
            print("[2] TCP Port Scanning")
            print("[3] UDP Scanning")
            print("[4] OS Detection")
 
            scan_choice = input("\nSelect scan type: ").strip()
 
            if scan_choice not in ("1", "2", "3", "4"):
                print(
                    RED
                    + "[-] Invalid scan selection."
                    + RESET
                )
                continue
 
            target = get_target()
            target_key = normalize_target_key(target)
 
            if not target_key:
                print(RED + "[-] Invalid target." + RESET)
                continue
 
            if target_key not in all_scan_results:
                all_scan_results[target_key] = {
                    "target": target,
                    "host_discovery": {},
                    "tcp_scan": {},
                    "udp_scan": {},
                    "os_detection": {},
                }
 
            target_data = all_scan_results[target_key]
 
            try:
                if scan_choice == "1":
                    result = run_host_discovery(target)
                    target_data["host_discovery"] = result
 
                elif scan_choice == "2":
                    result = run_port_scan(target)
                    target_data["tcp_scan"] = result
 
                elif scan_choice == "3":
                    result = run_udp_scan(target)
                    target_data["udp_scan"] = result
 
                else:
                    result = run_os_detection(target)
                    target_data["os_detection"] = result
 
                if isinstance(result, dict):
                    resolved_ip = result.get("resolved_ip")
 
                    if resolved_ip:
                        target_data["resolved_ip"] = resolved_ip
 
                session.target = target
                session.mark_run("Scanning", target_data)
 
                print(
                    GREEN
                    + "\n[+] Scanner result stored in memory."
                    + RESET
                )
 
            except KeyboardInterrupt:
                print(
                    YELLOW
                    + "\n[!] Scan interrupted by user."
                    + RESET
                )
 
            except (OSError, ValueError, TypeError) as error:
                print(
                    RED
                    + "\n[-] Scanning error: "
                    + str(error)
                    + RESET
                )
 
        # ================================================
        # OPTION 3: LIVE OWASP TOP 10:2025 BASELINE SCAN
        # ================================================
        elif choice == "3":
            target = get_target()
            target_key = normalize_target_key(target)
 
            if not target_key:
                print(RED + "[-] Invalid target." + RESET)
                continue
 
            print("\n" + "=" * 60)
            print("     VULNX - LIVE OWASP TOP 10:2025 BASELINE SCAN")
            print("=" * 60)
            print("Target:", target)
            print("Running live baseline checks (OWASP Top 10:2025)...")
            print(
                "Note: passive indicators only - no exploit payloads are "
                "sent.\n"
            )
 
            try:
                owasp_scan = run_owasp_checks(target)
 
                print("\n" + "=" * 60)
                print("                 SCAN RESULTS")
                print("=" * 60)
 
                results = owasp_scan["results"]
 
                detected = [
                    item for item in results
                    if item["status"] == "INDICATOR_DETECTED"
                ]
                requires_validation = [
                    item for item in results
                    if item["status"] == "REQUIRES_VALIDATION"
                ]
                not_tested = [
                    item for item in results
                    if item["status"] in ("NOT_TESTED", "ERROR")
                ]
                no_issue = [
                    item for item in results
                    if item["status"] == "NO_ISSUE_OBSERVED"
                ]
 
                for item in results:
                    print_owasp_result(item)
 
                print("\n" + "-" * 60)
                print("Indicators detected        :", len(detected))
                print("Requires manual validation :", len(requires_validation))
                print("No issue observed          :", len(no_issue))
                print("Not tested / not testable  :", len(not_tested))
                print(
                    "Categories with live evidence:",
                    f'{owasp_scan.get("checks_performed", 0)} of '
                    f'{owasp_scan.get("categories_total", len(results))}'
                )
                print("-" * 60)
                print(
                    YELLOW
                    + "Indicators are NOT confirmed vulnerabilities. "
                      "Validate each one manually."
                    + RESET
                )
 
                # Store as a weaknesses-style assessment result so Option 4
                # (Risk Analysis) and Option 5 (Report) can use it.
                weaknesses = owasp_results_to_weaknesses(owasp_scan)
 
                assessment_results[target_key] = {
                    "target": target,
                    "total_weaknesses": len(weaknesses),
                    "weaknesses": weaknesses,
                    "owasp_scan_raw": owasp_scan,
                }
 
                session.target = target
                session.mark_run(
                    "Vulnerability Scan", assessment_results[target_key]
                )
 
                print(
                    GREEN
                    + "\n[+] OWASP findings stored for Risk Analysis (Option 4) "
                      "and the report (Option 5)."
                    + RESET
                )
 
            except KeyboardInterrupt:
                print(
                    YELLOW
                    + "\n[!] OWASP scan interrupted by user."
                    + RESET
                )
 
            except ValueError as error:
                print(
                    RED
                    + "\n[-] Invalid target: "
                    + str(error)
                    + RESET
                )
 
            except (OSError, TypeError, KeyError) as error:
                print(
                    RED
                    + "\n[-] OWASP scan error: "
                    + str(error)
                    + RESET
                )
 
        # ================================================
        # OPTION 4: RISK ANALYSIS
        # ================================================
        elif choice == "4":
            if not assessment_results:
                print(
                    YELLOW
                    + "\n[!] No assessment findings are available."
                    + "\n[!] Run option 3 first."
                    + RESET
                )
                continue
 
            try:
                combined_findings = []
 
                for result in assessment_results.values():
                    weaknesses = result.get("weaknesses", [])
 
                    if isinstance(weaknesses, list):
                        combined_findings.extend(
                            finding
                            for finding in weaknesses
                            if isinstance(finding, dict)
                        )
 
                if not combined_findings:
                    print(
                        YELLOW
                        + "\n[!] No findings available for Risk Analysis."
                        + RESET
                    )
                    continue
 
                print("\n" + "=" * 50)
                print("       VULNX - RISK ANALYSIS")
                print("=" * 50)
                print("Findings carried into Risk Analysis:", len(combined_findings))
 
                run_risk_analysis(
                    assessment_results={
                        "findings": combined_findings
                    }
                )
 
                # Derived step: does not create new data to be reported.
                session.mark_run("Risk Analysis", new_data=False)
 
            except KeyboardInterrupt:
                print(
                    YELLOW
                    + "\n[!] Risk Analysis interrupted by user."
                    + RESET
                )
 
            except (TypeError, ValueError, KeyError) as error:
                print(
                    RED
                    + "\n[-] Risk Analysis error: "
                    + str(error)
                    + RESET
                )
 
        # ================================================
        # OPTION 5: REPORT GENERATION (PDF)
        # ================================================
        elif choice == "5":
            target = get_target()
            target_key = normalize_target_key(target)
 
            if not target_key:
                print(RED + "[-] Invalid target." + RESET)
                continue
 
            recon_data = recon_results.get(target_key)
            scan_data = all_scan_results.get(target_key)
            assessment_entry = assessment_results.get(target_key)
 
            if not recon_data and not scan_data and not assessment_entry:
                print(
                    YELLOW
                    + "\n[!] No data found for this target."
                    + "\n[!] Run Options 1-3 for this target before generating a report."
                    + RESET
                )
                continue
 
            print("\n" + "=" * 55)
            print("       VULNX - REPORT GENERATION")
            print("=" * 55)
 
            owasp_scan = None
            risk_result = None
 
            try:
                if assessment_entry:
                    owasp_scan = assessment_entry.get("owasp_scan_raw")
 
                    print("[+] Running Risk Analysis for this target's findings...")
                    risk_result = run_risk_analysis(
                        assessment_results=assessment_entry
                    )
 
                print("\n[+] Building PDF report...")
 
                output_path = generate_pdf_report(
                    target=target,
                    recon_data=recon_data,
                    scan_data=scan_data,
                    owasp_scan=owasp_scan,
                    risk_result=risk_result,
                )
 
                session.mark_report(output_path)
 
                print(
                    GREEN
                    + f"\n[+] Report generated: {output_path}"
                    + RESET
                )
 
                open_choice = input(
                    "\nOpen the PDF now? (y/n): "
                ).strip().lower()
 
                if open_choice == "y":
                    if not try_open_file(output_path):
                        print(
                            YELLOW
                            + "[!] Could not auto-open the PDF. "
                              "Please open it manually from the path above."
                            + RESET
                        )
 
            except KeyboardInterrupt:
                print(
                    YELLOW
                    + "\n[!] Report generation interrupted by user."
                    + RESET
                )
 
            except (TypeError, ValueError, KeyError, OSError) as error:
                print(
                    RED
                    + "\n[-] Report generation error: "
                    + str(error)
                    + RESET
                )
 
        # ================================================
        # OPTION 6: EXIT
        # ================================================
        elif choice == "6":
            # Confirms, warns about unsaved results, cleans up, prints the
            # session summary and exits. Returns False if the user cancels,
            # in which case the menu loop simply continues.
            run_exit(session)
 
 
if __name__ == "__main__":
    session = SessionState()
 
    # Ctrl+C anywhere ends cleanly with a session summary.
    install_interrupt_handler(session)(main, session)
 