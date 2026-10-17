
import shutil
import subprocess
import ipaddress
import socket
from urllib.parse import urlparse


# ==========================================================
# SECTION 1: TARGET RESOLUTION
# ==========================================================

def resolve_os_target(target):
    """Validate and resolve a single IP address or hostname."""

    target = target.strip()

    if not target:
        raise ValueError("Target cannot be empty.")

    if "://" in target:
        parsed = urlparse(target)
        hostname = parsed.hostname

        if not hostname:
            raise ValueError("Invalid target URL.")
    else:
        hostname = target

    if (
        any(char.isspace() for char in hostname)
        or hostname.startswith("-")
        or any(char in hostname for char in "/\\;|&$")
    ):
        raise ValueError("Enter a valid IP address or hostname.")

    try:
        ip_address = str(ipaddress.ip_address(hostname))

    except ValueError:
        try:
            ip_address = socket.gethostbyname(hostname)

        except socket.gaierror as error:
            raise ValueError(
                f"Could not resolve target: {error}"
            ) from error

    return ip_address


# ==========================================================
# SECTION 2: OS INFORMATION EXTRACTION
# ==========================================================

def extract_os_information(output):
    """Extract OS fingerprint information from Nmap output."""

    os_information = {
        "running": None,
        "os_details": None,
        "network_distance": None
    }

    for line in output.splitlines():
        line = line.strip()

        if line.startswith("Running:"):
            os_information["running"] = (
                line.partition(":")[2].strip()
            )

        elif line.startswith("OS details:"):
            os_information["os_details"] = (
                line.partition(":")[2].strip()
            )

        elif line.startswith("Network Distance:"):
            os_information["network_distance"] = (
                line.partition(":")[2].strip()
            )

    return os_information


# ==========================================================
# SECTION 3: MAIN OS DETECTION
# ==========================================================

def run_os_detection(target):
    """Run Nmap OS detection and return structured results."""

    print("\n" + "=" * 55)
    print("             VULNX - OS DETECTION")
    print("=" * 55)

    nmap_path = shutil.which("nmap")

    if not nmap_path:
        print("[-] Nmap was not found in PATH.")
        print("[!] Check your Nmap installation.")

        return {
            "target": target,
            "resolved_ip": None,
            "status": "failed",
            "os_information": {},
            "raw_output": "",
            "error": "Nmap was not found in PATH."
        }

    try:
        ip_address = resolve_os_target(target)

    except ValueError as error:
        print(f"[-] Invalid target: {error}")

        return {
            "target": target,
            "resolved_ip": None,
            "status": "failed",
            "os_information": {},
            "raw_output": "",
            "error": str(error)
        }

    print(f"[+] Target IP: {ip_address}")
    print("[+] Method: Nmap OS fingerprinting")
    print("[!] Use only against systems you are authorized to test.")
    print("[+] Starting OS detection...\n")

    command = [
        nmap_path,
        "-O",
        "-oN",
        "-",
        ip_address
    ]

    try:
        process = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=120,
            check=False
        )

    except subprocess.TimeoutExpired:
        print("[-] OS detection timed out after 120 seconds.")

        return {
            "target": target,
            "resolved_ip": ip_address,
            "status": "failed",
            "os_information": {},
            "raw_output": "",
            "error": "OS detection timed out."
        }

    except OSError as error:
        print(f"[-] Could not run Nmap: {error}")

        return {
            "target": target,
            "resolved_ip": ip_address,
            "status": "failed",
            "os_information": {},
            "raw_output": "",
            "error": str(error)
        }

    output = process.stdout.strip()
    error_output = process.stderr.strip()

    if output:
        print(output)

    if error_output:
        print("\n[!] Nmap messages:")
        print(error_output)

    if process.returncode != 0:
        print(
            f"\n[-] Nmap exited with status {process.returncode}."
        )
        print("[!] Check permissions, target reachability and Nmap setup.")

        return {
            "target": target,
            "resolved_ip": ip_address,
            "status": "failed",
            "os_information": extract_os_information(output),
            "raw_output": output,
            "error": error_output or (
                f"Nmap exited with status {process.returncode}."
            )
        }

    # Extract available OS fingerprint information.
    os_information = extract_os_information(output)

    if (
        os_information["os_details"]
        or os_information["running"]
    ):
        print("\n[+] Nmap reported OS fingerprint information.")
        print("[!] Treat the result as an estimate, not absolute proof.")

    elif "OS detection performed" in output:
        print("\n[!] Nmap completed, but no specific OS match was reported.")
        print("[!] More open/closed ports or elevated privileges may be needed.")

    else:
        print("\n[!] No clear OS match was found in Nmap's output.")

    print("=" * 55)
    print("[+] OS detection completed.")

    # Return structured data to main.py.
    return {
        "target": target,
        "resolved_ip": ip_address,
        "status": "completed",
        "os_information": os_information,
        "raw_output": output,
        "error": None
    }
