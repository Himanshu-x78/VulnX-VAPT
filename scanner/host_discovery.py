
import socket
import subprocess
import platform
from urllib.parse import urlparse


# ==========================================================
# SECTION 1: TARGET RESOLUTION
# ==========================================================

def resolve_host(target):
    """Resolve a hostname or IP address."""

    target = target.strip()

    if "://" in target:
        target = urlparse(target).hostname or ""

    elif "/" in target:
        target = target.split("/", 1)[0]

    if target.count(":") == 1:
        host, port = target.rsplit(":", 1)

        if port.isdigit():
            target = host

    if not target:
        raise ValueError("Target cannot be empty.")

    return socket.gethostbyname(target)


# ==========================================================
# SECTION 2: HOST REACHABILITY CHECK
# ==========================================================

def check_host_reachability(ip_address):
    """Check whether the host responds to ping."""

    system = platform.system().lower()

    if system == "windows":
        command = ["ping", "-n", "1", "-w", "2000", ip_address]
    else:
        command = ["ping", "-c", "1", "-W", "2", ip_address]

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=4
        )

        return result.returncode == 0

    except (subprocess.TimeoutExpired, OSError):
        return False


# ==========================================================
# SECTION 3: MAIN HOST DISCOVERY
# ==========================================================

def run_host_discovery(target):
    """Discover host reachability and return structured results."""

    print("\n" + "=" * 45)
    print("       VULNX - HOST DISCOVERY")
    print("=" * 45)

    try:
        ip_address = resolve_host(target)

    except (socket.gaierror, ValueError, OSError) as error:
        print(f"[-] Could not resolve target: {error}")
        print("=" * 45)

        return {
            "target": target,
            "resolved_ip": None,
            "status": "failed",
            "reachable": None,
            "error": str(error)
        }

    print(f"[+] Target: {target}")
    print(f"[+] Resolved IP: {ip_address}")
    print("[+] Checking host reachability...")

    reachable = check_host_reachability(ip_address)

    if reachable:
        print("[+] Host appears reachable.")
        status = "reachable"
    else:
        print("[-] No ping response received.")
        print("[!] The host may still be online.")
        print("[!] A firewall may block ping requests.")
        status = "no_ping_response"

    print("=" * 45)
    print("[+] Host discovery completed.")

    # Return data so main.py can store it.
    return {
        "target": target,
        "resolved_ip": ip_address,
        "status": status,
        "reachable": reachable,
        "method": "ICMP ping"
    }


# ==========================================================
# SECTION 4: BACKWARD COMPATIBILITY
# ==========================================================

def host_discovery(target):
    """Compatibility wrapper for the older function name."""

    return run_host_discovery(target)
