import socket
import ipaddress
import urllib.request
import urllib.error
import time
import errno
import ssl
from datetime import datetime
from urllib.parse import urlparse
from collections import Counter


# ==========================================================
# SECTION 1: COLORS AND BOX DISPLAY
# ==========================================================

YELLOW = "\033[93m"
WHITE = "\033[97m"
RESET = "\033[0m"

WIDTH = 68


def current_timestamp():
    """Return date and time in the required format."""
    return datetime.now().strftime("%d-%m-%Y  %H:%M:%S")


def format_duration(seconds):
    """Format elapsed scan duration."""

    if seconds < 60:
        return f"{seconds:.2f} seconds"

    minutes, seconds = divmod(int(seconds), 60)
    hours, minutes = divmod(minutes, 60)

    if hours:
        return f"{hours}h {minutes}m {seconds}s"

    return f"{minutes}m {seconds}s"


def print_heading(title):
    """Print a yellow heading with single white separator lines."""

    print(f"{WHITE}{'-' * WIDTH}{RESET}")
    print(f"{YELLOW}{title.center(WIDTH)}{RESET}")
    print(f"{WHITE}{'-' * WIDTH}{RESET}")


def print_box(title, lines):
    """Print a complete box with a yellow heading and white content."""

    print()
    print_heading(title)

    for line in lines:
        # Keep the box aligned even if a line is too long.
        line = str(line)

        if len(line) > WIDTH - 4:
            line = line[:WIDTH - 7] + "..."

        print(f"{WHITE}| {line:<{WIDTH - 4}} |{RESET}")

    print(f"{WHITE}{'-' * WIDTH}{RESET}")


# ==========================================================
# SECTION 2: TARGET RESOLUTION
# ==========================================================

def resolve_target(target):
    """Resolve an IP, hostname, or URL to an IP address."""

    if not isinstance(target, str):
        raise ValueError("Target must be a hostname, IP, or URL.")

    target = target.strip()

    if not target:
        raise ValueError("Target cannot be empty.")

    if "://" in target:
        parsed = urlparse(target)
        target = parsed.hostname or ""

    elif "/" in target:
        target = target.split("/", 1)[0]

    # Handle hostname:port and IPv4:port.
    if target.count(":") == 1:
        host, port_part = target.rsplit(":", 1)

        if port_part.isdigit():
            target = host

    if not target:
        raise ValueError("Target cannot be empty.")

    results = socket.getaddrinfo(
        target,
        None,
        family=socket.AF_UNSPEC,
        type=socket.SOCK_STREAM
    )

    if not results:
        raise socket.gaierror("No address found.")

    for result in results:
        address = result[4][0]

        try:
            if ipaddress.ip_address(address).version == 4:
                return address
        except ValueError:
            continue

    return results[0][4][0]


# ==========================================================
# SECTION 3: PORT INPUT VALIDATION
# ==========================================================

def get_ports():
    """Validate TCP port numbers and ranges."""

    print_box("TCP PORT SELECTION", [
        "Enter TCP ports to scan.",
        "Examples: 80,443,8000 or 1-100",
        "Combined: 22,80,8000-8010",
        "Maximum 1000 unique ports per scan."
    ])

    port_input = input("\nVulnX Ports >> ").strip()

    if not port_input:
        print("Port input cannot be empty.")
        return None

    selected_ports = set()

    try:
        for part in port_input.split(","):
            part = part.strip()

            if not part:
                raise ValueError

            if "-" in part:
                bounds = part.split("-")

                if len(bounds) != 2:
                    raise ValueError

                start = int(bounds[0].strip())
                end = int(bounds[1].strip())

                if not 1 <= start <= 65535:
                    raise ValueError

                if not 1 <= end <= 65535:
                    raise ValueError

                if start > end:
                    raise ValueError

                if end - start + 1 > 1000:
                    print("Maximum 1000 ports per scan.")
                    return None

                selected_ports.update(range(start, end + 1))

            else:
                port = int(part)

                if not 1 <= port <= 65535:
                    raise ValueError

                selected_ports.add(port)

            if len(selected_ports) > 1000:
                print("Maximum 1000 unique ports per scan.")
                return None

        return sorted(selected_ports)

    except ValueError:
        print("Invalid port input.")
        print("Use TCP ports from 1 to 65535.")
        return None


# ==========================================================
# SECTION 4: TCP PORT STATE CLASSIFICATION
# ==========================================================

def check_port(ip_address, port):
    """
    Return open, closed, filtered, or unknown based on
    TCP connection evidence.
    """

    try:
        parsed_ip = ipaddress.ip_address(ip_address)

        address_family = (
            socket.AF_INET6
            if parsed_ip.version == 6
            else socket.AF_INET
        )

        with socket.socket(
            address_family,
            socket.SOCK_STREAM
        ) as sock:

            sock.settimeout(0.8)

            if address_family == socket.AF_INET6:
                address = (ip_address, port, 0, 0)
            else:
                address = (ip_address, port)

            result = sock.connect_ex(address)

            if result == 0:
                return "open"

            refused_codes = {
                errno.ECONNREFUSED,
                10061,
            }

            if result in refused_codes:
                return "closed"

            timeout_codes = {
                errno.ETIMEDOUT,
                10060,
            }

            unreachable_codes = {
                errno.EHOSTUNREACH,
                errno.ENETUNREACH,
                10051,
                10065,
            }

            if result in timeout_codes or result in unreachable_codes:
                return "filtered"

            return "unknown"

    except socket.timeout:
        return "filtered"

    except (OSError, ValueError):
        return "unknown"


# ==========================================================
# SECTION 5: SERVICE IDENTIFICATION
# ==========================================================


COMMON_SERVICES = {
    20: "FTP-DATA",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    67: "DHCP",
    68: "DHCP",
    69: "TFTP",
    80: "HTTP",
    110: "POP3",
    123: "NTP",
    135: "MS-RPC",
    139: "NetBIOS",
    143: "IMAP",
    161: "SNMP",
    389: "LDAP",
    443: "HTTPS",
    445: "SMB",
    465: "SMTPS",
    587: "SMTP",
    993: "IMAPS",
    995: "POP3S",
    1433: "Microsoft SQL Server",
    1521: "Oracle",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8000: "HTTP",
    8080: "HTTP",
    8443: "HTTPS",
    9200: "Elasticsearch",
    27017: "MongoDB",

    # Additional ports
    5000: "Development Server",
    5001: "Development Server",
    5040: "Windows Service / Unknown",
    5357: "Web Services for Devices",
    5985: "WinRM HTTP",
    5986: "WinRM HTTPS",
    7001: "WebLogic",
    8888: "Alternative HTTP",
    9000: "Development / Application",
    9090: "Alternative HTTP",
    10000: "Webmin",

    # Windows Dynamic RPC ports
    49152: "Windows RPC",
    49153: "Windows RPC",
    49154: "Windows RPC",
    49155: "Windows RPC",
    49156: "Windows RPC",
    49157: "Windows RPC",
    49158: "Windows RPC",
    49159: "Windows RPC",
    49160: "Windows RPC",
}

def receive_banner(sock, max_bytes=2048):
    """Read a limited service greeting."""

    sock.settimeout(1.5)

    try:
        data = sock.recv(max_bytes)
        return data.decode("utf-8", errors="replace").strip()

    except socket.timeout:
        return ""

    except OSError:
        return ""


def probe_greeting_service(ip_address, port):
    """Collect FTP, SSH, or SMTP greetings."""

    details = {
        "banner": "",
        "detection_status": "Inconclusive",
    }

    try:
        with socket.create_connection(
            (ip_address, port),
            timeout=1.5
        ) as sock:

            banner = receive_banner(sock)

            if not banner:
                details["detection_status"] = "Banner Not Received"
                return details

            details["banner"] = banner

            if port == 22:
                valid = banner.startswith("SSH-")
            else:
                valid = banner.startswith("220")

            details["detection_status"] = (
                "Banner Received" if valid else "Inconclusive"
            )

            return details

    except socket.timeout:
        details["detection_status"] = "Timed Out"

    except OSError as error:
        details["detection_status"] = "Inconclusive"
        details["error"] = str(error)

    return details


def probe_http_service(ip_address, port):
    """Collect HTTP/HTTPS status and response headers."""

    scheme = "https" if port in (443, 8443) else "http"
    url = f"{scheme}://{ip_address}:{port}/"

    details = {
        "scheme": scheme,
        "detection_status": "Inconclusive",
    }

    request = urllib.request.Request(
        url,
        method="HEAD",
        headers={
            "User-Agent": "VulnX-VAPT/1.0",
            "Connection": "close",
        }
    )

    try:
        with urllib.request.urlopen(
            request,
            timeout=2
        ) as response:

            details["http_status"] = response.status
            details["detection_status"] = "Response Received"

            server = response.headers.get("Server")
            content_type = response.headers.get("Content-Type")

            if server:
                details["server"] = server

            if content_type:
                details["content_type"] = content_type

            return details

    except urllib.error.HTTPError as error:
        details["http_status"] = error.code
        details["detection_status"] = "Response Received"

        server = error.headers.get("Server")
        content_type = error.headers.get("Content-Type")

        if server:
            details["server"] = server

        if content_type:
            details["content_type"] = content_type

        error.close()
        return details

    except (
        urllib.error.URLError,
        socket.timeout,
        TimeoutError,
        OSError,
        ValueError
    ) as error:

        details["error"] = str(error)

        if isinstance(error, (socket.timeout, TimeoutError)):
            details["detection_status"] = "Timed Out"

        elif isinstance(error, urllib.error.URLError):
            if isinstance(error.reason, (socket.timeout, TimeoutError)):
                details["detection_status"] = "Timed Out"

        return details


def identify_service(ip_address, port):
    """Identify services using available network evidence."""

    result = {
        "service": COMMON_SERVICES.get(port, "unknown"),
        "version": "Not Disclosed",
        "version_source": "Common port mapping only",
        "details": {
            "detection_status": "Not Probed"
        }
    }

    # HTTP / HTTPS
    if port in (80, 443, 8000, 8080, 8443):
        http_info = probe_http_service(ip_address, port)
        result["details"] = http_info

        if "http_status" in http_info:
            result["service"] = (
                "HTTPS" if http_info["scheme"] == "https" else "HTTP"
            )

            if "server" in http_info:
                result["version"] = http_info["server"]
                result["version_source"] = (
                    "Self-reported HTTP Server header"
                )
            else:
                result["version"] = "Hidden / Not Disclosed"
                result["version_source"] = "HTTP response; no Server header"

        elif http_info["detection_status"] == "Timed Out":
            result["version"] = "Timed Out"

        else:
            result["version"] = "Inconclusive"

        return result

    # FTP / SSH / SMTP
    if port in (21, 22, 25, 587):
        greeting_info = probe_greeting_service(ip_address, port)
        banner = greeting_info.get("banner", "")

        result["details"] = greeting_info

        if banner:
            result["version_source"] = "Self-reported service banner"

            if port == 22 and banner.startswith("SSH-"):
                result["service"] = "SSH"
                result["version"] = banner

            elif port == 21 and banner.startswith("220"):
                result["service"] = "FTP"
                result["version"] = banner

            elif port in (25, 587) and banner.startswith("220"):
                result["service"] = "SMTP"
                result["version"] = banner

            else:
                result["version"] = "Inconclusive"

        elif greeting_info["detection_status"] == "Timed Out":
            result["version"] = "Timed Out"

        elif greeting_info["detection_status"] == "Banner Not Received":
            result["version"] = "Banner Not Received"

        else:
            result["version"] = "Inconclusive"

        return result

    # Other services: mapping is a hint, not confirmed detection.
    try:
        service_name = socket.getservbyport(port, "tcp")

        if result["service"] == "unknown":
            result["service"] = service_name.upper()
            result["version_source"] = (
                "Local service-name database; not remotely verified"
            )

    except OSError:
        pass

    result["details"]["detection_status"] = (
        "Service-specific detection not implemented"
    )

    return result


# ==========================================================
# SECTION 6: LIVE PROGRESS
# ==========================================================

def display_progress(completed, total, port, start_time):
    """Update live scan progress."""

    if total <= 0:
        return

    percentage = completed / total
    bar_width = 24
    filled = int(bar_width * percentage)

    bar = "#" * filled + "-" * (bar_width - filled)
    elapsed = time.perf_counter() - start_time

    line = (
        f"| Progress: [{bar}] {percentage * 100:6.2f}%"
        f" | Ports: {completed}/{total}"
        f" | Current: TCP/{port}"
        f" | Elapsed: {format_duration(elapsed)}"
    )

    line = line[:WIDTH - 4]

    print(
        f"\r{WHITE}{line:<{WIDTH - 4}}{RESET}",
        end="",
        flush=True
    )


# ==========================================================
# SECTION 7: MAIN TCP PORT SCANNER
# ==========================================================

def run_port_scan(target):
    """Run a TCP scan and return structured results."""

    scan_started_at = current_timestamp()
    scan_start_clock = time.perf_counter()

    try:
        resolved_ip = resolve_target(target)

    except (socket.gaierror, ValueError, OSError) as error:
        print_box("TARGET RESOLUTION FAILED", [
            f"Target: {target}",
            f"Error: {error}",
            f"Time: {current_timestamp()}",
        ])

        return {
            "target": target,
            "resolved_ip": None,
            "status": "failed",
            "ports_scanned": [],
            "open_ports": [],
            "results": [],
            "summary": {
                "total_ports_checked": 0,
                "total_open_ports": 0,
                "total_closed_ports": 0,
                "total_filtered_ports": 0,
                "total_unknown_ports": 0,
            },
            "scan_started_at": scan_started_at,
            "scan_ended_at": current_timestamp(),
            "duration_seconds": time.perf_counter() - scan_start_clock,
            "error": str(error),
        }

    print_box("TARGET INFORMATION", [
        f"Target       : {target}",
        f"Resolved IP  : {resolved_ip}",
        "Protocol     : TCP",
        f"Scan Started : {scan_started_at}",
    ])

    ports = get_ports()

    if not ports:
        ended_at = current_timestamp()
        duration = time.perf_counter() - scan_start_clock

        print_box("SCAN CANCELLED", [
            "No valid ports selected.",
            f"Time     : {ended_at}",
            f"Duration : {format_duration(duration)}",
        ])

        return {
            "target": target,
            "resolved_ip": resolved_ip,
            "status": "cancelled",
            "ports_scanned": [],
            "open_ports": [],
            "results": [],
            "summary": {
                "total_ports_checked": 0,
                "total_open_ports": 0,
                "total_closed_ports": 0,
                "total_filtered_ports": 0,
                "total_unknown_ports": 0,
            },
            "scan_started_at": scan_started_at,
            "scan_ended_at": ended_at,
            "duration_seconds": duration,
            "error": "No valid ports selected.",
        }

    # ------------------------------------------------------
    # LIVE SCAN
    # ------------------------------------------------------

    print()
    print_heading("LIVE TCP SCAN")
    print(f"{WHITE}| Ports selected: {len(ports):<{WIDTH - 20}}|{RESET}")
    print(f"{WHITE}{'-' * WIDTH}{RESET}")

    results = []
    total_ports = len(ports)
    interrupted = False

    try:
        for index, port in enumerate(ports, start=1):
            state = check_port(resolved_ip, port)

            service_info = {
                "service": "unknown",
                "version": "Not Disclosed",
                "version_source": "not identified",
                "details": {},
            }

            if state == "open":
                service_info = identify_service(resolved_ip, port)

            item = {
                "port": port,
                "protocol": "tcp",
                "state": state,
                "service": service_info["service"],
                "version": service_info["version"],
                "version_source": service_info["version_source"],
                "details": service_info["details"],
            }

            results.append(item)

            display_progress(
                completed=index,
                total=total_ports,
                port=port,
                start_time=scan_start_clock,
            )

    except KeyboardInterrupt:
        interrupted = True
        print(f"\n{WHITE}[!] Scan interrupted by user.{RESET}")

    print()
    print(f"{WHITE}{'-' * WIDTH}{RESET}")

    # ------------------------------------------------------
    # COUNTS
    # ------------------------------------------------------

    state_counts = Counter(item["state"] for item in results)

    open_ports = [
        item for item in results
        if item["state"] == "open"
    ]

    service_counts = Counter(
        item["service"]
        for item in open_ports
        if item["service"] != "unknown"
    )

    scan_ended_at = current_timestamp()
    duration = time.perf_counter() - scan_start_clock

    # ------------------------------------------------------
    # SCAN SUMMARY BOX
    # ------------------------------------------------------

    print_box("SCAN SUMMARY", [
        f"Target              : {target}",
        f"Resolved IP         : {resolved_ip}",
        "Protocol            : TCP",
        f"Ports Selected      : {len(ports)}",
        f"Ports Checked       : {len(results)}",
        f"Open Ports          : {state_counts['open']}",
        f"Closed Ports        : {state_counts['closed']}",
        f"Filtered / No Reply : {state_counts['filtered']}",
        f"Unknown Ports       : {state_counts['unknown']}",
    ])

    # ------------------------------------------------------
    # OPEN PORTS AND SERVICE DETAILS
    # ------------------------------------------------------

    detail_lines = []

    if open_ports:
        for item in open_ports:
            detail_lines.extend([
                f"Port           : TCP/{item['port']}",
                f"State          : {item['state'].upper()}",
                f"Service        : {item['service']}",
                f"Version / Banner: {item['version']}",
                f"Evidence       : {item['version_source']}",
            ])

            details = item["details"]

            if "detection_status" in details:
                detail_lines.append(
                    f"Detection      : {details['detection_status']}"
                )

            if "banner" in details:
                detail_lines.append(
                    f"Banner         : {details['banner']}"
                )

            if "http_status" in details:
                detail_lines.append(
                    f"HTTP Status    : {details['http_status']}"
                )

            if "server" in details:
                detail_lines.append(
                    f"Server Header  : {details['server']}"
                )

            if "content_type" in details:
                detail_lines.append(
                    f"Content-Type   : {details['content_type']}"
                )

            if "error" in details:
                detail_lines.append(
                    f"Detection Note : {details['error']}"
                )

            detail_lines.append("-" * 20)

    else:
        detail_lines.append("No open TCP ports were confirmed.")

    print_box("OPEN PORTS AND SERVICES", detail_lines)

    # ------------------------------------------------------
    # SERVICE BREAKDOWN
    # ------------------------------------------------------

    service_lines = []

    if service_counts:
        for service, count in sorted(service_counts.items()):
            service_lines.append(f"{service:<25}: {count}")
    elif open_ports:
        service_lines.append(
            "Open ports found; no service could be confidently named."
        )
    else:
        service_lines.append("No confirmed open services.")

    print_box("SERVICE BREAKDOWN", service_lines)

    # ------------------------------------------------------
    # SCAN INFORMATION
    # ------------------------------------------------------

    final_status = "interrupted" if interrupted else "completed"

    print_box("SCAN INFORMATION", [
        f"Scan Started : {scan_started_at}",
        f"Scan Ended   : {scan_ended_at}",
        f"Duration     : {format_duration(duration)}",
        f"Status       : {final_status.upper()}",
    ])

    # ------------------------------------------------------
    # NOTES
    # ------------------------------------------------------

    print_box("IMPORTANT NOTES", [
        "Port states are based on TCP connection evidence.",
        "Filtered/no response does not always prove a firewall.",
        "Service banners and HTTP headers may be self-reported.",
        "A common port mapping does not confirm a service.",
        "An open port does not automatically indicate a vulnerability.",
    ])

    # ------------------------------------------------------
    # STRUCTURED RESULTS
    # ------------------------------------------------------

    scan_results = {
        "target": target,
        "resolved_ip": resolved_ip,
        "status": final_status,
        "ports_scanned": ports,
        "open_ports": open_ports,
        "results": results,
        "summary": {
            "total_ports_checked": len(results),
            "total_open_ports": state_counts["open"],
            "total_closed_ports": state_counts["closed"],
            "total_filtered_ports": state_counts["filtered"],
            "total_unknown_ports": state_counts["unknown"],
            "service_counts": dict(service_counts),
            "scan_started_at": scan_started_at,
            "scan_ended_at": scan_ended_at,
            "duration_seconds": round(duration, 3),
        },
        "scan_started_at": scan_started_at,
        "scan_ended_at": scan_ended_at,
        "duration_seconds": round(duration, 3),
    }

    return scan_results