
import socket
import secrets
import struct

from scanner.host_discovery import resolve_host


# ==========================================================
# SECTION 1: UDP SERVICE MAPPING
# ==========================================================

UDP_SERVICES = {
    53: "DNS",
    67: "DHCP Server",
    68: "DHCP Client",
    69: "TFTP",
    123: "NTP",
    137: "NetBIOS Name Service",
    138: "NetBIOS Datagram Service",
    161: "SNMP",
    162: "SNMP Trap",
    500: "IKE/IPsec",
    514: "Syslog",
    520: "RIP",
    1900: "SSDP",
    4500: "IPsec NAT-T",
    5353: "mDNS",
}


# ==========================================================
# SECTION 2: UDP PORT INPUT VALIDATION
# ==========================================================

def get_udp_ports():
    """Get and validate UDP ports entered by the user."""

    print("\n[+] Enter UDP ports to scan.")
    print("[+] Examples: 53,123,161")
    print("[+] Ranges: 1-100")
    print("[+] Combined: 53,123,100-110")

    port_input = input("VulnX UDP Ports >> ").strip()

    if not port_input:
        print("[-] Port input cannot be empty.")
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

                if not (1 <= start <= end <= 65535):
                    raise ValueError

                if end - start + 1 > 1000:
                    print("[-] Maximum 1000 ports per scan.")
                    return None

                selected_ports.update(range(start, end + 1))

            else:
                port = int(part)

                if not 1 <= port <= 65535:
                    raise ValueError

                selected_ports.add(port)

            if len(selected_ports) > 1000:
                print("[-] Maximum 1000 unique ports per scan.")
                return None

        return sorted(selected_ports)

    except ValueError:
        print("[-] Invalid port input.")
        print("[!] Enter UDP ports from 1 to 65535.")
        return None


# ==========================================================
# SECTION 3: DNS AND NTP PROBE BUILDERS
# ==========================================================

def build_dns_query():
    """Build a DNS A-record query for example.com."""

    transaction_id = secrets.randbelow(65536)

    header = struct.pack(
        "!HHHHHH",
        transaction_id,
        0x0100,
        1,
        0,
        0,
        0
    )

    question = b""

    for label in "example.com".split("."):
        encoded_label = label.encode("ascii")
        question += bytes([len(encoded_label)]) + encoded_label

    question += b"\x00"
    question += struct.pack("!HH", 1, 1)

    return transaction_id, header + question


def build_ntp_request():
    """Build a basic NTP client request."""

    first_byte = (4 << 3) | 3

    return bytes([first_byte]) + (b"\x00" * 47)


# ==========================================================
# SECTION 4: DNS RESPONSE CLASSIFICATION
# ==========================================================

def classify_dns_response(data, expected_id):
    """Check whether received data resembles a DNS response."""

    if len(data) < 12:
        return "Response received, but DNS response is incomplete."

    transaction_id, flags, questions, answers, _, _ = (
        struct.unpack("!HHHHHH", data[:12])
    )

    if transaction_id != expected_id:
        return "Response received, but DNS transaction ID does not match."

    if not flags & 0x8000:
        return "Response received, but DNS response was not confirmed."

    response_code = flags & 0x000F

    if response_code == 0:
        return (
            f"DNS response confirmed; "
            f"questions={questions}, answers={answers}."
        )

    dns_errors = {
        1: "Format error",
        2: "Server failure",
        3: "Name not found",
        4: "Not implemented",
        5: "Query refused",
    }

    description = dns_errors.get(
        response_code,
        f"DNS response code {response_code}"
    )

    return f"DNS response received: {description}."


# ==========================================================
# SECTION 5: NTP RESPONSE CLASSIFICATION
# ==========================================================

def classify_ntp_response(data):
    """Check whether received data resembles an NTP response."""

    if len(data) < 48:
        return "Response received, but NTP response is incomplete."

    first_byte = data[0]
    version = (first_byte >> 3) & 0x07
    mode = first_byte & 0x07
    leap_indicator = (first_byte >> 6) & 0x03

    if mode != 4:
        return "Response received, but NTP server response was not confirmed."

    if version not in (1, 2, 3, 4):
        return "Response received, but NTP version is unexpected."

    if leap_indicator == 3:
        sync_status = "server clock is unsynchronized"
    else:
        sync_status = "server clock synchronization not determined"

    return (
        f"NTP server response confirmed; "
        f"version={version}, {sync_status}."
    )


# ==========================================================
# SECTION 6: UDP SERVICE PROBING
# ==========================================================

def probe_udp_service(ip_address, port, timeout=1.5):
    """Perform a basic UDP probe and return structured results."""

    possible_service = UDP_SERVICES.get(
        port,
        "Unknown UDP service"
    )

    probe_type = "Empty UDP datagram"
    expected_dns_id = None

    if port == 53:
        expected_dns_id, payload = build_dns_query()
        probe_type = "DNS A-record query"

    elif port == 123:
        payload = build_ntp_request()
        probe_type = "NTP client request"

    else:
        payload = b""

    result = {
        "port": port,
        "protocol": "udp",
        "status": "unknown",
        "service": possible_service,
        "service_confirmed": False,
        "probe": probe_type,
        "details": "",
    }

    try:
        with socket.socket(
            socket.AF_INET,
            socket.SOCK_DGRAM
        ) as sock:

            sock.settimeout(timeout)
            sock.connect((ip_address, port))
            sock.send(payload)

            try:
                data = sock.recv(2048)

                result["status"] = "open_or_response_received"

                if port == 53:
                    result["details"] = classify_dns_response(
                        data,
                        expected_dns_id
                    )

                    if len(data) >= 12:
                        transaction_id = struct.unpack(
                            "!H",
                            data[:2]
                        )[0]

                        flags = struct.unpack(
                            "!H",
                            data[2:4]
                        )[0]

                        result["service_confirmed"] = (
                            transaction_id == expected_dns_id
                            and bool(flags & 0x8000)
                        )

                elif port == 123:
                    result["details"] = classify_ntp_response(data)

                    if len(data) >= 48 and (data[0] & 0x07) == 4:
                        result["service_confirmed"] = True

                else:
                    result["details"] = (
                        f"UDP response received ({len(data)} bytes). "
                        "Service identity is not confirmed."
                    )

            except socket.timeout:
                result["status"] = "open_or_filtered"
                result["details"] = (
                    "No response received before timeout. "
                    "Port state remains inconclusive."
                )

    except ConnectionRefusedError:
        result["status"] = "closed"
        result["details"] = (
            "Connection refused or ICMP port-unreachable "
            "was reported by the local network stack."
        )

    except socket.timeout:
        result["status"] = "open_or_filtered"
        result["details"] = "Probe timed out; port state is inconclusive."

    except OSError as error:
        error_number = getattr(error, "errno", None)

        if isinstance(error, ConnectionResetError) or error_number == 10054:
            result["status"] = "closed_or_unreachable"
            result["details"] = (
                "A network error was reported; the port may be "
                "closed or unreachable."
            )
        else:
            result["status"] = "error"
            result["details"] = f"Socket error: {error}"

    return result


# ==========================================================
# SECTION 7: UDP RESULT DISPLAY
# ==========================================================

def print_result(result):
    """Display one UDP scan result."""

    port = result["port"]
    status = result["status"]

    if status == "closed":
        label = "CLOSED / REFUSED"

    elif status == "closed_or_unreachable":
        label = "CLOSED / UNREACHABLE"

    elif status == "open_or_filtered":
        label = "OPEN|FILTERED"

    elif status == "open_or_response_received":
        label = "RESPONSE RECEIVED"

    else:
        label = "UNKNOWN / ERROR"

    print(f"[{label}] UDP/{port}")
    print(f"    Possible service : {result['service']}")
    print(f"    Service confirmed: {result['service_confirmed']}")
    print(f"    Probe             : {result['probe']}")
    print(f"    Details           : {result['details']}")


# ==========================================================
# SECTION 8: MAIN UDP SCANNER
# ==========================================================

def run_udp_scan(target):
    """Run UDP scanning and return structured results."""

    print("\n" + "=" * 55)
    print("             VULNX - UDP SCANNER")
    print("=" * 55)

    try:
        ip_address = resolve_host(target)

    except (socket.gaierror, ValueError, OSError) as error:
        print(f"[-] Could not resolve target: {error}")

        return {
            "target": target,
            "resolved_ip": None,
            "status": "failed",
            "ports_scanned": [],
            "results": [],
            "summary": {},
            "error": str(error)
        }

    print(f"[+] Target      : {target}")
    print(f"[+] Resolved IP : {ip_address}")

    ports = get_udp_ports()

    if not ports:
        print("[-] Scan cancelled.")

        return {
            "target": target,
            "resolved_ip": ip_address,
            "status": "cancelled",
            "ports_scanned": [],
            "results": [],
            "summary": {},
            "error": "No valid UDP ports selected."
        }

    print(f"\n[+] UDP ports selected: {len(ports)}")
    print("[+] Starting UDP service detection...")
    print("[!] Only DNS and NTP receive protocol-specific probes.")
    print("[!] Other ports receive an empty UDP datagram.")
    print("[!] Scan only targets you are authorized to test.\n")

    results = []

    for port in ports:
        result = probe_udp_service(ip_address, port)
        results.append(result)
        print_result(result)

    # ------------------------------------------------------
    # SUMMARY
    # ------------------------------------------------------

    counts = {
        "response": 0,
        "open_filtered": 0,
        "closed": 0,
        "closed_unreachable": 0,
        "unknown_error": 0,
        "confirmed_service": 0,
    }

    for result in results:
        status = result["status"]

        if status == "open_or_response_received":
            counts["response"] += 1

        elif status == "open_or_filtered":
            counts["open_filtered"] += 1

        elif status == "closed":
            counts["closed"] += 1

        elif status == "closed_or_unreachable":
            counts["closed_unreachable"] += 1

        else:
            counts["unknown_error"] += 1

        if result["service_confirmed"]:
            counts["confirmed_service"] += 1

    print("\n" + "=" * 55)
    print("                 UDP SCAN SUMMARY")
    print("=" * 55)

    print(f"[+] Ports checked           : {len(results)}")
    print(f"[+] Responses received      : {counts['response']}")
    print(f"[+] Open or filtered        : {counts['open_filtered']}")
    print(f"[+] Closed / refused        : {counts['closed']}")
    print(f"[+] Closed / unreachable    : {counts['closed_unreachable']}")
    print(f"[+] Unknown / errors        : {counts['unknown_error']}")
    print(f"[+] Services confirmed      : {counts['confirmed_service']}")

    print("\n[!] A UDP response does not always confirm a service.")
    print("[!] No response does not prove that a port is open.")
    print("[!] Port numbers indicate possible services, not proof.")
    print("[!] Firewall rules and operating systems affect results.")

    print("=" * 55)
    print("[+] UDP scan completed.")

    # ------------------------------------------------------
    # RETURN STRUCTURED RESULTS
    # ------------------------------------------------------

    return {
        "target": target,
        "resolved_ip": ip_address,
        "status": "completed",
        "ports_scanned": ports,
        "results": results,
        "summary": counts
    }
