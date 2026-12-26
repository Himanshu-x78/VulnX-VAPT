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
    111: "RPCBind",
    1194: "OpenVPN",
    123: "NTP",
    137: "NetBIOS Name Service",
    138: "NetBIOS Datagram Service",
    161: "SNMP",
    162: "SNMP Trap",
    500: "IKE/IPsec",
    514: "Syslog",
    520: "RIP",
    1434: "Microsoft SQL Browser",
    1701: "L2TP",
    1812: "RADIUS Authentication",
    1813: "RADIUS Accounting",
    1900: "SSDP",
    2049: "NFS",
    4500: "IPsec NAT-T",
    5060: "SIP",
    5061: "SIP-TLS",
    5353: "mDNS",
    5355: "LLMNR",
    11211: "Memcached",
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
# SECTION 3: PROTOCOL PROBE BUILDERS
# ==========================================================

def build_dns_query(name="example.com", transaction_id=None, qclass=1):
    """Build a DNS-format query used for DNS and LLMNR checks."""

    if transaction_id is None:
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

    for label in name.split("."):
        encoded_label = label.encode("ascii")
        question += bytes([len(encoded_label)]) + encoded_label

    question += b"\x00"
    question += struct.pack("!HH", 1, qclass)

    return transaction_id, header + question


def build_mdns_query():
    """Build an mDNS query requesting a unicast response when supported."""

    transaction_id, query = build_dns_query(
        name="local",
        transaction_id=0,
        qclass=0x8001
    )
    return transaction_id, query


def build_ntp_request():
    """Build a basic NTP client request."""

    first_byte = (4 << 3) | 3
    return bytes([first_byte]) + (b"\x00" * 47)


def build_ssdp_msearch():
    """Build a basic SSDP discovery request."""

    request = (
        "M-SEARCH * HTTP/1.1\r\n"
        "HOST: 239.255.255.250:1900\r\n"
        'MAN: "ssdp:discover"\r\n'
        "MX: 1\r\n"
        "ST: ssdp:all\r\n"
        "\r\n"
    )
    return request.encode("ascii")


# ==========================================================
# SECTION 4: DNS-FORMAT RESPONSE CLASSIFICATION
# ==========================================================

def classify_dns_response(data, expected_id=None):
    """Validate a DNS-format response without assuming the service from port."""

    if len(data) < 12:
        return False, "Response received, but DNS-format response is incomplete."

    transaction_id, flags, questions, answers, _, _ = (
        struct.unpack("!HHHHHH", data[:12])
    )

    if expected_id is not None and transaction_id != expected_id:
        return False, "Response received, but transaction ID does not match."

    if not flags & 0x8000:
        return False, "Response received, but response flag is not set."

    response_code = flags & 0x000F

    dns_errors = {
        1: "Format error",
        2: "Server failure",
        3: "Name not found",
        4: "Not implemented",
        5: "Query refused",
    }

    if response_code == 0:
        return True, (
            f"DNS-format response confirmed; "
            f"questions={questions}, answers={answers}."
        )

    description = dns_errors.get(
        response_code,
        f"response code {response_code}"
    )
    return True, f"DNS-format response received: {description}."


# ==========================================================
# SECTION 5: NTP RESPONSE CLASSIFICATION
# ==========================================================

def classify_ntp_response(data):
    """Check whether received data resembles an NTP server response."""

    if len(data) < 48:
        return False, "Response received, but NTP response is incomplete."

    first_byte = data[0]
    version = (first_byte >> 3) & 0x07
    mode = first_byte & 0x07
    leap_indicator = (first_byte >> 6) & 0x03

    if mode != 4:
        return False, "Response received, but NTP server mode was not confirmed."

    if version not in (1, 2, 3, 4):
        return False, "Response received, but NTP version is unexpected."

    if leap_indicator == 3:
        sync_status = "server clock is unsynchronized"
    else:
        sync_status = "clock synchronization status not determined"

    return True, (
        f"NTP server response confirmed; "
        f"version={version}, {sync_status}."
    )


# ==========================================================
# SECTION 6: UDP SERVICE PROBING
# ==========================================================

def probe_udp_service(ip_address, port, timeout=1.5):
    """Perform a conservative UDP probe and return structured results."""

    possible_service = UDP_SERVICES.get(port, "Unknown UDP service")
    probe_type = "Empty UDP datagram"
    expected_dns_id = None
    payload = b""

    if port == 53:
        expected_dns_id, payload = build_dns_query()
        probe_type = "DNS A-record query"

    elif port == 123:
        payload = build_ntp_request()
        probe_type = "NTP client request"

    elif port == 5355:
        expected_dns_id, payload = build_dns_query()
        probe_type = "LLMNR DNS-format query"

    elif port == 5353:
        expected_dns_id, payload = build_mdns_query()
        probe_type = "mDNS query"

    elif port == 1900:
        payload = build_ssdp_msearch()
        probe_type = "SSDP M-SEARCH discovery request"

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
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.connect((ip_address, port))
            sock.send(payload)

            try:
                data = sock.recv(4096)
                result["status"] = "open_or_response_received"

                if port in (53, 5355, 5353):
                    confirmed, details = classify_dns_response(
                        data,
                        expected_dns_id
                    )
                    result["details"] = details
                    result["service_confirmed"] = confirmed

                elif port == 123:
                    confirmed, details = classify_ntp_response(data)
                    result["details"] = details
                    result["service_confirmed"] = confirmed

                elif port == 1900:
                    text_data = data.decode("utf-8", errors="replace")
                    is_ssdp = (
                        text_data.startswith("HTTP/1.1")
                        and "200" in text_data.splitlines()[0]
                        and "LOCATION:" in text_data.upper()
                    )
                    result["service_confirmed"] = is_ssdp
                    result["details"] = (
                        "SSDP response pattern confirmed."
                        if is_ssdp
                        else "UDP response received; SSDP identity not confirmed."
                    )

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
            "ICMP port-unreachable or connection-refused indication "
            "was reported by the local network stack."
        )

    except socket.timeout:
        result["status"] = "open_or_filtered"
        result["details"] = "Probe timed out; port state is inconclusive."

    except OSError as error:
        error_number = getattr(error, "errno", None)

        if isinstance(error, ConnectionResetError) or error_number in (10054, 111):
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
    print("[!] Protocol-specific probes: DNS, NTP, LLMNR, mDNS and SSDP.")
    print("[!] Other ports receive an empty UDP datagram.")
    print("[!] Service names from port numbers are possibilities, not proof.")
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
