# =====================================================================
# VULNX-VAPT
# Module: Reconnaissance
# Purpose: Evidence-based information gathering for authorized targets.
# =====================================================================
 
import errno
import gzip
import hashlib
import http.client
import io
import ipaddress
import os
import re
import secrets
import socket
import ssl
import sys
import tempfile
import threading
import time
 
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from html.parser import HTMLParser
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse, urljoin
from urllib.request import (
    HTTPRedirectHandler,
    HTTPSHandler,
    Request,
    build_opener,
)
from xml.etree import ElementTree
 
try:
    import dns.resolver
    import dns.exception
    DNS_AVAILABLE = True
except ImportError:
    DNS_AVAILABLE = False
 
try:
    import whois
    WHOIS_AVAILABLE = hasattr(whois, "whois")
except ImportError:
    WHOIS_AVAILABLE = False
 
try:
    # Safe XML parser (blocks entity expansion / DTD attacks).
    from defusedxml import ElementTree as SafeElementTree
    DEFUSED_AVAILABLE = True
except ImportError:
    DEFUSED_AVAILABLE = False
 
 
MODULE_NAME = "Reconnaissance"
 
TIMEOUT = 5            # HTTP / TLS connect timeout (seconds)
DNS_TIMEOUT = 5        # system-resolver / PTR / DNS query timeout
WHOIS_TIMEOUT = 10
PORT_TIMEOUT = 1.0
MAX_WORKERS = 8
 
MAX_BODY_BYTES = 256 * 1024
MAX_SITEMAP_BYTES = 2 * 1024 * 1024
MAX_CHILD_SITEMAPS = 3
 
USER_AGENT = "VulnX-VAPT/1.0 (Authorized Security Assessment)"
 
# Common ports for a limited reconnaissance check.
COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    8080: "HTTP-ALT",
    8443: "HTTPS-ALT",
}
 
# Limited common subdomain list.
COMMON_SUBDOMAINS = [
    "www",
    "mail",
    "ftp",
    "dev",
    "test",
    "staging",
    "api",
    "admin",
    "portal",
    "vpn",
    "blog",
    "app",
    "webmail",
    "support",
    "cdn",
    "docs",
]
 
TECHNOLOGY_HEADERS = [
    "Server",
    "X-Powered-By",
    "X-AspNet-Version",
    "X-Generator",
]
 
SECURITY_HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Referrer-Policy",
    "Permissions-Policy",
]
 
# getaddrinfo error codes that mean "this name does not exist".
_NOT_FOUND_ERRNOS = {
    code
    for code in (
        getattr(socket, "EAI_NONAME", None),
        getattr(socket, "EAI_NODATA", None),
    )
    if code is not None
}
 
_REFUSED_CODES = {errno.ECONNREFUSED, 10061}
_TIMEOUT_CODES = {
    errno.EAGAIN,
    errno.EWOULDBLOCK,
    errno.ETIMEDOUT,
    10035,
    10060,
}
 
 
# =====================================================================
# TERMINAL OUTPUT
# =====================================================================
 
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
 
 
def _sanitize(value):
    """
    Make remote-controlled text safe to print.
    Removes ANSI escapes / control characters so a malicious target
    cannot rewrite the operator's terminal output.
    """
 
    text = str(value)
    text = text.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    return _CONTROL_RE.sub("?", text)
 
 
def _supports_color():
    if os.environ.get("NO_COLOR"):
        return False
 
    try:
        return sys.stdout.isatty()
    except Exception:
        return False
 
 
def _print_recon_box(sections):
    """
    Display all collected reconnaissance results inside one terminal box.
    Section headings are yellow only when ANSI colors are supported.
    """
 
    if _supports_color():
        yellow = "\033[93m"
        reset = "\033[0m"
    else:
        yellow = ""
        reset = ""
 
    lines = []
 
    for heading, values in sections:
        lines.append(("HEADING", _sanitize(heading)))
 
        for key, value in values.items():
            lines.append(("TEXT", _sanitize(f"{key}: {value}")))
 
        lines.append(("SEPARATOR", ""))
 
    if lines and lines[-1][0] == "SEPARATOR":
        lines.pop()
 
    width = 90
 
    print()
    print("+" + "-" * width + "+")
 
    title = "VULNX-VAPT | RECONNAISSANCE RESULTS"
    print("|" + title.center(width) + "|")
    print("+" + "-" * width + "+")
 
    for line_type, text in lines:
        if line_type == "SEPARATOR":
            print("|" + "-" * width + "|")
            continue
 
        if line_type == "HEADING":
            heading = f"[{text}]"
            print("| " + yellow + heading + reset)
            continue
 
        # Keep long output readable in the terminal.
        prefix = "| "
        available = width - len(prefix)
 
        while len(text) > available:
            print(prefix + text[:available])
            text = text[available:]
 
        print(prefix + text)
 
    print("+" + "-" * width + "+")
    print()
 
 
# =====================================================================
# COMMON HELPERS
# =====================================================================
 
_HOSTNAME_RE = re.compile(r"^[a-z0-9._-]+$")
 
 
def _normalize_target(target):
    """Normalize a target supplied as an IP, hostname, or URL."""
 
    if not target or not isinstance(target, str):
        raise ValueError("Target must be a non-empty string.")
 
    target = target.strip()
 
    if not target:
        raise ValueError("Target cannot be empty.")
 
    if "://" not in target:
        target = "//" + target
 
    try:
        parsed = urlparse(target)
        hostname = parsed.hostname
    except ValueError as exc:
        raise ValueError(f"Invalid target: {exc}")
 
    if not hostname:
        raise ValueError("Could not extract a valid hostname from target.")
 
    hostname = hostname.rstrip(".").lower()
 
    if not hostname:
        raise ValueError("Could not extract a valid hostname from target.")
 
    if any(char.isspace() for char in hostname):
        raise ValueError("Hostname contains whitespace.")
 
    if _is_ip_address(hostname):
        return hostname
 
    # Internationalized names -> ASCII (punycode).
    try:
        hostname = hostname.encode("idna").decode("ascii")
    except UnicodeError:
        raise ValueError("Hostname contains an invalid label.")
 
    if len(hostname) > 253 or not _HOSTNAME_RE.match(hostname):
        raise ValueError("Hostname contains invalid characters.")
 
    return hostname
 
 
def extract_hostname(target):
    """Preserve the existing public helper."""
 
    return _normalize_target(target)
 
 
def _is_ip_address(hostname):
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False
 
 
def _sort_addresses(addresses):
    """Sort addresses with IPv4 first, then IPv6."""
 
    return sorted(addresses, key=lambda addr: (":" in addr, addr))
 
 
def _call_with_timeout(func, timeout, *args):
    """
    Run a blocking call (getaddrinfo, gethostbyaddr, whois...) with a
    real timeout. The worker is a daemon thread so a hung call cannot
    block interpreter exit.
    """
 
    box = {}
 
    def worker():
        try:
            box["value"] = func(*args)
        except BaseException as exc:  # noqa: BLE001 - re-raised below
            box["error"] = exc
 
    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    thread.join(timeout)
 
    if thread.is_alive():
        raise TimeoutError(f"Operation timed out after {timeout}s.")
 
    if "error" in box:
        raise box["error"]
 
    return box["value"]
 
 
def _header(headers, name):
    """Case-insensitive header lookup."""
 
    name = name.lower()
 
    for key, value in headers.items():
        if key.lower() == name:
            return value
 
    return None
 
 
def _is_html(headers):
    return "html" in (_header(headers, "Content-Type") or "").lower()
 
 
def _resolve_addresses(hostname):
    """Resolve A/AAAA addresses using the system resolver."""
 
    try:
        results = _call_with_timeout(
            socket.getaddrinfo,
            DNS_TIMEOUT,
            hostname,
            None,
            0,
            socket.SOCK_STREAM,
        )
 
        addresses = _sort_addresses({
            result[4][0]
            for result in results
        })
 
        return {
            "status": "SUCCESS" if addresses else "NOT FOUND",
            "addresses": addresses,
            "error": None if addresses else "No addresses returned.",
        }
 
    except socket.gaierror as exc:
        status = (
            "NOT FOUND"
            if exc.errno in _NOT_FOUND_ERRNOS
            else "UNAVAILABLE"
        )
 
        return {
            "status": status,
            "addresses": [],
            "error": str(exc),
        }
 
    except UnicodeError:
        return {
            "status": "UNAVAILABLE",
            "addresses": [],
            "error": "Hostname contains an invalid label.",
        }
 
    except OSError as exc:
        # Includes lookup timeouts.
        return {
            "status": "UNAVAILABLE",
            "addresses": [],
            "error": str(exc),
        }
 
 
# ---------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------
 
def _strip_www(host):
    host = (host or "").lower()
    return host[4:] if host.startswith("www.") else host
 
 
class _ScopedRedirectHandler(HTTPRedirectHandler):
    """
    Follow redirects only within the original host (www. ignored).
    A redirect to another domain is NOT followed, so the scan cannot
    drift out of the authorized scope.
    """
 
    def __init__(self, host):
        super().__init__()
        self._host = _strip_www(host)
 
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new_host = _strip_www(urlparse(newurl).hostname)
 
        if new_host != self._host:
            return None
 
        return super().redirect_request(
            req, fp, code, msg, headers, newurl
        )
 
 
def _unverified_context():
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context
 
 
def _is_cert_error(exc):
    reason = getattr(exc, "reason", exc)
 
    return isinstance(
        reason, ssl.SSLCertVerificationError
    ) or isinstance(exc, ssl.SSLCertVerificationError)
 
 
def _http_result(
    status,
    url,
    status_code=None,
    headers=None,
    body=b"",
    elapsed=None,
    error=None,
    **extra,
):
    result = {
        "status": status,
        "url": url,
        "status_code": status_code,
        "headers": headers or {},
        "body": body,
        "response_time_ms": elapsed,
        "error": error,
        "tls_verification_error": None,
        "redirect_blocked_to": None,
    }
 
    result.update(extra)
    return result
 
 
def _http_request(url, method="GET", max_bytes=MAX_BODY_BYTES, verify=True):
    """
    Perform a real HTTP request.
    - Redirects are followed only inside the original host.
    - If the TLS certificate fails verification, the request is retried
      once without verification and the problem is reported.
    """
 
    started = time.perf_counter()
 
    def elapsed_ms():
        return round((time.perf_counter() - started) * 1000, 2)
 
    try:
        host = urlparse(url).hostname or ""
 
        context = (
            ssl.create_default_context()
            if verify
            else _unverified_context()
        )
 
        opener = build_opener(
            _ScopedRedirectHandler(host),
            HTTPSHandler(context=context),
        )
 
        request = Request(
            url,
            headers={"User-Agent": USER_AGENT},
            method=method,
        )
 
        with opener.open(request, timeout=TIMEOUT) as response:
            body = response.read(max_bytes)
 
            return _http_result(
                "SUCCESS",
                response.geturl(),
                response.getcode(),
                dict(response.headers.items()),
                body,
                elapsed_ms(),
            )
 
    except HTTPError as exc:
        # HTTP 403/404/500 etc. are real HTTP responses,
        # not the same as a connection failure.
        try:
            body = exc.read(max_bytes)
        except Exception:
            body = b""
 
        headers = dict(exc.headers.items()) if exc.headers else {}
 
        blocked_to = None
 
        if 300 <= exc.code < 400:
            location = _header(headers, "Location")
 
            if location:
                blocked_to = urljoin(exc.geturl(), location)
 
        return _http_result(
            "SUCCESS",
            exc.geturl(),
            exc.code,
            headers,
            body,
            elapsed_ms(),
            redirect_blocked_to=blocked_to,
        )
 
    except (
        URLError,
        TimeoutError,
        OSError,
        ValueError,
        http.client.HTTPException,
    ) as exc:
        if verify and _is_cert_error(exc):
            retry = _http_request(
                url,
                method=method,
                max_bytes=max_bytes,
                verify=False,
            )
 
            if retry["status"] == "SUCCESS":
                reason = getattr(exc, "reason", exc)
                retry["tls_verification_error"] = str(reason)
                return retry
 
        return _http_result(
            "UNAVAILABLE",
            url,
            error=str(exc),
        )
 
 
def _request_web_target(target):
    """Try the supplied URL first and preserve its port."""
 
    try:
        parsed = urlparse(
            target if "://" in target else f"http://{target}"
        )
        hostname = parsed.hostname
    except ValueError:
        hostname = None
        parsed = None
 
    if not hostname:
        return _http_result(
            "UNAVAILABLE",
            target,
            error="Invalid target URL.",
        )
 
    if parsed.scheme in ("http", "https"):
        schemes = [parsed.scheme]
    else:
        schemes = ["https", "http"]
 
    path = parsed.path or "/"
    if parsed.query:
        path += f"?{parsed.query}"
 
    results = []
 
    for scheme in schemes:
        netloc = parsed.netloc or hostname
        url = f"{scheme}://{netloc}{path}"
 
        result = _http_request(url)
        results.append(result)
 
        if result["status"] == "SUCCESS":
            return result
 
    return _http_result(
        "UNAVAILABLE",
        results[-1]["url"] if results else target,
        error="; ".join(
            item["error"] or "Request failed"
            for item in results
        ),
    )
 
 
# ---------------------------------------------------------------------
# Soft-404 detection
# ---------------------------------------------------------------------
 
def _soft404_baseline(base_url):
    """
    Request a random path that cannot exist. Many sites (SPAs, custom
    error pages) answer 200 for it; later responses identical to this
    baseline are treated as "not found".
    """
 
    url = urljoin(base_url, f"/{secrets.token_hex(8)}-vulnx-probe")
    response = _http_request(url)
 
    if response["status"] != "SUCCESS":
        return None
 
    return {
        "status_code": response["status_code"],
        "length": len(response["body"]),
        "hash": hashlib.sha256(response["body"]).hexdigest(),
        "html": _is_html(response["headers"]),
    }
 
 
def _ensure_baseline(web):
    """Compute (once) and cache the soft-404 baseline on the web result."""
 
    if "baseline" not in web:
        web["baseline"] = (
            _soft404_baseline(web["url"])
            if web.get("status") == "SUCCESS"
            else None
        )
 
    return web["baseline"]
 
 
def _is_soft_404(response, baseline):
    if not baseline:
        return False
 
    if not 200 <= baseline["status_code"] < 300:
        return False
 
    if not 200 <= response["status_code"] < 300:
        return False
 
    body = response["body"]
 
    if hashlib.sha256(body).hexdigest() == baseline["hash"]:
        return True
 
    if baseline["html"] and _is_html(response["headers"]):
        tolerance = max(64, int(baseline["length"] * 0.02))
        return abs(len(body) - baseline["length"]) <= tolerance
 
    return False
 
 
def _classify_path(response, baseline):
    """Return (status, reason) for a path probe, avoiding soft-404s."""
 
    if response["status"] != "SUCCESS":
        return "UNAVAILABLE", response["error"]
 
    code = response["status_code"]
 
    if code in (404, 410):
        return "NOT FOUND", f"HTTP {code}"
 
    if 200 <= code < 300:
        if _is_soft_404(response, baseline):
            return (
                "NOT FOUND",
                "Soft-404: identical to the response for a random path.",
            )
 
        if _is_html(response["headers"]):
            return (
                "NOT FOUND",
                "Returned HTML instead of the expected file "
                "(likely SPA fallback / soft-404).",
            )
 
        return "FOUND", None
 
    return "HTTP RESPONSE", f"HTTP {code}"
 
 
# ---------------------------------------------------------------------
# DNS
# ---------------------------------------------------------------------
 
def _dns_lookup(domain, record_type):
    """Query one DNS record type."""
 
    if not DNS_AVAILABLE:
        return {
            "status": "UNAVAILABLE",
            "records": [],
            "reason": "dnspython is not installed.",
        }
 
    try:
        answers = dns.resolver.resolve(
            domain,
            record_type,
            lifetime=DNS_TIMEOUT,
        )
 
        records = [str(answer) for answer in answers]
 
        return {
            "status": "SUCCESS" if records else "NOT FOUND",
            "records": records,
            "reason": None,
        }
 
    except dns.resolver.NoAnswer:
        return {
            "status": "NOT FOUND",
            "records": [],
            "reason": "The DNS server returned no records of this type.",
        }
 
    except dns.resolver.NXDOMAIN:
        return {
            "status": "NOT FOUND",
            "records": [],
            "reason": "The domain does not exist in DNS.",
        }
 
    except dns.resolver.NoNameservers:
        return {
            "status": "UNAVAILABLE",
            "records": [],
            "reason": "All DNS servers failed (SERVFAIL/refused).",
        }
 
    except dns.exception.Timeout:
        return {
            "status": "UNAVAILABLE",
            "records": [],
            "reason": "The DNS query timed out.",
        }
 
    except Exception as exc:
        return {
            "status": "UNAVAILABLE",
            "records": [],
            "reason": str(exc),
        }
 
 
def _clean_txt(record):
    """Join the quoted chunks of a TXT record into one string."""
 
    parts = re.findall(r'"((?:[^"\\]|\\.)*)"', record)
    return "".join(parts) if parts else record.strip()
 
 
# =====================================================================
# CHECK 1: BASIC RECONNAISSANCE
# =====================================================================
 
def run_reconnaissance(target):
    hostname = _normalize_target(target)
 
    is_ip = _is_ip_address(hostname)
 
    resolution = _resolve_addresses(hostname)
 
    if is_ip:
        ip_address = hostname
    elif resolution["addresses"]:
        ip_address = resolution["addresses"][0]
    else:
        ip_address = None
 
    reverse_dns = {
        "status": "SKIPPED",
        "hostname": None,
        "reason": "No IP address available for a PTR lookup.",
    }
 
    if ip_address:
        try:
            reverse_name = _call_with_timeout(
                socket.gethostbyaddr,
                DNS_TIMEOUT,
                ip_address,
            )[0]
 
            reverse_dns = {
                "status": "SUCCESS",
                "hostname": reverse_name,
                "reason": None,
            }
 
        except (socket.herror, socket.gaierror) as exc:
            reverse_dns = {
                "status": "NOT FOUND",
                "hostname": None,
                "reason": str(exc),
            }
 
        except OSError as exc:
            reverse_dns = {
                "status": "UNAVAILABLE",
                "hostname": None,
                "reason": str(exc),
            }
 
    try:
        ip_version = (
            ipaddress.ip_address(ip_address.split("%")[0]).version
            if ip_address
            else None
        )
    except ValueError:
        ip_version = None
 
    return {
        "module": "Reconnaissance",
        "target": target,
        "hostname": hostname,
        "target_type": "IP Address" if is_ip else "Hostname/Domain",
        "ip_address": ip_address,
        "ip_version": ip_version,
        "reverse_dns": reverse_dns["hostname"],
        "reverse_dns_status": reverse_dns["status"],
        "reverse_dns_reason": reverse_dns["reason"],
        "resolved_ips": resolution["addresses"],
        "resolution_status": resolution["status"],
        "resolution_error": resolution["error"],
        "error": (
            resolution["error"]
            if resolution["status"] == "UNAVAILABLE"
            else None
        ),
    }
 
 
# =====================================================================
# CHECK 2: WEB RECONNAISSANCE
# =====================================================================
 
def run_web_reconnaissance(target, web=None):
    if web is None:
        web = _request_web_target(target)
 
    robots_url = None
    robots_preview = None
 
    if web["status"] != "SUCCESS":
        robots_status = "UNAVAILABLE"
        robots_reason = "Web target unreachable; robots.txt not requested."
 
    else:
        baseline = _ensure_baseline(web)
        robots_url = urljoin(web["url"], "/robots.txt")
        robots_result = _http_request(robots_url)
 
        state, reason = _classify_path(robots_result, baseline)
 
        if state == "FOUND":
            robots_status = "FOUND"
            robots_reason = None
            robots_preview = robots_result["body"].decode(
                "utf-8",
                errors="replace",
            )[:1000]
 
        elif state == "NOT FOUND":
            robots_status = "NOT FOUND"
            robots_reason = reason
 
        else:
            robots_status = "UNAVAILABLE"
            robots_reason = reason
 
    return {
        "module": "Web Reconnaissance",
        "url": web["url"],
        "status": web["status"],
        "status_code": web["status_code"],
        "headers": web["headers"],
        "response_time_ms": web["response_time_ms"],
        "tls_verification_error": web.get("tls_verification_error"),
        "redirect_blocked_to": web.get("redirect_blocked_to"),
        "robots_txt_url": robots_url,
        "robots_txt_status": robots_status,
        "robots_txt_preview": robots_preview,
        "robots_txt_reason": robots_reason,
        "error": web["error"],
    }
 
 
# =====================================================================
# CHECK 3: DNS ENUMERATION
# =====================================================================
 
def run_dns_enumeration(target):
    domain = _normalize_target(target)
 
    if _is_ip_address(domain):
        return {
            "module": "DNS Enumeration",
            "domain": domain,
            "status": "SKIPPED",
            "skipped": True,
            "records": {},
            "error": "DNS domain-record enumeration skipped for IP targets.",
        }
 
    record_types = [
        "A",
        "AAAA",
        "MX",
        "NS",
        "TXT",
        "SOA",
        "CNAME",
        "CAA",
    ]
 
    records = {}
 
    for record_type in record_types:
        records[record_type] = _dns_lookup(
            domain,
            record_type,
        )
 
    return {
        "module": "DNS Enumeration",
        "domain": domain,
        "skipped": False,
        "records": records,
        "error": (
            None if DNS_AVAILABLE
            else "dnspython is not installed."
        ),
    }
 
 
# =====================================================================
# CHECK 4: TECHNOLOGY FINGERPRINTING + SECURITY HEADERS
# =====================================================================
 
def run_technology_fingerprinting(target, web=None):
    if web is None:
        web = _request_web_target(target)
 
    headers = web["headers"]
 
    technology = {}
 
    for header in TECHNOLOGY_HEADERS:
        value = _header(headers, header)
 
        technology[header] = {
            "status": "FOUND" if value else "NOT FOUND",
            "value": value,
        }
 
    security_found = {}
    security_missing = []
 
    for header in SECURITY_HEADERS:
        value = _header(headers, header)
 
        if value:
            security_found[header] = value
        else:
            security_missing.append(header)
 
    # Without a response we cannot claim that headers are "missing".
    if web["status"] != "SUCCESS":
        security_missing = []
 
    return {
        "module": "Technology Fingerprinting",
        "url": web["url"],
        "status": web["status"],
        "status_code": web["status_code"],
        "technology_indicators": technology,
        "security_headers_found": security_found,
        "security_headers_missing": security_missing,
        "error": web["error"],
    }
 
 
# =====================================================================
# CHECK 5: WHOIS LOOKUP
# =====================================================================
 
def _format_whois_value(value):
    if isinstance(value, (list, tuple, set)):
        items = []
 
        for item in value:
            text = _format_whois_value(item)
 
            if text and text not in items:
                items.append(text)
 
        return ", ".join(items)
 
    if isinstance(value, datetime):
        return value.isoformat()
 
    return str(value)
 
 
def run_whois_lookup(target):
    domain = _normalize_target(target)
 
    if _is_ip_address(domain):
        return {
            "status": "SKIPPED",
            "skipped": True,
            "data": {},
            "reason": "This WHOIS check expects a domain name.",
        }
 
    if not WHOIS_AVAILABLE:
        return {
            "status": "UNAVAILABLE",
            "data": {},
            "reason": (
                "python-whois is not installed (or a different "
                "'whois' package is installed)."
            ),
        }
 
    try:
        result = _call_with_timeout(
            whois.whois,
            WHOIS_TIMEOUT,
            domain,
        )
 
        data = {}
 
        for field in (
            "domain_name",
            "registrar",
            "creation_date",
            "expiration_date",
            "updated_date",
            "name_servers",
            "status",
            "emails",
        ):
            if hasattr(result, "get"):
                value = result.get(field)
            else:
                value = getattr(result, field, None)
 
            if value is None or value == [] or value == "":
                continue
 
            data[field] = _format_whois_value(value)
 
        if not data:
            return {
                "status": "UNAVAILABLE",
                "data": {},
                "reason": "The WHOIS service returned no usable fields.",
            }
 
        return {
            "status": "SUCCESS",
            "data": data,
            "reason": None,
        }
 
    except Exception as exc:
        return {
            "status": "UNAVAILABLE",
            "data": {},
            "reason": str(exc),
        }
 
 
# =====================================================================
# CHECK 6: COMMON SUBDOMAIN DISCOVERY
# =====================================================================
 
def run_subdomain_discovery(target):
    domain = _normalize_target(target)
 
    if _is_ip_address(domain):
        return {
            "status": "SKIPPED",
            "skipped": True,
            "subdomains": [],
            "reason": "Subdomain discovery requires a domain name.",
        }
 
    # Wildcard DNS detection: a random label should NOT resolve.
    wildcard_probe = _resolve_addresses(
        f"{secrets.token_hex(8)}.{domain}"
    )
 
    wildcard_ips = (
        set(wildcard_probe["addresses"])
        if wildcard_probe["status"] == "SUCCESS"
        else set()
    )
 
    candidates = [f"{label}.{domain}" for label in COMMON_SUBDOMAINS]
 
    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
        resolutions = list(pool.map(_resolve_addresses, candidates))
 
    found = []
    unavailable_count = 0
    wildcard_filtered = 0
 
    for candidate, resolution in zip(candidates, resolutions):
        if resolution["status"] == "SUCCESS":
            ips = resolution["addresses"]
 
            if wildcard_ips and set(ips) <= wildcard_ips:
                wildcard_filtered += 1
                continue
 
            found.append({
                "hostname": candidate,
                "addresses": ips,
            })
 
        elif resolution["status"] == "UNAVAILABLE":
            unavailable_count += 1
 
    if found:
        status = "SUCCESS"
        reason = None
    elif unavailable_count:
        status = "UNAVAILABLE"
        reason = "One or more DNS checks could not be completed."
    else:
        status = "NOT FOUND"
        reason = (
            "No tested common subdomains resolved. "
            "This does not prove that no subdomains exist."
        )
 
    if wildcard_ips:
        note = (
            f"Wildcard DNS detected; {wildcard_filtered} candidate(s) "
            "matching the wildcard were excluded."
        )
        reason = f"{reason} {note}" if reason else note
 
    return {
        "status": status,
        "subdomains": found,
        "tested_candidates": len(COMMON_SUBDOMAINS),
        "wildcard_dns": bool(wildcard_ips),
        "wildcard_ips": sorted(wildcard_ips),
        "reason": reason,
    }
 
 
# =====================================================================
# CHECK 7: LIMITED TCP PORT CHECK
# =====================================================================
 
def _check_port(address, port, service):
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(PORT_TIMEOUT)
 
    entry = {"port": port, "service_hint": service}
 
    try:
        code = sock.connect_ex((address, port))
 
        if code == 0:
            entry["state"] = "OPEN"
        elif code in _REFUSED_CODES:
            entry["state"] = "CLOSED"
        elif code in _TIMEOUT_CODES:
            entry["state"] = "FILTERED (no response)"
        else:
            entry["state"] = f"UNREACHABLE (errno {code})"
 
    except socket.timeout:
        entry["state"] = "FILTERED (no response)"
 
    except OSError:
        entry["state"] = "UNAVAILABLE"
 
    finally:
        sock.close()
 
    return entry
 
 
def run_port_reconnaissance(target):
    hostname = _normalize_target(target)
 
    resolution = _resolve_addresses(hostname)
 
    if not resolution["addresses"]:
        return {
            "status": "UNAVAILABLE",
            "host": hostname,
            "open_ports": [],
            "closed_or_filtered_ports": [],
            "reason": resolution["error"],
        }
 
    # Addresses are sorted IPv4-first, so a host without an IPv6 route
    # is not mis-reported. One address is used for a consistent check.
    address = resolution["addresses"][0]
 
    with ThreadPoolExecutor(max_workers=len(COMMON_PORTS)) as pool:
        entries = list(pool.map(
            lambda item: _check_port(address, item[0], item[1]),
            COMMON_PORTS.items(),
        ))
 
    open_ports = [e for e in entries if e["state"] == "OPEN"]
    other_ports = [e for e in entries if e["state"] != "OPEN"]
 
    return {
        "status": "SUCCESS",
        "host": hostname,
        "resolved_address": address,
        "ports_tested": len(COMMON_PORTS),
        "open_ports": open_ports,
        "closed_or_filtered_ports": other_ports,
        "note": (
            "A TCP connection result does not confirm a vulnerability. "
            "CLOSED = connection refused; FILTERED = no response."
        ),
        "reason": None,
    }
 
 
# =====================================================================
# CHECK 8: TLS CERTIFICATE INFORMATION
# =====================================================================
 
def _decode_der_certificate(der):
    """
    Decode a DER certificate into the same dict shape getpeercert()
    returns. An unverified handshake yields no parsed cert, so the
    DER bytes are decoded via CPython's internal helper. Returns {}
    if that is unavailable.
    """
 
    path = None
 
    try:
        pem = ssl.DER_cert_to_PEM_cert(der)
 
        with tempfile.NamedTemporaryFile(
            "w", suffix=".pem", delete=False
        ) as handle:
            handle.write(pem)
            path = handle.name
 
        return ssl._ssl._test_decode_cert(path)
 
    except Exception:
        return {}
 
    finally:
        if path:
            try:
                os.unlink(path)
            except OSError:
                pass
 
 
def _tls_connect(hostname, verify):
    if verify:
        context = ssl.create_default_context()
    else:
        context = _unverified_context()
 
    with socket.create_connection(
        (hostname, 443),
        timeout=TIMEOUT,
    ) as connection:
 
        # server_hostname is always passed (IP literals are accepted),
        # otherwise a verified handshake to an IP always fails.
        with context.wrap_socket(
            connection,
            server_hostname=hostname,
        ) as tls_socket:
 
            if verify:
                cert = tls_socket.getpeercert()
            else:
                der = tls_socket.getpeercert(binary_form=True)
                cert = _decode_der_certificate(der) if der else {}
 
            return {
                "tls_version": tls_socket.version(),
                "cipher": tls_socket.cipher(),
                "cert": cert or {},
            }
 
 
def _expiry_info(not_after):
    if not not_after:
        return None, None
 
    try:
        seconds = ssl.cert_time_to_seconds(not_after)
        days = int((seconds - time.time()) // 86400)
        return days, days < 0
    except (ValueError, TypeError):
        return None, None
 
 
def run_tls_reconnaissance(target):
    hostname = _normalize_target(target)
 
    verified = True
    verification_error = None
 
    def unavailable(reason):
        return {
            "status": "UNAVAILABLE",
            "hostname": hostname,
            "tls_version": None,
            "cipher": None,
            "certificate_verified": None,
            "verification_error": verification_error,
            "subject": {},
            "issuer": {},
            "valid_from": None,
            "valid_until": None,
            "days_until_expiry": None,
            "expired": None,
            "subject_alt_names": [],
            "reason": reason,
        }
 
    try:
        info = _tls_connect(hostname, verify=True)
 
    except ssl.SSLCertVerificationError as exc:
        # Self-signed / expired / hostname mismatch: this IS the finding.
        verified = False
        verification_error = (
            getattr(exc, "verify_message", None) or str(exc)
        )
 
        try:
            info = _tls_connect(hostname, verify=False)
        except Exception as inner:
            return unavailable(str(inner))
 
    except Exception as exc:
        return unavailable(str(exc))
 
    cert = info["cert"]
 
    subject = {
        key: value
        for group in cert.get("subject", [])
        for key, value in group
    }
 
    issuer = {
        key: value
        for group in cert.get("issuer", [])
        for key, value in group
    }
 
    days, expired = _expiry_info(cert.get("notAfter"))
 
    return {
        "status": "SUCCESS",
        "hostname": hostname,
        "tls_version": info["tls_version"],
        "cipher": info["cipher"],
        "certificate_verified": verified,
        "verification_error": verification_error,
        "subject": subject,
        "issuer": issuer,
        "valid_from": cert.get("notBefore"),
        "valid_until": cert.get("notAfter"),
        "days_until_expiry": days,
        "expired": expired,
        "subject_alt_names": [
            value
            for _, value in cert.get("subjectAltName", [])
        ],
        "reason": (
            None if cert
            else "Certificate details could not be decoded."
        ),
    }
 
 
# =====================================================================
# CHECK 9: SITEMAP DISCOVERY
# =====================================================================
 
def _maybe_gunzip(body, limit=5 * 1024 * 1024):
    if body[:2] != b"\x1f\x8b":
        return body
 
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(body)) as handle:
            return handle.read(limit)
    except (OSError, EOFError):
        return body
 
 
def _parse_xml_safely(body):
    """Parse untrusted XML. Uses defusedxml when installed."""
 
    if DEFUSED_AVAILABLE:
        return SafeElementTree.fromstring(body)
 
    upper = body.upper()
 
    if b"<!DOCTYPE" in upper or b"<!ENTITY" in upper:
        raise ValueError(
            "XML contains a DOCTYPE/ENTITY declaration; refused "
            "(install defusedxml to parse such files safely)."
        )
 
    return ElementTree.fromstring(body)
 
 
def _local_name(tag):
    return tag.rsplit("}", 1)[-1]
 
 
def _extract_locs(root):
    return [
        element.text.strip()
        for element in root.iter()
        if _local_name(element.tag) == "loc" and element.text
    ]
 
 
def run_sitemap_discovery(target, web=None):
    if web is None:
        web = _request_web_target(target)
 
    if web["status"] != "SUCCESS":
        return {
            "status": "UNAVAILABLE",
            "url": None,
            "locations": [],
            "reason": web["error"],
        }
 
    baseline = _ensure_baseline(web)
 
    sitemap_url = urljoin(web["url"], "/sitemap.xml")
    response = _http_request(sitemap_url, max_bytes=MAX_SITEMAP_BYTES)
 
    state, reason = _classify_path(response, baseline)
 
    if state != "FOUND":
        return {
            "status": "NOT FOUND" if state == "NOT FOUND" else "UNAVAILABLE",
            "url": sitemap_url,
            "locations": [],
            "reason": reason,
        }
 
    truncated = len(response["body"]) >= MAX_SITEMAP_BYTES
 
    try:
        root = _parse_xml_safely(_maybe_gunzip(response["body"]))
    except (ElementTree.ParseError, ValueError) as exc:
        note = " (response was truncated)" if truncated else ""
 
        return {
            "status": "UNAVAILABLE",
            "url": sitemap_url,
            "locations": [],
            "reason": f"Response was not valid sitemap XML{note}: {exc}",
        }
 
    locations = []
    child_sitemaps = []
 
    if _local_name(root.tag) == "sitemapindex":
        child_sitemaps = _extract_locs(root)
        base_host = _strip_www(urlparse(sitemap_url).hostname)
 
        # Follow a few child sitemaps, same host only (stay in scope).
        for child_url in child_sitemaps[:MAX_CHILD_SITEMAPS]:
            if _strip_www(urlparse(child_url).hostname) != base_host:
                continue
 
            child = _http_request(child_url, max_bytes=MAX_SITEMAP_BYTES)
 
            if child["status"] != "SUCCESS" or not (
                200 <= child["status_code"] < 300
            ):
                continue
 
            try:
                child_root = _parse_xml_safely(
                    _maybe_gunzip(child["body"])
                )
            except (ElementTree.ParseError, ValueError):
                continue
 
            locations.extend(_extract_locs(child_root))
    else:
        locations = _extract_locs(root)
 
    found = bool(locations or child_sitemaps)
 
    return {
        "status": "FOUND" if found else "NOT FOUND",
        "url": sitemap_url,
        "sitemap_index": bool(child_sitemaps),
        "child_sitemaps": child_sitemaps[:20],
        "locations": locations[:100],
        "reason": (
            None if found
            else "No loc entries were found."
        ),
    }
 
 
# =====================================================================
# CHECK 10: COMMON WEB PATH DISCOVERY
# =====================================================================
 
def run_web_path_discovery(target, web=None):
    if web is None:
        web = _request_web_target(target)
 
    if web["status"] != "SUCCESS":
        return {
            "status": "UNAVAILABLE",
            "results": [],
            "reason": web["error"],
        }
 
    baseline = _ensure_baseline(web)
    base_url = web["url"]
 
    # Small, limited list. No destructive or state-changing paths.
    paths = [
        "/robots.txt",
        "/sitemap.xml",
        "/favicon.ico",
        "/.well-known/security.txt",
        "/security.txt",
        "/humans.txt",
    ]
 
    def probe(path):
        response = _http_request(urljoin(base_url, path))
        status, reason = _classify_path(response, baseline)
 
        return {
            "path": path,
            "status": status,
            "http_status": response["status_code"],
            "reason": reason,
        }
 
    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
        results = list(pool.map(probe, paths))
 
    return {
        "status": "SUCCESS",
        "base_url": base_url,
        "soft_404_detected": bool(
            baseline and 200 <= baseline["status_code"] < 300
        ),
        "results": results,
        "reason": None,
    }
 
 
# =====================================================================
# CHECK 11: HTML LINK DISCOVERY
# =====================================================================
 
class _LinkParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links = []
 
    def handle_starttag(self, tag, attrs):
        if tag in ("a", "area", "link"):
            for key, value in attrs:
                if key == "href" and value:
                    self.links.append(value.strip())
 
 
def _decode_body(body, headers):
    content_type = _header(headers, "Content-Type") or ""
    match = re.search(r"charset=([\w-]+)", content_type, re.IGNORECASE)
    charset = match.group(1) if match else "utf-8"
 
    try:
        return body.decode(charset, errors="replace")
    except LookupError:
        return body.decode("utf-8", errors="replace")
 
 
def run_link_discovery(target, web=None):
    if web is None:
        web = _request_web_target(target)
 
    if web["status"] != "SUCCESS":
        return {
            "status": "UNAVAILABLE",
            "links": [],
            "reason": web["error"],
        }
 
    if not _is_html(web["headers"]):
        return {
            "status": "UNAVAILABLE",
            "links": [],
            "reason": "The response does not identify itself as HTML.",
        }
 
    html = _decode_body(web["body"], web["headers"])
 
    parser = _LinkParser()
 
    try:
        parser.feed(html)
        parser.close()
    except Exception:
        # Keep whatever was parsed before the malformed markup.
        pass
 
    links = set()
 
    for link in parser.links:
        absolute = urljoin(web["url"], link)
 
        try:
            scheme = urlparse(absolute).scheme
        except ValueError:
            continue
 
        if scheme in ("http", "https"):
            links.add(absolute)
 
    links = sorted(links)
 
    return {
        "status": "SUCCESS" if links else "NOT FOUND",
        "base_url": web["url"],
        "links": links[:100],
        "total_links_found": len(links),
        "reason": None if links else "No HTTP(S) href links were found.",
        "note": "This is basic HTML link extraction, not a full crawler.",
    }
 
 
# =====================================================================
# CHECK 12: HTTP METHODS
# =====================================================================
 
def run_http_method_check(target, web=None):
    if web is None:
        web = _request_web_target(target)
 
    if web["status"] != "SUCCESS":
        return {
            "status": "UNAVAILABLE",
            "url": None,
            "methods": {},
            "reason": web["error"],
        }
 
    url = web["url"]
 
    # OPTIONS is read-only. HEAD is used to inspect response metadata.
    methods = {}
 
    for method in ("HEAD", "OPTIONS"):
        result = _http_request(url, method=method)
 
        if result["status"] == "SUCCESS":
            methods[method] = {
                "status": "RESPONSE RECEIVED",
                "http_status": result["status_code"],
                "allow_header": _header(result["headers"], "Allow"),
            }
        else:
            methods[method] = {
                "status": "UNAVAILABLE",
                "http_status": None,
                "reason": result["error"],
            }
 
    return {
        "status": "SUCCESS",
        "url": url,
        "methods": methods,
        "note": (
            "A response to OPTIONS does not prove that every listed "
            "method is enabled or exploitable."
        ),
        "reason": None,
    }
 
 
# =====================================================================
# CHECK 13: DNS SECURITY / EMAIL CONFIGURATION INDICATORS
# =====================================================================
 
def _txt_indicator(lookup, prefix):
    """Find TXT records beginning with `prefix`, keeping the reason."""
 
    records = [
        cleaned
        for cleaned in (_clean_txt(r) for r in lookup["records"])
        if cleaned.lower().startswith(prefix)
    ]
 
    if records:
        status = "FOUND"
    elif lookup["status"] in ("SUCCESS", "NOT FOUND"):
        status = "NOT FOUND"
    else:
        status = "UNAVAILABLE"
 
    return {
        "status": status,
        "records": records,
        "reason": None if records else lookup["reason"],
    }
 
 
def run_dns_security_checks(target):
    domain = _normalize_target(target)
 
    if _is_ip_address(domain):
        return {
            "status": "SKIPPED",
            "skipped": True,
            "domain": domain,
            "checks": {},
            "reason": "DNS security checks require a domain name.",
        }
 
    if not DNS_AVAILABLE:
        return {
            "status": "UNAVAILABLE",
            "domain": domain,
            "checks": {},
            "reason": "dnspython is not installed.",
        }
 
    checks = {}
 
    for record_type in ("MX", "TXT", "CAA"):
        checks[record_type] = _dns_lookup(
            domain,
            record_type,
        )
 
    checks["SPF"] = _txt_indicator(checks["TXT"], "v=spf1")
 
    checks["DMARC"] = _txt_indicator(
        _dns_lookup(f"_dmarc.{domain}", "TXT"),
        "v=dmarc1",
    )
 
    return {
        "status": "SUCCESS",
        "domain": domain,
        "checks": checks,
        "note": (
            "Missing DNS indicators alone do not establish a vulnerability."
        ),
        "reason": None,
    }
 
 
# =====================================================================
# CHECK 14: RECONNAISSANCE SUMMARY
# =====================================================================
 
def build_recon_summary(results):
    summary = {
        "target": results.get("target"),
        "generated_at_utc": datetime.now(
            timezone.utc
        ).isoformat(),
        "resolved_ips": [],
        "http_status": None,
        "open_ports": [],
        "subdomains_found": 0,
        "security_headers_missing": [],
        "tls_certificate_verified": None,
        "tls_verification_error": None,
        "errors": [],
        "notes": [],
        "limitations": [
            "Reconnaissance results are observations, not confirmed vulnerabilities.",
            "DNS, HTTP, and network results may vary with time and network policy.",
            "Port checks cover only the configured common TCP ports.",
            "Subdomain checks use a limited candidate list.",
        ],
    }
 
    basic = results.get("basic", {})
    web = results.get("web", {})
    ports = results.get("ports", {})
    subdomains = results.get("subdomains", {})
    technology = results.get("technology", {})
    tls = results.get("tls", {})
 
    summary["resolved_ips"] = basic.get("resolved_ips", [])
    summary["http_status"] = web.get("status_code")
    summary["open_ports"] = ports.get("open_ports", [])
 
    summary["subdomains_found"] = len(
        subdomains.get("subdomains", [])
    )
 
    summary["security_headers_missing"] = technology.get(
        "security_headers_missing",
        [],
    )
 
    summary["tls_certificate_verified"] = tls.get("certificate_verified")
    summary["tls_verification_error"] = tls.get("verification_error")
 
    for key, value in results.items():
        if not isinstance(value, dict) or key == "summary":
            continue
 
        state = value.get("status") or value.get("resolution_status")
 
        reason = (
            value.get("error")
            or value.get("reason")
            or value.get("resolution_error")
        )
 
        if value.get("skipped"):
            if reason:
                summary["notes"].append({
                    "section": key,
                    "reason": str(reason),
                })
 
        elif value.get("error") or state == "UNAVAILABLE":
            summary["errors"].append({
                "section": key,
                "reason": str(reason or "Check unavailable."),
            })
 
        elif reason and state == "NOT FOUND":
            summary["notes"].append({
                "section": key,
                "reason": str(reason),
            })
 
    return summary
 
 
# =====================================================================
# COMPLETE RECONNAISSANCE RUNNER
# =====================================================================
 
def _safe_run(name, func):
    """A crash in one check must not kill the whole run."""
 
    try:
        return func()
    except Exception as exc:
        return {
            "status": "UNAVAILABLE",
            "error": f"{name} check failed: {type(exc).__name__}: {exc}",
        }
 
 
def run_full_reconnaissance(target):
    """
    Run all 14 reconnaissance checks and return one structured dictionary.
 
    - Invalid targets return a result with an "error" instead of raising.
    - The main web page is fetched once and shared across web checks.
    - Independent checks run concurrently.
    - Existing functions are retained so main.py can be updated separately.
    """
 
    try:
        _normalize_target(target)
    except ValueError as exc:
        return {
            "module": MODULE_NAME,
            "target": target,
            "error": str(exc),
        }
 
    web = _request_web_target(target)
 
    # Compute the soft-404 baseline once, before threads start.
    _ensure_baseline(web)
 
    checks = [
        ("basic", lambda: run_reconnaissance(target)),
        ("web", lambda: run_web_reconnaissance(target, web)),
        ("dns", lambda: run_dns_enumeration(target)),
        ("technology", lambda: run_technology_fingerprinting(target, web)),
        ("whois", lambda: run_whois_lookup(target)),
        ("subdomains", lambda: run_subdomain_discovery(target)),
        ("ports", lambda: run_port_reconnaissance(target)),
        ("tls", lambda: run_tls_reconnaissance(target)),
        ("sitemap", lambda: run_sitemap_discovery(target, web)),
        ("web_paths", lambda: run_web_path_discovery(target, web)),
        ("links", lambda: run_link_discovery(target, web)),
        ("http_methods", lambda: run_http_method_check(target, web)),
        ("dns_security", lambda: run_dns_security_checks(target)),
    ]
 
    results = {
        "module": MODULE_NAME,
        "target": target,
        "generated_at_utc": datetime.now(
            timezone.utc
        ).isoformat(),
    }
 
    with ThreadPoolExecutor(max_workers=6) as pool:
        futures = [
            (name, pool.submit(_safe_run, name, func))
            for name, func in checks
        ]
 
        for name, future in futures:
            results[name] = future.result()
 
    # Check 14
    results["summary"] = build_recon_summary(results)
 
    terminal_sections = [
        ("1. BASIC RECONNAISSANCE", results["basic"]),
        ("2. WEB RECONNAISSANCE", results["web"]),
        ("3. DNS ENUMERATION", results["dns"]),
        ("4. TECHNOLOGY FINGERPRINTING", results["technology"]),
        ("5. WHOIS LOOKUP", results["whois"]),
        ("6. SUBDOMAIN DISCOVERY", results["subdomains"]),
        ("7. TCP PORT RECONNAISSANCE", results["ports"]),
        ("8. TLS CERTIFICATE", results["tls"]),
        ("9. SITEMAP DISCOVERY", results["sitemap"]),
        ("10. WEB PATH DISCOVERY", results["web_paths"]),
        ("11. HTML LINK DISCOVERY", results["links"]),
        ("12. HTTP METHOD CHECK", results["http_methods"]),
        ("13. DNS SECURITY CHECKS", results["dns_security"]),
        ("14. SUMMARY", results["summary"]),
    ]
 
    _print_recon_box(terminal_sections)
 
    return results
 