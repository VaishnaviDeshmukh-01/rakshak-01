"""Passive website security scanner with strict SSRF and DNS-rebinding defenses."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import ipaddress
import re
import socket
import ssl
import time
from typing import Any
from urllib.parse import urljoin, urlparse

import httpcore
from httpcore._backends.anyio import AnyIOBackend
import httpx

ALLOWED_PORTS = {80, 443}
MAX_REDIRECTS = 4
MAX_HTML_BYTES = 262_144
CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
BENCHMARK_NETWORK = ipaddress.ip_network("198.18.0.0/15")
CLOUD_METADATA_HOSTS = {
    "metadata.google.internal",
    "metadata.goog",
    "metadata.azure.internal",
    "169.254.169.254",
    "fd00:ec2::254",
}
BLOCKED_HOST_SUFFIXES = (
    ".localhost",
    ".local",
    ".internal",
    ".localdomain",
    ".home.arpa",
    ".lan",
)

SECURITY_HEADERS_SPEC = [
    ("strict-transport-security", "HSTS (Strict-Transport-Security)", "medium", 14, "Add `Strict-Transport-Security: max-age=31536000; includeSubDomains` over HTTPS so browsers refuse insecure HTTP downgrades."),
    ("content-security-policy", "Content-Security-Policy (CSP)", "medium", 14, "Define a restrictive `Content-Security-Policy` to mitigate XSS and unauthorized script/frame injection."),
    ("x-content-type-options", "X-Content-Type-Options", "low", 8, "Set `X-Content-Type-Options: nosniff` to prevent MIME-type sniffing."),
    ("x-frame-options", "Clickjacking Protection (X-Frame-Options / frame-ancestors)", "medium", 10, "Set `X-Frame-Options: DENY` (or `SAMEORIGIN`) and/or CSP `frame-ancestors` to prevent clickjacking."),
    ("referrer-policy", "Referrer-Policy", "low", 7, "Set `Referrer-Policy: strict-origin-when-cross-origin` or stricter to avoid leaking full URLs to third parties."),
    ("permissions-policy", "Permissions-Policy", "low", 6, "Set `Permissions-Policy` to disable unused browser capabilities (camera, microphone, geolocation)."),
]


class SSRFBlockedError(ValueError):
    """Raised when a target URL or resolved IP violates SSRF safety rules."""


def is_public_ip(ip_str: str) -> bool:
    """Return True only if ip_str is a globally routable, non-internal IP address."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or not ip.is_global
    ):
        return False
    if isinstance(ip, ipaddress.IPv4Address):
        if ip in CGNAT_NETWORK or ip in BENCHMARK_NETWORK:
            return False
    return True


def validate_target_url(raw_url: str) -> tuple[str, str, int]:
    """Validate and normalize a URL before DNS resolution. Returns (normalized_url, host, port)."""
    raw = raw_url.strip()
    if not raw or len(raw) > 2048:
        raise ValueError("Enter a valid HTTP or HTTPS URL (up to 2048 characters).")
    if any(ch.isspace() for ch in raw):
        raise ValueError("URL must not contain whitespace.")
    candidate = raw if re.match(r"^[a-z][a-z0-9+.-]*://", raw, re.IGNORECASE) else f"https://{raw}"
    try:
        parsed = urlparse(candidate)
    except ValueError as exc:
        raise ValueError("URL could not be parsed.") from exc

    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise SSRFBlockedError("Only http:// and https:// website URLs are permitted.")
    if parsed.username or parsed.password:
        raise SSRFBlockedError("URLs containing embedded credentials are not allowed.")

    host = (parsed.hostname or "").lower().rstrip(".")
    if not host or "." not in host:
        raise SSRFBlockedError("Enter a valid public domain name (localhost and bare hostnames are blocked).")
    if host in {"localhost", *CLOUD_METADATA_HOSTS} or any(host.endswith(suffix) for suffix in BLOCKED_HOST_SUFFIXES):
        raise SSRFBlockedError("Scanning localhost, internal domains, or cloud metadata hosts is blocked.")

    try:
        ipaddress.ip_address(host)
        if not is_public_ip(host):
            raise SSRFBlockedError("Scanning private, loopback, link-local, or reserved IP addresses is blocked.")
    except ValueError:
        pass

    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Invalid port number in URL.") from exc
    effective_port = port if port is not None else (443 if scheme == "https" else 80)
    if effective_port not in ALLOWED_PORTS:
        raise SSRFBlockedError("Only standard web ports (80 and 443) are allowed.")

    path = parsed.path or "/"
    normalized = f"{scheme}://{host}" + (f":{port}" if port else "") + path + (f"?{parsed.query}" if parsed.query else "")
    return normalized, host, effective_port


def resolve_and_validate_host(host: str, port: int) -> list[str]:
    """Resolve host DNS records and verify every returned IP is publicly routable."""
    try:
        records = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError(f"Could not resolve domain '{host}'.") from exc

    ips: list[str] = []
    for record in records:
        sockaddr = record[4]
        ip_str = sockaddr[0].split("%")[0]
        if not is_public_ip(ip_str):
            raise SSRFBlockedError(f"Target host '{host}' resolved to a restricted or non-public IP address.")
        if ip_str not in ips:
            ips.append(ip_str)
    if not ips:
        raise ValueError(f"No valid IP addresses found for '{host}'.")
    return ips


class SSRFSafeNetworkBackend(AnyIOBackend):
    """AnyIO network backend that validates DNS right before TCP connect and pins the public IP."""

    def __init__(self) -> None:
        super().__init__()
        self.resolved_ips: dict[str, str] = {}

    async def connect_tcp(self, host: str, port: int, timeout: float | None = None, local_address: str | None = None, socket_options=None):
        if port not in ALLOWED_PORTS:
            raise SSRFBlockedError("Only standard web ports (80 and 443) are allowed.")
        ips = await asyncio.to_thread(resolve_and_validate_host, host, port)
        chosen_ip = ips[0]
        self.resolved_ips[host] = chosen_ip
        return await super().connect_tcp(
            chosen_ip,
            port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )


def _build_pinned_transport(network_backend: SSRFSafeNetworkBackend) -> httpx.AsyncHTTPTransport:
    transport = httpx.AsyncHTTPTransport(verify=True, http1=True, http2=False, retries=0)
    # Replace httpcore pool's network backend with our SSRF-validating pinned backend.
    pool = transport._pool
    pool._network_backend = network_backend
    return transport


def _inspect_tls_sync(ip_addr: str, host: str, port: int = 443) -> dict[str, Any]:
    """Perform a passive TLS handshake to inspect certificate and protocol version."""
    context = ssl.create_default_context()
    info: dict[str, Any] = {
        "tls_checked": True,
        "tls_valid": False,
        "tls_version": None,
        "cipher": None,
        "cert_subject": None,
        "cert_issuer": None,
        "cert_expires_at": None,
        "cert_days_remaining": None,
        "tls_error": None,
    }
    try:
        with socket.create_connection((ip_addr, port), timeout=5.0) as raw_sock:
            with context.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                info["tls_valid"] = True
                info["tls_version"] = tls_sock.version()
                cipher = tls_sock.cipher()
                info["cipher"] = f"{cipher[0]} ({cipher[2]}-bit)" if cipher else None
                cert = tls_sock.getpeercert() or {}
                subject = dict(item[0] for item in cert.get("subject", []) if item)
                issuer = dict(item[0] for item in cert.get("issuer", []) if item)
                info["cert_subject"] = subject.get("commonName")
                info["cert_issuer"] = issuer.get("organizationName") or issuer.get("commonName")
                not_after = cert.get("notAfter")
                if not_after:
                    expires_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    info["cert_expires_at"] = expires_dt.isoformat()
                    info["cert_days_remaining"] = (expires_dt - datetime.now(timezone.utc)).days
    except ssl.SSLCertVerificationError as exc:
        info["tls_error"] = f"Certificate verification failed: {exc.verify_message}"
    except (ssl.SSLError, OSError, TimeoutError, ValueError) as exc:
        info["tls_error"] = f"TLS handshake could not complete: {type(exc).__name__}"
    return info


def _analyze_security_headers(headers: httpx.Headers, final_scheme: str) -> tuple[list[dict], list[str], list[str], list[str]]:
    findings: list[dict] = []
    present: list[str] = []
    missing: list[str] = []
    remediations: list[str] = []

    def add(code: str, title: str, explanation: str, severity: str, points: int, evidence: str = "", remediation: str = ""):
        findings.append({
            "code": code,
            "title": title,
            "explanation": explanation,
            "severity": severity,
            "points": points,
            **({"evidence": evidence[:160]} if evidence else {}),
        })
        if remediation:
            remediations.append(remediation)

    csp = headers.get("content-security-policy", "")
    xfo = headers.get("x-frame-options", "")
    has_frame_ancestors = "frame-ancestors" in csp.lower()

    for header_name, label, severity, points, remediation in SECURITY_HEADERS_SPEC:
        if header_name == "strict-transport-security" and final_scheme != "https":
            missing.append(header_name)
            continue
        if header_name == "x-frame-options" and not xfo and has_frame_ancestors:
            present.append("csp:frame-ancestors")
            continue
        val = headers.get(header_name)
        if not val:
            missing.append(header_name)
            add(f"missing-{header_name}", f"Missing {label} header", f"The server response did not include `{header_name}`, reducing browser-level defense in depth.", severity, points, f"Header absent: {header_name}", remediation)
        else:
            present.append(header_name)

    if final_scheme == "https" and "strict-transport-security" in present:
        hsts = headers.get("strict-transport-security", "").lower()
        max_age_match = re.search(r"max-age\s*=\s*(\d+)", hsts)
        if not max_age_match or int(max_age_match.group(1)) < 15552000:
            add("weak-hsts", "Short HSTS max-age policy", "HSTS is present, but `max-age` is below 6 months (15552000 seconds).", "low", 5, hsts[:120], "Increase `Strict-Transport-Security` `max-age` to at least 31536000 seconds.")

    if csp:
        lower_csp = csp.lower()
        if "'unsafe-inline'" in lower_csp or "'unsafe-eval'" in lower_csp:
            add("weak-csp-unsafe", "Permissive Content-Security-Policy directives", "CSP allows `'unsafe-inline'` or `'unsafe-eval'`, which weakens protection against script injection.", "medium", 10, "CSP contains unsafe-inline/unsafe-eval", "Replace `'unsafe-inline'` and `'unsafe-eval'` in CSP with cryptographic nonces or hashes.")

    xcto = headers.get("x-content-type-options", "").strip().lower()
    if xcto and xcto != "nosniff":
        add("invalid-xcto", "Unexpected X-Content-Type-Options value", "Expected `nosniff` to stop browsers from guessing content types.", "low", 5, xcto[:60], "Set `X-Content-Type-Options: nosniff`.")

    server_hdr = headers.get("server", "")
    powered_by = headers.get("x-powered-by", "")
    if server_hdr and re.search(r"\d+\.\d+", server_hdr):
        add("server-version-disclosure", "Server version disclosed in headers", "Exposing exact software version numbers helps attackers identify known version-specific weaknesses.", "low", 4, f"Server: {server_hdr[:80]}", "Configure the web server to omit exact version numbers from the `Server` header.")
    if powered_by:
        add("x-powered-by-disclosure", "Technology stack disclosed via X-Powered-By", "`X-Powered-By` reveals framework details unnecessary for clients.", "low", 4, f"X-Powered-By: {powered_by[:80]}", "Remove the `X-Powered-By` response header in production.")

    acao = headers.get("access-control-allow-origin", "").strip()
    acac = headers.get("access-control-allow-credentials", "").strip().lower()
    if acao == "*" and acac == "true":
        add("insecure-cors", "Overly permissive CORS configuration", "Combining wildcard `Access-Control-Allow-Origin: *` with `Access-Control-Allow-Credentials: true` is an unsafe CORS pattern.", "high", 20, "ACAO: * with ACAC: true", "Restrict `Access-Control-Allow-Origin` to explicit trusted origins when credentials are enabled.")

    for cookie_line in headers.get_list("set-cookie"):
        cookie_name = cookie_line.split("=", 1)[0].strip()[:40] or "cookie"
        flags = cookie_line.lower()
        missing_flags = []
        if final_scheme == "https" and "secure" not in flags:
            missing_flags.append("Secure")
        if "httponly" not in flags:
            missing_flags.append("HttpOnly")
        if "samesite=" not in flags:
            missing_flags.append("SameSite")
        if missing_flags:
            add(f"cookie-flags-{cookie_name.lower()}", f"Cookie `{cookie_name}` missing protective flags", f"Cookie attributes are missing {', '.join(missing_flags)}, increasing exposure to interception or CSRF.", "medium", 8, f"{cookie_name}: missing {', '.join(missing_flags)}", "Set `Secure`, `HttpOnly`, and `SameSite=Lax` (or `Strict`) on session cookies.")
            break

    return findings, present, missing, remediations


async def scan_website(raw_url: str) -> dict[str, Any]:
    """Perform a passive, SSRF-protected website availability, TLS, and HTTP security header scan."""
    current_url, initial_host, initial_port = validate_target_url(raw_url)
    network_backend = SSRFSafeNetworkBackend()
    transport = _build_pinned_transport(network_backend)

    redirect_chain: list[dict[str, Any]] = []
    validated_ips_by_host: dict[str, str] = {}
    started = time.perf_counter()
    final_response: httpx.Response | None = None
    security_txt_present = False

    try:
        async with httpx.AsyncClient(
            transport=transport,
            follow_redirects=False,
            timeout=httpx.Timeout(connect=5.0, read=6.0, write=5.0, pool=5.0),
            headers={"User-Agent": "Rakshak-Passive-Security-Scanner/1.0"},
        ) as client:
            for hop in range(MAX_REDIRECTS + 1):
                validated_url, hop_host, hop_port = validate_target_url(current_url)
                # Ensure DNS validates cleanly before connecting even on first hop.
                hop_ips = await asyncio.to_thread(resolve_and_validate_host, hop_host, hop_port)
                validated_ips_by_host[hop_host] = hop_ips[0]
                async with client.stream("GET", validated_url) as resp:
                    if resp.status_code in {301, 302, 303, 307, 308} and resp.headers.get("location"):
                        if hop >= MAX_REDIRECTS:
                            raise ValueError("Too many redirects (exceeded 4 hops).")
                        next_raw = urljoin(validated_url, resp.headers["location"])
                        next_validated, next_host, _ = validate_target_url(next_raw)
                        redirect_chain.append({
                            "from_scheme": urlparse(validated_url).scheme,
                            "from_host": hop_host,
                            "status": resp.status_code,
                            "to_scheme": urlparse(next_validated).scheme,
                            "to_host": next_host,
                        })
                        current_url = next_validated
                        continue

                    chunks: list[bytes] = []
                    total_bytes = 0
                    async for chunk in resp.aiter_bytes():
                        remaining = MAX_HTML_BYTES - total_bytes
                        if remaining <= 0:
                            break
                        chunks.append(chunk[:remaining])
                        total_bytes += min(len(chunk), remaining)
                    body_bytes = b"".join(chunks)
                    final_response = httpx.Response(
                        status_code=resp.status_code,
                        headers=resp.headers,
                        content=body_bytes,
                        request=resp.request,
                    )
                    break

            if final_response is not None:
                final_parsed = urlparse(str(final_response.request.url))
                sec_txt_url = f"{final_parsed.scheme}://{final_parsed.hostname}/.well-known/security.txt"
                try:
                    sec_resp = await client.head(sec_txt_url)
                    security_txt_present = sec_resp.status_code == 200
                except httpx.HTTPError:
                    security_txt_present = False
    except SSRFBlockedError:
        raise
    except httpx.TimeoutException as exc:
        raise ValueError("Target website timed out before completing the response.") from exc
    except httpx.HTTPError as exc:
        raise ValueError(f"Could not connect cleanly to the target website ({type(exc).__name__}).") from exc

    latency_ms = round((time.perf_counter() - started) * 1000)
    if final_response is None:
        raise ValueError("Website did not return a final HTTP response.")

    final_parsed = urlparse(str(final_response.request.url))
    final_scheme = final_parsed.scheme.lower()
    final_host = (final_parsed.hostname or initial_host).lower()
    findings: list[dict] = []
    remediations: list[str] = []

    if final_scheme != "https":
        findings.append({
            "code": "no-https-final",
            "title": "Website served over unencrypted HTTP",
            "explanation": "The final response was served over HTTP instead of HTTPS, leaving traffic exposed to interception or tampering.",
            "severity": "high",
            "points": 32,
            "evidence": f"Final scheme: {final_scheme}://{final_host}",
        })
        remediations.append("Enable TLS (HTTPS) with a trusted certificate and redirect all HTTP requests to HTTPS.")

    tls_info: dict[str, Any] = {"tls_checked": False, "tls_valid": None, "tls_version": None, "cipher": None, "cert_subject": None, "cert_issuer": None, "cert_expires_at": None, "cert_days_remaining": None, "tls_error": None}
    if final_scheme == "https":
        pinned_ip = network_backend.resolved_ips.get(final_host) or validated_ips_by_host.get(final_host)
        if pinned_ip:
            tls_info = await asyncio.to_thread(_inspect_tls_sync, pinned_ip, final_host, 443)
            if not tls_info["tls_valid"]:
                findings.append({
                    "code": "tls-invalid-cert",
                    "title": "TLS certificate verification failed",
                    "explanation": tls_info.get("tls_error") or "The server TLS certificate could not be verified.",
                    "severity": "critical",
                    "points": 35,
                    "evidence": str(tls_info.get("tls_error") or "Invalid TLS certificate")[:160],
                })
                remediations.append("Install a valid, trusted TLS certificate matching the domain name and full intermediate chain.")
            else:
                if tls_info.get("tls_version") in {"TLSv1", "TLSv1.1", "SSLv3"}:
                    findings.append({
                        "code": "legacy-tls-version",
                        "title": f"Deprecated TLS protocol ({tls_info['tls_version']})",
                        "explanation": "Older TLS protocols have known cryptographic weaknesses and are deprecated.",
                        "severity": "high",
                        "points": 24,
                        "evidence": str(tls_info["tls_version"]),
                    })
                    remediations.append("Disable TLS 1.0/1.1 and enforce TLS 1.2 or TLS 1.3.")
                days = tls_info.get("cert_days_remaining")
                if isinstance(days, int) and days < 14:
                    findings.append({
                        "code": "tls-expiring-soon",
                        "title": "TLS certificate expires soon",
                        "explanation": f"The TLS certificate expires in {days} day(s), risking outages or browser security warnings.",
                        "severity": "medium",
                        "points": 14,
                        "evidence": f"{days} days remaining",
                    })
                    remediations.append("Renew the TLS certificate before expiration and automate renewal.")

    header_findings, present_headers, missing_headers, header_remediations = _analyze_security_headers(final_response.headers, final_scheme)
    findings.extend(header_findings)
    remediations.extend(header_remediations)

    content_type = final_response.headers.get("content-type", "").lower()
    if final_scheme == "https" and "text/html" in content_type:
        body_text = final_response.text[:MAX_HTML_BYTES]
        if re.search(r"""(?:src|action)\s*=\s*["']http://""", body_text, re.IGNORECASE):
            findings.append({
                "code": "mixed-content-reference",
                "title": "Potential mixed HTTP resource or form target",
                "explanation": "The HTTPS HTML response references an `http://` script, frame, or form action.",
                "severity": "medium",
                "points": 14,
                "evidence": "http:// resource reference inside HTTPS HTML",
            })
            remediations.append("Update all embedded scripts, frames, and form targets to use `https://`.")

    if final_response.status_code >= 500:
        findings.append({
            "code": "server-error-status",
            "title": f"Website returned HTTP {final_response.status_code}",
            "explanation": "The server responded with a 5xx error during the passive check.",
            "severity": "low",
            "points": 6,
            "evidence": f"HTTP {final_response.status_code}",
        })

    unique_findings = list({f["code"]: f for f in findings}.values())
    score = min(100, 5 + sum(item["points"] for item in unique_findings))
    tier = "Critical" if score >= 85 else "High" if score >= 65 else "Medium" if score >= 30 else "Low"
    level = "Dangerous" if score >= 65 else "Suspicious" if score >= 30 else "Safe"

    if not remediations:
        remediations = [
            "Maintain automated TLS certificate renewal and keep security headers up to date.",
            "Run periodic authorized vulnerability assessments before major releases.",
        ]

    unique_remediations = list(dict.fromkeys(remediations))
    limitations = (
        "Passive HTTP and TLS configuration check only. Rakshak inspects headers, redirects, and certificate metadata "
        "on standard web ports (80/443); it is not a penetration test and does not probe for authentication, business logic, or injection flaws."
    )

    return {
        "risk_score": score,
        "risk_tier": tier,
        "risk_level": level,
        "category": f"Website security check · {final_host}",
        "target_summary": f"{final_scheme}://{final_host}",
        "hostname": final_host,
        "final_scheme": final_scheme,
        "http_status": final_response.status_code,
        "available": final_response.status_code < 500,
        "https_enabled": final_scheme == "https",
        "latency_ms": latency_ms,
        "redirect_count": len(redirect_chain),
        "redirect_chain": redirect_chain,
        "security_txt_present": security_txt_present,
        "tls": tls_info,
        "headers_present": present_headers,
        "headers_missing": missing_headers,
        "findings": unique_findings,
        "explanation": (
            f"Passive scan of {final_host} returned HTTP {final_response.status_code} in {latency_ms} ms "
            f"with {len(unique_findings)} configuration finding(s)."
        ),
        "recommended_next_steps": unique_remediations,
        "limitations": limitations,
        "analysis_mode": "Backend passive HTTP/TLS security check · SSRF protected",
        "safe_metadata": {
            "final_scheme": final_scheme,
            "final_host": final_host,
            "http_status": final_response.status_code,
            "latency_ms": latency_ms,
            "redirect_count": len(redirect_chain),
            "https_enabled": final_scheme == "https",
            "tls_version": tls_info.get("tls_version"),
            "tls_valid": tls_info.get("tls_valid"),
            "cert_issuer": tls_info.get("cert_issuer"),
            "cert_expires_at": tls_info.get("cert_expires_at"),
            "cert_days_remaining": tls_info.get("cert_days_remaining"),
            "security_txt_present": security_txt_present,
            "headers_present": present_headers,
            "headers_missing": missing_headers,
        },
        "checked_at": datetime.now(timezone.utc).isoformat(),
    }
