"""
Plugin: ssl_check
Inspects the target's TLS certificate (issuer, expiry, days remaining) and
enumerates which TLS protocol versions the server accepts (1.0 through 1.3),
flagging deprecated versions (TLS 1.0 / 1.1) as findings.
Read-only, uses Python's stdlib ssl module.
"""

import ssl
import socket
import datetime

# TLS versions worth probing, oldest to newest. Availability of the older
# ones depends on the OpenSSL build Python was compiled against — if a
# version isn't supported locally we report that rather than failing.
_TLS_VERSIONS = [
    ("TLS 1.0", "TLSv1"),
    ("TLS 1.1", "TLSv1_1"),
    ("TLS 1.2", "TLSv1_2"),
    ("TLS 1.3", "TLSv1_3"),
]
_DEPRECATED = {"TLS 1.0", "TLS 1.1"}


def _check_tls_version(target: str, port: int, version_attr: str) -> str:
    """Returns 'supported', 'not supported', or 'unavailable locally'."""
    version = getattr(ssl.TLSVersion, version_attr, None)
    if version is None:
        return "unavailable locally"

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.minimum_version = version
        ctx.maximum_version = version
    except (ValueError, OSError):
        return "unavailable locally"

    try:
        with socket.create_connection((target, port), timeout=4) as sock:
            with ctx.wrap_socket(sock, server_hostname=target):
                return "supported"
    except ssl.SSLError:
        return "not supported"
    except Exception:
        return "not supported"


def _enumerate_tls_versions(target: str, port: int = 443) -> dict:
    results = {}
    deprecated_found = []
    for label, attr in _TLS_VERSIONS:
        status = _check_tls_version(target, port, attr)
        results[label] = status
        if status == "supported" and label in _DEPRECATED:
            deprecated_found.append(label)
    return {"results": results, "deprecated_found": deprecated_found}


def run(target: str, findings: dict) -> dict:
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((target, 443), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=target) as ssock:
                cert = ssock.getpeercert()
    except Exception as e:
        return {"summary": f"Could not retrieve certificate: {e}", "data": {}}

    not_after = cert.get("notAfter")
    issuer = dict(x[0] for x in cert.get("issuer", []))
    subject = dict(x[0] for x in cert.get("subject", []))

    days_left = None
    if not_after:
        expiry = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
        days_left = (expiry - datetime.datetime.utcnow()).days

    warning = ""
    if days_left is not None and days_left < 30:
        warning = " ⚠ Certificate expiring soon!"

    tls_info = _enumerate_tls_versions(target)
    tls_summary = ", ".join(f"{k}: {v}" for k, v in tls_info["results"].items())
    if tls_info["deprecated_found"]:
        warning += f" ⚠ Deprecated protocol(s) accepted: {', '.join(tls_info['deprecated_found'])}!"

    data = {
        "issuer": issuer.get("organizationName", issuer.get("commonName", "unknown")),
        "subject": subject.get("commonName", "unknown"),
        "expires": not_after,
        "days_remaining": days_left,
        "tls_versions": tls_summary,
    }

    return {
        "summary": f"Certificate valid until {not_after}, {days_left} days remaining.{warning}",
        "data": data,
    }

