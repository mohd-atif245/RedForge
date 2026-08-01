"""
Plugin: ssl_check
Inspects the target's TLS certificate: issuer, expiry, and days remaining.
Read-only, uses Python's stdlib ssl module.
"""

import ssl
import socket
import datetime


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

    return {
        "summary": f"Certificate valid until {not_after}, {days_left} days remaining.{warning}",
        "data": {
            "issuer": issuer.get("organizationName", issuer.get("commonName", "unknown")),
            "subject": subject.get("commonName", "unknown"),
            "expires": not_after,
            "days_remaining": days_left,
        },
    }
