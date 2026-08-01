"""
Plugin: tech_stack
Detects likely web technologies from HTTP response headers and body hints.
Safe, read-only, no exploitation.
"""

import requests


SIGNATURES = {
    "server_header": {
        "nginx": "Nginx",
        "apache": "Apache HTTP Server",
        "cloudflare": "Cloudflare (CDN/WAF)",
        "iis": "Microsoft IIS",
    },
    "body_hints": {
        "wp-content": "WordPress",
        "django": "Django",
        "laravel": "Laravel",
        "__next": "Next.js",
        "react": "React",
        "shopify": "Shopify",
    }
}


def run(target: str, findings: dict) -> dict:
    detected = []
    checked_url = None

    for scheme in ("https", "http"):
        url = f"{scheme}://{target}"
        try:
            resp = requests.get(url, timeout=4)
            checked_url = url
            server = resp.headers.get("Server", "").lower()
            x_powered_by = resp.headers.get("X-Powered-By", "")

            for sig, label in SIGNATURES["server_header"].items():
                if sig in server:
                    detected.append(label)

            if x_powered_by:
                detected.append(f"X-Powered-By: {x_powered_by}")

            body_lower = resp.text.lower()[:20000]
            for sig, label in SIGNATURES["body_hints"].items():
                if sig in body_lower:
                    detected.append(label)

            break
        except requests.RequestException:
            continue

    detected = sorted(set(detected))
    return {
        "summary": f"Detected {len(detected)} technology signal(s) at {checked_url or target}",
        "data": {"checked_url": checked_url, "technologies": detected} if detected else {"checked_url": checked_url},
    }
