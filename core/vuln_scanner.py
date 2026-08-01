"""
Vulnerability Scanner
- HTTP security header analysis
- Common misconfiguration checks (exposed .git, default pages, directory listing)
- Banner-based outdated-software advisories (informational only, no exploitation)
"""

import requests
from typing import List, Dict

from core.logger import get_logger

log = get_logger("vuln_scanner")

SECURITY_HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
]

COMMON_EXPOSED_PATHS = [
    "/.git/HEAD",
    "/.env",
    "/wp-config.php.bak",
    "/backup.zip",
    "/.DS_Store",
    "/server-status",
    "/phpinfo.php",
]

# Informational only: flags outdated banners so the user knows to check
# the NVD manually. This does NOT attempt exploitation.
OUTDATED_HINTS = {
    "apache/2.2": "Apache 2.2 is end-of-life; check NVD for applicable CVEs.",
    "apache/2.4.49": "Known path traversal advisory range; verify patch level (CVE-2021-41773 family).",
    "nginx/1.1": "Very old nginx branch; check NVD for applicable CVEs.",
    "openssh_7": "Older OpenSSH branch; verify patch level against NVD.",
    "vsftpd 2.3.4": "Historically associated with a backdoor advisory; verify version authenticity.",
}


class VulnScanner:
    def __init__(self, target: str, open_ports: List[Dict] = None, timeout: float = 4.0):
        self.target = target
        self.open_ports = open_ports or []
        self.timeout = timeout

    def check_headers(self) -> Dict:
        results = {"checked_url": None, "missing_headers": [], "present_headers": {}}
        for scheme in ("https", "http"):
            url = f"{scheme}://{self.target}"
            try:
                resp = requests.get(url, timeout=self.timeout, allow_redirects=True)
                results["checked_url"] = url
                for header in SECURITY_HEADERS:
                    if header in resp.headers:
                        results["present_headers"][header] = resp.headers[header]
                    else:
                        results["missing_headers"].append(header)
                break
            except requests.RequestException:
                continue
        return results

    def check_exposed_paths(self) -> List[Dict]:
        found = []
        base_url = None
        for scheme in ("https", "http"):
            try:
                requests.get(f"{scheme}://{self.target}", timeout=self.timeout)
                base_url = f"{scheme}://{self.target}"
                break
            except requests.RequestException:
                continue
        if not base_url:
            return found

        for path in COMMON_EXPOSED_PATHS:
            try:
                resp = requests.get(base_url + path, timeout=self.timeout)
                if resp.status_code == 200 and len(resp.content) > 0:
                    found.append({"path": path, "status": resp.status_code, "url": base_url + path})
            except requests.RequestException:
                continue
        return found

    def check_banners(self) -> List[Dict]:
        advisories = []
        for port_info in self.open_ports:
            banner = (port_info.get("banner") or "").lower()
            if not banner:
                continue
            for signature, note in OUTDATED_HINTS.items():
                if signature in banner:
                    advisories.append({
                        "port": port_info["port"],
                        "banner": port_info["banner"],
                        "advisory": note,
                    })
        return advisories

    def run(self) -> Dict:
        log.info("Checking HTTP security headers")
        headers = self.check_headers()
        log.info("Checking common exposed paths")
        exposed = self.check_exposed_paths()
        log.info("Cross-checking service banners against known advisories")
        banner_advisories = self.check_banners()
        return {
            "headers": headers,
            "exposed_paths": exposed,
            "banner_advisories": banner_advisories,
        }
