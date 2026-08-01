"""
Recon Engine
- TCP port scanning (pure socket, no external tool required)
- Banner grabbing for service fingerprinting
- Subdomain enumeration via DNS resolution against a wordlist
"""

import socket
import concurrent.futures
from typing import List, Dict

from core.logger import get_logger

log = get_logger("recon")

COMMON_SUBDOMAINS = [
    "www", "mail", "ftp", "api", "dev", "staging", "test", "admin",
    "portal", "vpn", "webmail", "blog", "shop", "m", "app", "cdn",
    "ns1", "ns2", "smtp", "remote"
]


class ReconEngine:
    def __init__(self, target: str, port_range: str = "1-1024", timeout: float = 0.7, max_workers: int = 200):
        self.target = target
        self.timeout = timeout
        self.max_workers = max_workers
        self.ports = self._parse_ports(port_range)

    @staticmethod
    def _parse_ports(port_range: str) -> List[int]:
        """Supports '80', '1-1024', and mixed comma lists like '1-50,80,443,8000'."""
        ports = set()
        for chunk in port_range.split(","):
            chunk = chunk.strip()
            if not chunk:
                continue
            if "-" in chunk:
                start, end = chunk.split("-")
                ports.update(range(int(start), int(end) + 1))
            else:
                ports.add(int(chunk))
        return sorted(ports)

    def _resolve_target(self) -> str:
        try:
            socket.setdefaulttimeout(3)
            ip = socket.gethostbyname(self.target)
            log.info(f"Resolved {self.target} -> {ip}")
            return ip
        except socket.gaierror:
            log.error(f"Could not resolve {self.target}")
            return self.target

    def _scan_port(self, ip: str, port: int) -> Dict:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(self.timeout)
                result = s.connect_ex((ip, port))
                if result == 0:
                    banner = self._grab_banner(s)
                    return {"port": port, "state": "open", "banner": banner}
        except (socket.timeout, OSError):
            pass
        return None

    @staticmethod
    def _grab_banner(sock: socket.socket) -> str:
        try:
            sock.settimeout(0.5)
            data = sock.recv(128)
            raw = data.decode(errors="ignore").strip()
            return ReconEngine._sanitize_banner(raw)
        except Exception:
            return ""

    @staticmethod
    def _sanitize_banner(raw: str) -> str:
        """Strip control/non-printable bytes (telnet negotiation codes, rexec
        control chars, etc.) so banners render cleanly in reports instead of
        showing garbled characters like '\\x1b[' or stray control codes."""
        if not raw:
            return ""
        cleaned = "".join(ch for ch in raw if ch.isprintable() or ch in ("\t",))
        cleaned = " ".join(cleaned.split())  # collapse whitespace/newlines
        cleaned = cleaned[:120]
        return cleaned if cleaned else "(non-printable banner)"

    def scan_ports(self, ip: str) -> List[Dict]:
        log.info(f"Scanning {len(self.ports)} ports on {ip}")
        open_ports = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = {executor.submit(self._scan_port, ip, p): p for p in self.ports}
            for future in concurrent.futures.as_completed(futures):
                res = future.result()
                if res:
                    open_ports.append(res)
        open_ports.sort(key=lambda x: x["port"])
        log.info(f"Found {len(open_ports)} open ports")
        return open_ports

    def _check_subdomain(self, sub: str) -> Dict:
        fqdn = f"{sub}.{self.target}"
        try:
            socket.setdefaulttimeout(2)
            ip = socket.gethostbyname(fqdn)
            return {"subdomain": fqdn, "ip": ip}
        except (socket.gaierror, socket.timeout, OSError):
            return None

    def enumerate_subdomains(self) -> List[Dict]:
        log.info(f"Enumerating subdomains for {self.target}")
        found = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=50) as executor:
            futures = {executor.submit(self._check_subdomain, s): s for s in COMMON_SUBDOMAINS}
            for future in concurrent.futures.as_completed(futures):
                res = future.result()
                if res:
                    found.append(res)
        log.info(f"Found {len(found)} live subdomains")
        return found

    def run(self) -> Dict:
        ip = self._resolve_target()
        open_ports = self.scan_ports(ip)
        subdomains = self.enumerate_subdomains()
        return {
            "target": self.target,
            "resolved_ip": ip,
            "open_ports": open_ports,
            "subdomains": subdomains,
        }
