"""
Findings Store
Central in-memory + JSON-persisted store for all results collected
across recon, vuln scan, and plugin phases. Also computes a simple
severity summary used by the report engine.
"""

import json
import datetime
from pathlib import Path
from typing import Dict, Any


class FindingsStore:
    def __init__(self, target: str):
        self.data: Dict[str, Any] = {
            "target": target,
            "scan_started": datetime.datetime.utcnow().isoformat() + "Z",
        }

    def add_section(self, name: str, content: Any):
        self.data[name] = content

    def get(self, name: str, default=None):
        return self.data.get(name, default)

    def severity_summary(self) -> Dict[str, int]:
        """Rough heuristic severity counts for the report's executive summary."""
        summary = {"high": 0, "medium": 0, "low": 0, "info": 0}

        vulns = self.data.get("vulnerabilities", {})
        summary["medium"] += len(vulns.get("exposed_paths", []))
        summary["high"] += len(vulns.get("banner_advisories", []))
        summary["low"] += len(vulns.get("headers", {}).get("missing_headers", []))

        recon = self.data.get("recon", {})
        summary["info"] += len(recon.get("open_ports", []))
        summary["info"] += len(recon.get("subdomains", []))

        return summary

    def save_json(self, path: str):
        Path(path).write_text(json.dumps(self.data, indent=2, default=str))

    def to_dict(self) -> Dict:
        return self.data
