"""
Report Engine
Renders collected findings into a professional HTML report using Jinja2,
and optionally converts to PDF via WeasyPrint (falls back gracefully if
WeasyPrint/its system deps aren't installed).
"""

import datetime
from pathlib import Path
from typing import Dict

from jinja2 import Environment, FileSystemLoader, select_autoescape

from core.logger import get_logger

log = get_logger("report_engine")

SEVERITY_ORDER = ["high", "medium", "low", "info"]


class ReportEngine:
    def __init__(self, findings: Dict, out_dir: Path, templates_dir: str = "templates"):
        self.findings = findings
        self.out_dir = Path(out_dir)
        self.env = Environment(
            loader=FileSystemLoader(templates_dir),
            autoescape=select_autoescape(["html"])
        )

    def _severity_summary(self) -> Dict[str, int]:
        summary = {"high": 0, "medium": 0, "low": 0, "info": 0}
        vulns = self.findings.get("vulnerabilities", {})
        summary["medium"] += len(vulns.get("exposed_paths", []))
        summary["high"] += len(vulns.get("banner_advisories", []))
        summary["low"] += len(vulns.get("headers", {}).get("missing_headers", []))
        recon = self.findings.get("recon", {})
        summary["info"] += len(recon.get("open_ports", []))
        summary["info"] += len(recon.get("subdomains", []))
        return summary

    def _render_html(self) -> str:
        template = self.env.get_template("report.html.j2")
        return template.render(
            findings=self.findings,
            severity=self._severity_summary(),
            severity_order=SEVERITY_ORDER,
            generated_at=datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC"),
        )

    def generate(self, fmt: str = "both") -> Dict[str, str]:
        target_safe = str(self.findings.get("target", "target")).replace("/", "_")
        timestamp = datetime.datetime.utcnow().strftime("%Y%m%d_%H%M%S")
        base_name = f"redforge_{target_safe}_{timestamp}"

        paths = {}
        html_content = self._render_html()

        if fmt in ("html", "both"):
            html_path = self.out_dir / f"{base_name}.html"
            html_path.write_text(html_content, encoding="utf-8")
            paths["html"] = str(html_path)
            log.info(f"HTML report written to {html_path}")

        if fmt in ("pdf", "both"):
            pdf_path = self.out_dir / f"{base_name}.pdf"
            try:
                from weasyprint import HTML
                HTML(string=html_content).write_pdf(str(pdf_path))
                paths["pdf"] = str(pdf_path)
                log.info(f"PDF report written to {pdf_path}")
            except Exception as e:
                log.warning(f"PDF generation skipped ({e}). Install weasyprint + its system "
                             f"deps (pango, cairo) or use the HTML report and print-to-PDF from a browser.")

        return paths
