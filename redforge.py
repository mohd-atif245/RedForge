#!/usr/bin/env python3
"""
RedForge - Modular Red-Team Automation Framework
Entry point CLI: orchestrates recon -> vuln scan -> plugins -> report
"""

import argparse
import sys
import time
from pathlib import Path

from core.recon import ReconEngine
from core.vuln_scanner import VulnScanner
from core.plugin_manager import PluginManager
from core.report_engine import ReportEngine
from core.findings_store import FindingsStore
from core.logger import get_logger
from core.banner import print_banner

log = get_logger("redforge")


def parse_args():
    parser = argparse.ArgumentParser(
        prog="redforge",
        description="RedForge - Modular Red-Team Automation Framework (authorized testing only)"
    )
    parser.add_argument("-t", "--target", required=True, help="Target domain or IP (must be authorized)")
    parser.add_argument("--ports", default="1-1024", help="Port range to scan, e.g. 1-1024 or 22,80,443")
    parser.add_argument("--skip-recon", action="store_true", help="Skip recon phase")
    parser.add_argument("--skip-vuln", action="store_true", help="Skip vulnerability scan phase")
    parser.add_argument("--plugins", nargs="*", default=None, help="Specific plugin names to run (default: all enabled)")
    parser.add_argument("--no-plugins", action="store_true", help="Skip plugin phase entirely")
    parser.add_argument("--out", default="reports", help="Output directory for report")
    parser.add_argument("--format", choices=["html", "pdf", "both"], default="both", help="Report output format")
    parser.add_argument("--cve-lookup", action="store_true",
                         help="Enrich findings with live CVE matches from NVD for open-port banners "
                              "(slower — NVD rate-limits to ~1 request/6s; needs internet access)")
    parser.add_argument("-y", "--i-confirm-authorization", action="store_true",
                         help="Required flag confirming you own/are authorized to test this target")
    return parser.parse_args()


def main():
    print_banner()
    args = parse_args()

    if not args.i_confirm_authorization:
        log.error("Refusing to run: you must pass -y/--i-confirm-authorization to confirm "
                   "you own this target or have explicit written permission to test it.")
        sys.exit(1)

    findings = FindingsStore(target=args.target)
    start = time.time()

    # ---- Phase 1: Recon ----
    if not args.skip_recon:
        log.info(f"[Phase 1] Recon starting on {args.target}")
        recon = ReconEngine(args.target, port_range=args.ports)
        recon_results = recon.run()
        findings.add_section("recon", recon_results)
    else:
        log.info("[Phase 1] Recon skipped")

    # ---- Phase 2: Vulnerability Scan ----
    if not args.skip_vuln:
        log.info("[Phase 2] Vulnerability scanning starting")
        open_ports = findings.get("recon", {}).get("open_ports", [])
        vscan = VulnScanner(args.target, open_ports=open_ports)
        vuln_results = vscan.run()
        findings.add_section("vulnerabilities", vuln_results)
    else:
        log.info("[Phase 2] Vulnerability scan skipped")

    # ---- Phase 2b: Live CVE lookup (opt-in, hits the NVD API) ----
    if args.cve_lookup:
        log.info("[Phase 2b] Looking up live CVE matches from NVD (this can take a while)")
        from core.cve_nvd_integration import analyze_open_ports
        open_ports = findings.get("recon", {}).get("open_ports", [])
        cve_matches = analyze_open_ports(open_ports)
        findings.add_section("cve_matches", cve_matches)
        log.info(f"[Phase 2b] Found {len(cve_matches)} CVE match(es)")

    # ---- Phase 3: Plugins (extensible modules, e.g. banner grab, header analysis) ----
    if not args.no_plugins:
        log.info("[Phase 3] Running plugins")
        pm = PluginManager(plugins_dir="plugins")
        plugin_results = pm.run_all(target=args.target, only=args.plugins, findings=findings.data)
        findings.add_section("plugins", plugin_results)
    else:
        log.info("[Phase 3] Plugins skipped")

    # ---- Phase 4: Report ----
    log.info("[Phase 4] Generating report")
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    reporter = ReportEngine(findings.data, out_dir=out_dir)
    paths = reporter.generate(fmt=args.format)

    elapsed = round(time.time() - start, 2)
    log.info(f"Done in {elapsed}s. Reports: {paths}")


if __name__ == "__main__":
    main()
