# RedForge — Modular Red-Team Automation Framework

RedForge automates the recon → vulnerability-scan → reporting pipeline of a security
assessment. Point it at an **authorized** target and it will enumerate ports and
subdomains, flag common misconfigurations, run pluggable OSINT/fingerprinting modules,
and generate a client-ready HTML/PDF report.

> ⚠️ **Authorized testing only.** RedForge requires an explicit `-y` flag confirming you
> own the target or have written permission. It does not perform exploitation.

## Architecture

```
redforge.py            # CLI orchestrator — runs all phases in order
core/
  recon.py             # Port scanning + subdomain enumeration (pure sockets)
  vuln_scanner.py       # Header checks, exposed-path checks, banner advisories
  cve_nvd_integration.py # Live CVE lookups from the NVD API (opt-in, --cve-lookup)
  plugin_manager.py     # Dynamic plugin loader (contract: run(target, findings))
  findings_store.py     # Central results object, severity summary
  report_engine.py      # Renders Jinja2 -> HTML, optional WeasyPrint -> PDF
  logger.py / banner.py
plugins/
  tech_stack.py         # Detects server/framework from headers + body
  ssl_check.py          # TLS certificate issuer/expiry check
  README.md             # Plugin contract + scope boundary
templates/
  report.html.j2        # Report styling/layout
configs/example.yaml    # Sample config reference
```

## Install & Run

```bash
git clone https://github.com/mohd-atif245/RedForge.git
cd redforge
```

```bash
pip install -r requirements.txt

python redforge.py --target example.com --ports 1-1024 -y
```

## Demo

![Terminal](screenshots/terminal.png)
![Report](screenshots/report.png)


Useful flags:
```
--ports 22,80,443          # specific ports
--ports 1-1024              # range
--ports 1-1024,8080,8443    # mixed
--plugins tech_stack         # run only specific plugins
--no-plugins                 # skip plugin phase
--skip-recon / --skip-vuln   # skip a phase
--cve-lookup                 # enrich banner findings with live NVD CVE matches
--format html|pdf|both       # report output
```

PDF generation needs WeasyPrint's system deps (Pango/Cairo). If unavailable, RedForge
falls back to HTML-only and tells you — open the HTML and print-to-PDF from a browser
as a substitute.

## What this framework does

- **Recon**: threaded TCP port scan with banner grabbing, DNS-based subdomain enumeration
- **Vuln scan**: missing security-header detection, common exposed-path checks
  (`.git`, `.env`, backups), banner-based outdated-version advisories
- **Live CVE lookup** *(opt-in via `--cve-lookup`)*: matches open-port banners against
  the real NVD database (with local SQLite caching to respect NVD's rate limit),
  instead of relying only on a static advisory list
- **Plugins**: drop-in modules for anything read-only — tech stack detection, TLS
  cert inspection, and easy to extend (see `plugins/README.md`)
- **Reporting**: auto-generates a styled HTML/PDF report with an executive summary,
  severity counts, CVE matches, and remediation notes

## Roadmap / Still To Do

1. **Exploit/PoC modules** — the plugin architecture supports them structurally
   (see `plugins/README.md` for the `run(target, findings)` contract), but this
   repo intentionally ships detection-only. Any exploit or brute-force plugin
   should stay in a private, non-public branch — not in the public repo.
2. **A legal test lab** — spin up something like Metasploitable2, DVWA, or a
   HackTheBox/TryHackMe box as a safe, authorized target to demo the framework
   against for your portfolio/demo video.
3. **WeasyPrint system deps** — install pango/cairo/gdk-pixbuf locally to get
   PDF export working.
4. **NVD API key (optional)** — unauthenticated NVD requests are rate-limited to
   1 per ~6 seconds. For `--cve-lookup` against targets with many open ports,
   request a free NVD API key and pass it through (`NVDClient`) to speed this up.
5. **GitHub polish** — add a demo GIF/video and a sample report screenshot.
6. **Test against your own lab target** before recording a demo.

## Scope

This is intentionally a recon + detection + reporting tool — no exploit
execution or credential brute-forcing. That keeps it safe to run, safe to
publish, and avoids legal/ToS problems that an auto-exploiting public tool
would invite.

## Legal / Ethics

Only run this against systems you own or have explicit written authorization to test.
Unauthorized scanning of systems you don't control may be illegal depending on your
jurisdiction.
