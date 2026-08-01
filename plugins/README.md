# Plugins

Each plugin is a standalone `.py` file dropped into this folder. RedForge auto-discovers
and runs any file here that exposes a `run(target, findings)` function.

## Contract

```python
def run(target: str, findings: dict) -> dict:
    """
    target: the string passed to --target
    findings: dict of everything collected so far (recon, vulnerabilities, ...)
               so a plugin can build on earlier phases.

    Must return:
    {
        "summary": "one-line human readable summary",
        "data": { ... any structured data you want in the report ... }
    }
    """
```

## What belongs here (safe/legal by default)

- OSINT / fingerprinting (tech stack, TLS cert info, WHOIS, DNS records)
- Passive checks (header analysis, robots.txt parsing, sitemap crawling)
- Custom report enrichers (screenshot capture, geo-IP lookups)

## What does NOT belong here

RedForge's plugin loader will happily run anything with a `run()` function, but this
project is intentionally scoped to **recon, detection, and reporting** — not automated
exploitation. Don't drop live exploit/payload code in here and point it at systems you
don't explicitly own or have written authorization to test. That part of red-teaming
needs your own hands-on judgment call by design (see the main README's "What YOU still
need to do" section).
