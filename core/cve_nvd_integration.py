#!/usr/bin/env python3
"""
CVE/NVD API Integration Module for RedForge
Provides real-time vulnerability lookups from the National Vulnerability Database
"""

import requests
import json
import re
import time
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass
import sqlite3
import os


@dataclass
class CVEEntry:
    cve_id: str
    description: str
    severity: str
    cvss_score: float
    published: str
    references: List[str]
    cpe_matches: List[str]


class NVDClient:
    """
    Client for the National Vulnerability Database API
    Implements caching to respect rate limits
    """
    
    API_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    RATE_LIMIT_DELAY = 6  # NVD recommends 6 seconds between requests
    
    def __init__(self, cache_db: str = "./cve_cache.db"):
        self.cache_db = cache_db
        self.last_request_time = 0
        self._init_cache()
        
    def _init_cache(self):
        """Initialize SQLite cache for CVE data"""
        conn = sqlite3.connect(self.cache_db)
        cursor = conn.cursor()
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS cve_cache (
                cve_id TEXT PRIMARY KEY,
                data TEXT,
                cached_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS cpe_cache (
                cpe TEXT PRIMARY KEY,
                cve_list TEXT,
                cached_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        conn.commit()
        conn.close()
    
    def _rate_limit(self):
        """Enforce rate limiting"""
        elapsed = time.time() - self.last_request_time
        if elapsed < self.RATE_LIMIT_DELAY:
            time.sleep(self.RATE_LIMIT_DELAY - elapsed)
        self.last_request_time = time.time()
    
    def _get_from_cache(self, cve_id: str) -> Optional[Dict]:
        """Retrieve CVE from local cache"""
        conn = sqlite3.connect(self.cache_db)
        cursor = conn.cursor()
        
        # Check if cache entry is less than 7 days old
        cursor.execute("""
            SELECT data FROM cve_cache 
            WHERE cve_id = ? 
            AND cached_at > datetime('now', '-7 days')
        """, (cve_id,))
        
        result = cursor.fetchone()
        conn.close()
        
        if result:
            return json.loads(result[0])
        return None
    
    def _save_to_cache(self, cve_id: str, data: Dict):
        """Save CVE to local cache"""
        conn = sqlite3.connect(self.cache_db)
        cursor = conn.cursor()
        cursor.execute("""
            INSERT OR REPLACE INTO cve_cache (cve_id, data)
            VALUES (?, ?)
        """, (cve_id, json.dumps(data)))
        conn.commit()
        conn.close()
    
    def fetch_cve(self, cve_id: str) -> Optional[CVEEntry]:
        """Fetch a specific CVE by ID"""
        # Check cache first
        cached = self._get_from_cache(cve_id)
        if cached:
            return self._parse_cve_entry(cached)
        
        # Rate limit before API call
        self._rate_limit()
        
        try:
            params = {"cveId": cve_id}
            response = requests.get(self.API_BASE, params=params, timeout=30)
            response.raise_for_status()
            
            data = response.json()
            vulnerabilities = data.get("vulnerabilities", [])
            
            if not vulnerabilities:
                return None
            
            cve_data = vulnerabilities[0]["cve"]
            self._save_to_cache(cve_id, cve_data)
            
            return self._parse_cve_entry(cve_data)
            
        except Exception as e:
            print(f"[!] Error fetching {cve_id}: {e}")
            return None
    
    def search_by_keyword(self, keyword: str, results_per_page: int = 20) -> List[CVEEntry]:
        """Search CVEs by keyword"""
        self._rate_limit()
        
        try:
            params = {
                "keywordSearch": keyword,
                "resultsPerPage": results_per_page
            }
            response = requests.get(self.API_BASE, params=params, timeout=30)
            response.raise_for_status()
            
            data = response.json()
            vulnerabilities = data.get("vulnerabilities", [])
            
            return [self._parse_cve_entry(v["cve"]) for v in vulnerabilities]
            
        except Exception as e:
            print(f"[!] Error searching for {keyword}: {e}")
            return []
    
    def search_by_cpe(self, cpe: str) -> List[CVEEntry]:
        """Search CVEs by CPE (Common Platform Enumeration)"""
        # Check cache
        conn = sqlite3.connect(self.cache_db)
        cursor = conn.cursor()
        cursor.execute("""
            SELECT cve_list FROM cpe_cache 
            WHERE cpe = ? 
            AND cached_at > datetime('now', '-1 day')
        """, (cpe,))
        
        result = cursor.fetchone()
        conn.close()
        
        if result:
            cve_ids = json.loads(result[0])
            entries = []
            for cve_id in cve_ids:
                entry = self.fetch_cve(cve_id)
                if entry:
                    entries.append(entry)
            return entries
        
        # Fetch from API
        self._rate_limit()
        
        try:
            params = {
                "cpeName": cpe,
                "resultsPerPage": 20
            }
            response = requests.get(self.API_BASE, params=params, timeout=30)
            response.raise_for_status()
            
            data = response.json()
            vulnerabilities = data.get("vulnerabilities", [])
            
            cve_ids = [v["cve"]["id"] for v in vulnerabilities]
            
            # Cache CPE mapping
            conn = sqlite3.connect(self.cache_db)
            cursor = conn.cursor()
            cursor.execute("""
                INSERT OR REPLACE INTO cpe_cache (cpe, cve_list)
                VALUES (?, ?)
            """, (cpe, json.dumps(cve_ids)))
            conn.commit()
            conn.close()
            
            return [self._parse_cve_entry(v["cve"]) for v in vulnerabilities]
            
        except Exception as e:
            print(f"[!] Error searching CPE {cpe}: {e}")
            return []
    
    def _parse_cve_entry(self, cve_data: Dict) -> CVEEntry:
        """Parse CVE JSON into CVEEntry dataclass"""
        cve_id = cve_data.get("id", "UNKNOWN")
        
        # Get description
        descriptions = cve_data.get("descriptions", [])
        english_desc = next((d["value"] for d in descriptions 
                            if d.get("lang") == "en"), "No description available")
        
        # Get severity and CVSS score
        metrics = cve_data.get("metrics", {})
        severity = "UNKNOWN"
        cvss_score = 0.0
        
        # Try CVSS v3.1 first, then v3.0, then v2.0
        for version in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]:
            if version in metrics and metrics[version]:
                metric = metrics[version][0]
                severity = metric.get("cvssData", {}).get("baseSeverity", "UNKNOWN")
                cvss_score = metric.get("cvssData", {}).get("baseScore", 0.0)
                break
        
        # Get references
        references = cve_data.get("references", [])
        ref_urls = [r["url"] for r in references if "url" in r]
        
        # Get CPE matches
        configurations = cve_data.get("configurations", [])
        cpe_matches = []
        for config in configurations:
            for node in config.get("nodes", []):
                for match in node.get("cpeMatch", []):
                    if "criteria" in match:
                        cpe_matches.append(match["criteria"])
        
        return CVEEntry(
            cve_id=cve_id,
            description=english_desc,
            severity=severity,
            cvss_score=cvss_score,
            published=cve_data.get("published", ""),
            references=ref_urls,
            cpe_matches=cpe_matches
        )


class BannerAnalyzer:
    """
    Analyzes service banners and matches against CVE database
    Replaces static banner-advisory dictionary
    """
    
    def __init__(self):
        self.nvd = NVDClient()
        
        # Version extraction patterns for common services
        self.version_patterns = {
            "apache": r"Apache/(\d+\.\d+\.\d+)",
            "nginx": r"nginx/(\d+\.\d+\.\d+)",
            "openssh": r"OpenSSH_(\d+\.\d+)",
            "mysql": r"(\d+\.\d+\.\d+)-MariaDB|MySQL\s+(\d+\.\d+\.\d+)",
            "php": r"PHP/(\d+\.\d+\.\d+)",
            "wordpress": r"WordPress/(\d+\.\d+\.\d+)",
            "drupal": r"Drupal\s+(\d+\.\d+)",
            "jenkins": r"Jenkins\s+(\d+\.\d+\.\d+)",
            "tomcat": r"Apache Tomcat/(\d+\.\d+\.\d+)",
            "iis": r"Microsoft-IIS/(\d+\.\d+)",
        }
    
    def extract_version(self, banner: str, service: str) -> Optional[str]:
        """Extract version number from service banner"""
        service_lower = service.lower()
        
        for svc, pattern in self.version_patterns.items():
            if svc in service_lower or svc in banner.lower():
                match = re.search(pattern, banner, re.IGNORECASE)
                if match:
                    return match.group(1)
        
        # Generic version pattern fallback
        generic = re.search(r"(\d+\.\d+\.\d+|\d+\.\d+)", banner)
        if generic:
            return generic.group(1)
        
        return None
    
    def analyze(self, service: str, banner: str, port: int) -> List[Dict]:
        """
        Analyze a service banner and return matching CVEs
        """
        results = []
        
        version = self.extract_version(banner, service)
        if not version:
            return results
        
        # Build CPE string for search
        # Format: cpe:2.3:a:vendor:product:version:*:*
        vendor_product = self._get_vendor_product(service)
        if vendor_product:
            vendor, product = vendor_product
            cpe = f"cpe:2.3:a:{vendor}:{product}:{version}:*:*:*:*:*:*:*"
            
            # Search NVD
            cves = self.nvd.search_by_cpe(cpe)
            
            for cve in cves:
                results.append({
                    "cve_id": cve.cve_id,
                    "description": cve.description,
                    "severity": cve.severity,
                    "cvss_score": cve.cvss_score,
                    "published": cve.published,
                    "references": cve.references[:5],  # Top 5 references
                    "matched_version": version,
                    "service": service,
                    "port": port
                })
        
        # Also do keyword search as fallback
        keyword = f"{service} {version}"
        keyword_cves = self.nvd.search_by_keyword(keyword, results_per_page=10)
        
        for cve in keyword_cves:
            # Avoid duplicates
            if not any(r["cve_id"] == cve.cve_id for r in results):
                results.append({
                    "cve_id": cve.cve_id,
                    "description": cve.description,
                    "severity": cve.severity,
                    "cvss_score": cve.cvss_score,
                    "published": cve.published,
                    "references": cve.references[:5],
                    "matched_version": version,
                    "service": service,
                    "port": port
                })
        
        # Sort by CVSS score (highest first)
        results.sort(key=lambda x: x.get("cvss_score", 0), reverse=True)
        
        return results
    
    def _get_vendor_product(self, service: str) -> Optional[Tuple[str, str]]:
        """Map service name to CPE vendor:product"""
        mapping = {
            "apache": ("apache", "http_server"),
            "nginx": ("nginx", "nginx"),
            "openssh": ("openbsd", "openssh"),
            "mysql": ("oracle", "mysql"),
            "mariadb": ("mariadb", "mariadb"),
            "php": ("php", "php"),
            "wordpress": ("wordpress", "wordpress"),
            "drupal": ("drupal", "drupal"),
            "jenkins": ("jenkins", "jenkins"),
            "tomcat": ("apache", "tomcat"),
            "iis": ("microsoft", "iis"),
            "samba": ("samba", "samba"),
            "proftpd": ("proftpd", "proftpd"),
            "vsftpd": ("vsftpd", "vsftpd"),
            "openvpn": ("openvpn", "openvpn"),
            "redis": ("redis", "redis"),
            "mongodb": ("mongodb", "mongodb"),
            "postgresql": ("postgresql", "postgresql"),
        }
        
        service_lower = service.lower()
        for key, value in mapping.items():
            if key in service_lower:
                return value
        
        return None


# Integration with RedForge findings
def enrich_findings(findings: Dict) -> Dict:
    """
    Enrich findings with CVE data from NVD
    Should be called after recon phase
    """
    analyzer = BannerAnalyzer()
    
    if "services" not in findings:
        return findings
    
    findings["cve_matches"] = []
    
    for port, service_info in findings["services"].items():
        service = service_info.get("service", "unknown")
        banner = service_info.get("banner", "")
        
        if banner:
            cves = analyzer.analyze(service, banner, int(port))
            if cves:
                findings["cve_matches"].extend(cves)
    
    # Update severity summary based on CVE data
    if findings["cve_matches"]:
        critical_count = sum(1 for c in findings["cve_matches"] 
                           if c.get("severity") == "CRITICAL")
        high_count = sum(1 for c in findings["cve_matches"] 
                        if c.get("severity") == "HIGH")
        
        findings["severity_summary"]["critical"] = \
            findings["severity_summary"].get("critical", 0) + critical_count
        findings["severity_summary"]["high"] = \
            findings["severity_summary"].get("high", 0) + high_count
    
    return findings


def analyze_open_ports(open_ports: List[Dict]) -> List[Dict]:
    """
    Adapter for RedForge's actual recon output shape:
    open_ports = [{"port": int, "state": "open", "banner": str}, ...]
    (no separate 'service' name field, so we pass the banner itself as
    the service hint — BannerAnalyzer's pattern matching handles that.)

    Returns a flat list of CVE match dicts, sorted by CVSS score.
    """
    analyzer = BannerAnalyzer()
    all_matches: List[Dict] = []

    for entry in open_ports:
        banner = entry.get("banner") or ""
        if not banner.strip():
            continue
        try:
            matches = analyzer.analyze(service=banner, banner=banner, port=entry["port"])
            all_matches.extend(matches)
        except Exception as e:
            print(f"[!] CVE lookup failed for port {entry.get('port')}: {e}")

    all_matches.sort(key=lambda x: x.get("cvss_score", 0), reverse=True)
    return all_matches


if __name__ == "__main__":
    # Test the integration
    client = NVDClient()
    
    # Test fetching a specific CVE
    print("[*] Testing CVE fetch...")
    cve = client.fetch_cve("CVE-2021-44228")  # Log4Shell
    if cve:
        print(f"CVE: {cve.cve_id}")
        print(f"Severity: {cve.severity}")
        print(f"CVSS: {cve.cvss_score}")
        print(f"Description: {cve.description[:100]}...")
    
    # Test banner analysis
    print("\n[*] Testing banner analysis...")
    analyzer = BannerAnalyzer()
    test_banner = "Apache/2.4.41 (Ubuntu)"
    results = analyzer.analyze("apache", test_banner, 80)
    print(f"Found {len(results)} CVEs for {test_banner}")
    for r in results[:3]:
        print(f"  - {r['cve_id']}: {r['severity']} ({r['cvss_score']})")