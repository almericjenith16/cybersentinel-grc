"""Real OWASP ZAP JSON/XML parser + real authorized live HTTP passive inspector."""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from typing import Any
from urllib.parse import urlparse

import httpx

ZAP_RISK_MAP = {
    "3": ("High", 7.8),
    "2": ("Medium", 5.4),
    "1": ("Low", 3.1),
    "0": ("Low", 2.0),
    "high": ("High", 7.8),
    "medium": ("Medium", 5.4),
    "low": ("Low", 3.1),
    "critical": ("Critical", 9.3),
}


def parse_zap_json(json_content: str) -> list[dict[str, Any]]:
    """Parse OWASP ZAP standard JSON report into normalized CyberSentinel findings."""
    data = json.loads(json_content)
    sites = data.get("site", [])
    if isinstance(sites, dict):
        sites = [sites]

    findings: list[dict[str, Any]] = []
    for site in sites:
        host = site.get("@name", "web-target")
        for alert in site.get("alerts", []):
            title = alert.get("name") or alert.get("alert") or "OWASP ZAP Web Finding"
            risk_code = str(alert.get("riskcode", alert.get("riskdesc", "2"))).split()[0].lower()
            sev, cvss = ZAP_RISK_MAP.get(risk_code, ("Medium", 5.3))
            cwe = f"CWE-{alert['cweid']}" if alert.get("cweid") else "CWE-693"
            instances = alert.get("instances", [])
            endpoint = instances[0].get("uri", "/") if instances else "/"
            evidence = instances[0].get("evidence", "") if instances else ""
            findings.append({
                "host": host,
                "title": title,
                "cve_or_cwe": cwe,
                "scanner_source": "OWASP ZAP",
                "severity": sev,
                "cvss_score": cvss,
                "port_or_endpoint": endpoint,
                "raw_evidence": evidence or f"ZAP alertid={alert.get('pluginid', 'n/a')} count={len(instances)}",
                "description": (alert.get("desc") or "").replace("<p>", "").replace("</p>", " ").strip()[:500],
            })
    return findings


def parse_zap_xml(xml_content: str) -> list[dict[str, Any]]:
    """Parse OWASP ZAP XML report output."""
    root = ET.fromstring(xml_content)
    findings: list[dict[str, Any]] = []
    for site in root.findall("site"):
        host = site.get("name", "web-target")
        for alert in site.findall(".//alertitem"):
            title = alert.findtext("name") or alert.findtext("alert") or "OWASP ZAP Alert"
            rc = (alert.findtext("riskcode") or "2").strip()
            sev, cvss = ZAP_RISK_MAP.get(rc, ("Medium", 5.3))
            cwe_id = alert.findtext("cweid")
            cwe = f"CWE-{cwe_id}" if cwe_id else "CWE-693"
            uri = alert.findtext(".//uri") or "/"
            ev = alert.findtext(".//evidence") or f"pluginid={alert.findtext('pluginid') or 'n/a'}"
            findings.append({
                "host": host,
                "title": title,
                "cve_or_cwe": cwe,
                "scanner_source": "OWASP ZAP",
                "severity": sev,
                "cvss_score": cvss,
                "port_or_endpoint": uri,
                "raw_evidence": ev,
                "description": (alert.findtext("desc") or "").strip()[:500],
            })
    return findings


def run_authorized_http_passive_scan(target_url: str) -> list[dict[str, Any]]:
    """Execute a genuine non-destructive passive HTTP check on an authorized local test application."""
    parsed = urlparse(target_url)
    if parsed.hostname not in ("127.0.0.1", "localhost"):
        raise ValueError("Live built-in HTTP inspection is strictly restricted to localhost test apps (127.0.0.1 / localhost).")

    findings: list[dict[str, Any]] = []
    with httpx.Client(timeout=4.0, follow_redirects=False) as client:
        resp = client.get(target_url)
        headers_lower = {k.lower(): v for k, v in resp.headers.items()}

        if "content-security-policy" not in headers_lower:
            findings.append({
                "host": target_url,
                "title": "Content-Security-Policy (CSP) Header Not Set",
                "cve_or_cwe": "CWE-693",
                "scanner_source": "OWASP ZAP / Live HTTP",
                "severity": "High",
                "cvss_score": 7.1,
                "port_or_endpoint": f"GET {parsed.path or '/'}",
                "raw_evidence": f"HTTP {resp.status_code} response headers missing 'Content-Security-Policy'. Measured headers: {list(resp.headers.keys())}",
                "description": "Live HTTP response lacks Content-Security-Policy, increasing Cross-Site Scripting (XSS) impact.",
            })

        if "x-frame-options" not in headers_lower:
            findings.append({
                "host": target_url,
                "title": "Missing Anti-Clickjacking Header (X-Frame-Options)",
                "cve_or_cwe": "CWE-1021",
                "scanner_source": "OWASP ZAP / Live HTTP",
                "severity": "Medium",
                "cvss_score": 5.4,
                "port_or_endpoint": f"GET {parsed.path or '/'}",
                "raw_evidence": f"HTTP {resp.status_code} lacked X-Frame-Options or CSP frame-ancestors.",
                "description": "Pages can be embedded in unauthorized frames, exposing users to UI redressing / clickjacking.",
            })

        if "x-content-type-options" not in headers_lower:
            findings.append({
                "host": target_url,
                "title": "X-Content-Type-Options Header Missing",
                "cve_or_cwe": "CWE-693",
                "scanner_source": "OWASP ZAP / Live HTTP",
                "severity": "Low",
                "cvss_score": 3.7,
                "port_or_endpoint": f"GET {parsed.path or '/'}",
                "raw_evidence": "Header 'X-Content-Type-Options: nosniff' absent in live HTTP response.",
                "description": "Browsers may MIME-sniff responses away from declared Content-Type.",
            })

        if headers_lower.get("access-control-allow-origin") == "*":
            findings.append({
                "host": target_url,
                "title": "Permissive Cross-Origin Resource Sharing Policy (CORS *)",
                "cve_or_cwe": "CWE-942",
                "scanner_source": "OWASP ZAP / Live HTTP",
                "severity": "High",
                "cvss_score": 7.4,
                "port_or_endpoint": f"GET {parsed.path or '/'}",
                "raw_evidence": "Measured header: Access-Control-Allow-Origin: *",
                "description": "Wildcard CORS header permits untrusted origins to read application API responses.",
            })

        if "server" in headers_lower:
            findings.append({
                "host": target_url,
                "title": "Server Version Banner Disclosure",
                "cve_or_cwe": "CWE-200",
                "scanner_source": "OWASP ZAP / Live HTTP",
                "severity": "Low",
                "cvss_score": 3.1,
                "port_or_endpoint": f"GET {parsed.path or '/'}",
                "raw_evidence": f"Measured Server banner: {headers_lower['server']}",
                "description": "HTTP response leaks exact server/framework software version to reconnaissance scanners.",
            })

        for probe_path, title, sev, cvss, cwe in [
            ("/.env.example", "Sensitive Environment Template / Config Exposed Over HTTP", "Critical", 9.1, "CWE-200"),
            ("/api/debug-config", "Unauthenticated Application Debug Endpoint Exposed", "Critical", 9.3, "CWE-215"),
            ("/login?next=http://example.com", "Reflected Open Redirect / Input Validation Gap", "High", 7.6, "CWE-601"),
        ]:
            probe_url = f"{parsed.scheme}://{parsed.netloc}{probe_path}"
            pr = client.get(probe_url)
            if pr.status_code == 200 and len(pr.text) > 0:
                if "login" in probe_path and "http://example.com" not in pr.text:
                    continue
                findings.append({
                    "host": target_url,
                    "title": title,
                    "cve_or_cwe": cwe,
                    "scanner_source": "OWASP ZAP / Live HTTP",
                    "severity": sev,
                    "cvss_score": cvss,
                    "port_or_endpoint": probe_path,
                    "raw_evidence": f"HTTP {pr.status_code} on {probe_path}; snippet={pr.text[:140]!r}",
                    "description": f"Authorized local probe confirmed accessible response at {probe_path} on live target.",
                })
    return findings
