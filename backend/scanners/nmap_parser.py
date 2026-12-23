"""Real Nmap XML (-oX) parser + safe authorized localhost TCP service check."""

from __future__ import annotations

import socket
import xml.etree.ElementTree as ET
from typing import Any

RISKY_SERVICE_PROFILES = {
    21: ("Cleartext FTP Service Exposed", "High", 7.5, "CWE-319"),
    22: ("Administrative SSH Service Reachable", "Low", 3.1, "CWE-284"),
    23: ("Unencrypted Telnet Port Exposed", "Critical", 9.8, "CWE-319"),
    80: ("Cleartext HTTP Web Listener Active", "Medium", 5.3, "CWE-319"),
    445: ("SMB File Sharing Service Exposed", "High", 8.1, "CWE-284"),
    3389: ("RDP Remote Desktop Administrative Surface Exposed", "High", 8.4, "CWE-284"),
    5432: ("PostgreSQL Database Port Exposed on Interface", "High", 7.8, "CWE-284"),
    6379: ("Unauthenticated Redis Service Port Exposed", "Critical", 9.1, "CWE-306"),
    8099: ("Authorized Test Web Application Listener Detected", "Medium", 5.0, "CWE-200"),
}


def parse_nmap_xml(xml_content: str) -> list[dict[str, Any]]:
    """Parse standard Nmap XML output (-oX) into normalized CyberSentinel findings."""
    root = ET.fromstring(xml_content)
    findings: list[dict[str, Any]] = []

    for host in root.findall("host"):
        addr_el = host.find("address")
        host_ip = addr_el.get("addr", "unknown-host") if addr_el is not None else "unknown-host"
        hostname_el = host.find("hostnames/hostname")
        hostname = hostname_el.get("name", host_ip) if hostname_el is not None else host_ip

        for port in host.findall("ports/port"):
            state_el = port.find("state")
            if state_el is None or state_el.get("state") != "open":
                continue

            port_id = int(port.get("portid", "0"))
            proto = port.get("protocol", "tcp")
            svc_el = port.find("service")
            svc_name = svc_el.get("name", "unknown") if svc_el is not None else "unknown"
            product = svc_el.get("product", "") if svc_el is not None else ""
            version = svc_el.get("version", "") if svc_el is not None else ""

            # Check NSE script vulnerabilities first
            scripts = port.findall("script")
            if scripts:
                for sc in scripts:
                    sc_id = sc.get("id", "nse-check")
                    output = (sc.get("output") or "").strip()
                    sev = "Critical" if "CVE-" in output or "VULNERABLE" in output else "High"
                    cvss = 9.0 if sev == "Critical" else 7.2
                    findings.append({
                        "host": hostname,
                        "title": f"Nmap NSE Finding ({sc_id}) on {svc_name} {port_id}/{proto}",
                        "cve_or_cwe": "CVE-DETECTED" if "CVE-" in output else "CWE-284",
                        "scanner_source": "Nmap",
                        "severity": sev,
                        "cvss_score": cvss,
                        "port_or_endpoint": f"{port_id}/{proto} ({svc_name})",
                        "raw_evidence": output[:400] or f"Open port {port_id}/{proto} product={product} {version}",
                        "description": f"Nmap script '{sc_id}' reported an active exposure on {host_ip}:{port_id}/{proto}.",
                    })
            else:
                prof = RISKY_SERVICE_PROFILES.get(
                    port_id,
                    (f"Open Network Port {port_id}/{proto} ({svc_name}) Detected", "Medium", 5.0, "CWE-284"),
                )
                title, sev, cvss, cwe = prof
                findings.append({
                    "host": hostname,
                    "title": title,
                    "cve_or_cwe": cwe,
                    "scanner_source": "Nmap",
                    "severity": sev,
                    "cvss_score": cvss,
                    "port_or_endpoint": f"{port_id}/{proto} ({svc_name} {product} {version})".strip(),
                    "raw_evidence": f"host={host_ip} port={port_id}/{proto} state=open service={svc_name} {product} {version}".strip(),
                    "description": f"Nmap TCP discovery found open {svc_name} service on port {port_id}/{proto} at {host_ip}.",
                })
    return findings


def probe_authorized_local_ports(host: str, ports: list[int], timeout: float = 0.35) -> list[dict[str, Any]]:
    """Run an authorized non-destructive localhost TCP connect check for real live scan evidence."""
    if host not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("Live built-in socket probe is restricted to authorized localhost targets (127.0.0.1 / localhost).")

    results: list[dict[str, Any]] = []
    for port in ports:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            if sock.connect_ex(("127.0.0.1", port)) == 0:
                prof = RISKY_SERVICE_PROFILES.get(
                    port,
                    (f"Live Open TCP Port {port} Confirmed", "Low", 3.5, "CWE-200"),
                )
                title, sev, cvss, cwe = prof
                results.append({
                    "host": host,
                    "title": title,
                    "cve_or_cwe": cwe,
                    "scanner_source": "Nmap / TCP Probe",
                    "severity": sev,
                    "cvss_score": cvss,
                    "port_or_endpoint": f"{port}/tcp",
                    "raw_evidence": f"LIVE_TCP_CONNECT target=127.0.0.1:{port} status=OPEN",
                    "description": f"Authorized live TCP connect probe verified listening service on 127.0.0.1:{port}.",
                })
    return results
