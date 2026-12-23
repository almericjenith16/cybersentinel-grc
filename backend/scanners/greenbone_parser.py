"""Real Greenbone / OpenVAS GMP XML report parser."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from typing import Any


def _sev_from_cvss(cvss: float, threat: str) -> str:
    t = threat.strip().lower()
    if cvss >= 9.0:
        return "Critical"
    if cvss >= 7.0 or t == "high":
        return "High"
    if cvss >= 4.0 or t == "medium":
        return "Medium"
    return "Low"


def parse_greenbone_xml(xml_content: str) -> list[dict[str, Any]]:
    """Parse Greenbone Security Manager / OpenVAS XML report results."""
    root = ET.fromstring(xml_content)
    findings: list[dict[str, Any]] = []

    for res in root.findall(".//result"):
        name = (res.findtext("name") or "").strip() or "Unnamed Greenbone NVT Finding"
        host = (res.findtext("host") or "").strip() or "unknown-host"
        port = (res.findtext("port") or "general/tcp").strip()
        threat = (res.findtext("threat") or "Medium").strip()
        sev_raw = (res.findtext("severity") or "5.0").strip()
        try:
            cvss = float(sev_raw)
        except ValueError:
            cvss = 5.0

        if threat.lower() == "log" and cvss <= 0.0:
            continue

        nvt = res.find("nvt")
        cve = "CWE-16"
        if nvt is not None:
            for ref in nvt.findall(".//ref"):
                if ref.get("type", "").lower() == "cve" and ref.get("id"):
                    cve = ref.get("id", cve)
                    break

        desc = (res.findtext("description") or "").strip() or (
            nvt.findtext("tags") if nvt is not None and nvt.findtext("tags") else "Detected by Greenbone NVT feed."
        )
        findings.append({
            "host": host,
            "title": name,
            "cve_or_cwe": cve,
            "scanner_source": "Greenbone",
            "severity": _sev_from_cvss(cvss, threat),
            "cvss_score": round(max(1.0, min(10.0, cvss)), 1),
            "port_or_endpoint": port,
            "raw_evidence": f"Greenbone GMP host={host} port={port} threat={threat} cvss={cvss}\n{desc[:320]}",
            "description": desc[:600],
        })
    return findings
