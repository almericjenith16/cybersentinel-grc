"""ISO/IEC 27001:2022 Annex A Control Catalog, Auto-Mapping & Live Compliance Engine."""

from __future__ import annotations

from sqlalchemy.orm import Session

from backend.models import FindingControlMapping, IsoControl, Vulnerability

ISO_27001_CATALOG = [
    ("A.5.7", "Organizational", "Threat intelligence", "Collect and analyze threat intelligence about vulnerabilities and attack vectors.", 8),
    ("A.5.15", "Organizational", "Access control", "Enforce least-privilege access rules across infrastructure and APIs.", 10),
    ("A.8.5", "Technological", "Secure authentication", "Enforce strong authentication, token integrity, and credential protection.", 12),
    ("A.8.8", "Technological", "Management of technical vulnerabilities", "Discover, evaluate, and remediate technical vulnerabilities in a timely manner.", 14),
    ("A.8.9", "Technological", "Configuration management", "Manage secure configurations, headers, and hardening baselines across hosts and apps.", 12),
    ("A.8.12", "Technological", "Data leakage prevention", "Prevent unauthorized exposure of secrets, env files, backups, and sensitive telemetry.", 10),
    ("A.8.15", "Technological", "Logging", "Produce, protect, and review security and audit logs for forensic traceability.", 8),
    ("A.8.16", "Technological", "Monitoring activities", "Monitor networks, endpoints, and applications for anomalous security posture drift.", 8),
    ("A.8.20", "Technological", "Networks security", "Secure networks, minimize open attack-surface ports, and segment administrative protocols.", 12),
    ("A.8.21", "Technological", "Security of network services", "Identify and enforce security properties on RDP, SSH, SMB, HTTP, and API services.", 10),
    ("A.8.24", "Technological", "Use of cryptography", "Use strong TLS, modern ciphers, and validated cryptographic key/token management.", 10),
    ("A.8.25", "Technological", "Secure development life cycle", "Embed security validation and VAPT gates inside application delivery pipelines.", 8),
    ("A.8.26", "Technological", "Application security requirements", "Enforce OWASP input validation, injection immunity, and security headers.", 12),
    ("A.8.28", "Technological", "Secure coding", "Prevent SQLi, XSS, SSRF, IDOR, and deserialization defects in application code.", 12),
]

MAPPING_RULES = [
    (["sql", "xss", "csrf", "idor", "injection", "traversal", "rce", "command", "ssrf", "deserial"], [
        ("A.8.28", "Code-level vulnerability addressed by secure coding standards (ISO 27001 A.8.28)."),
        ("A.8.26", "Web/API security requirement deficiency requiring OWASP controls (A.8.26)."),
        ("A.8.8", "Technical flaw requiring SLA-tracked vulnerability remediation (A.8.8)."),
    ]),
    (["header", "csp", "hsts", "x-frame", "x-content-type", "cors", "cookie", "banner", "server version", "robots"], [
        ("A.8.9", "Hardening baseline / HTTP configuration drift mapped to configuration management (A.8.9)."),
        ("A.8.26", "Application security posture header missing (A.8.26)."),
    ]),
    (["tls", "ssl", "cipher", "cert", "crypto", "http cleartext", "weak hash", "jwt"], [
        ("A.8.24", "Cryptographic protocol or cipher strength deficiency (A.8.24)."),
        ("A.8.21", "Network transport service encryption requirement (A.8.21)."),
    ]),
    (["rdp", "smb", "ssh", "telnet", "ftp", "port", "nmap", "open service", "firewall", "exposed port"], [
        ("A.8.20", "Unrestricted network service or excessive open port exposure (A.8.20)."),
        ("A.8.21", "Hardening and segmentation required for network service (A.8.21)."),
        ("A.8.8", "Host vulnerability remediation required under A.8.8."),
    ]),
    (["env", "secret", "debug", "backup", "credential", "password", "auth", "token", "brute", "privilege"], [
        ("A.8.12", "Sensitive file or credential disclosure violates data leakage prevention (A.8.12)."),
        ("A.8.5", "Authentication / credential resilience gap mapped to A.8.5."),
        ("A.5.15", "Excessive access / missing access boundary mapped to A.5.15."),
    ]),
]


def ensure_iso_controls(db: Session) -> dict[str, IsoControl]:
    """Seed ISO 27001:2022 Annex A controls idempotently and return a code->model dict."""
    existing = {c.control_code: c for c in db.query(IsoControl).all()}
    for code, domain, title, objective, weight in ISO_27001_CATALOG:
        if code not in existing:
            ctrl = IsoControl(
                control_code=code,
                domain=domain,
                title=title,
                objective=objective,
                baseline_weight=weight,
            )
            db.add(ctrl)
            db.flush()
            existing[code] = ctrl
    db.commit()
    return existing


def infer_control_mappings(title: str, description: str, cwe: str) -> list[tuple[str, str]]:
    """Deterministically map a finding to ISO 27001 Annex A controls with rationale."""
    haystack = f"{title} {description} {cwe}".lower()
    matched: list[tuple[str, str]] = []
    seen_codes: set[str] = set()
    for keywords, mappings in MAPPING_RULES:
        if any(kw in haystack for kw in keywords):
            for code, rationale in mappings:
                if code not in seen_codes:
                    matched.append((code, rationale))
                    seen_codes.add(code)
    if "A.8.8" not in seen_codes:
        matched.append(("A.8.8", "All confirmed technical findings require lifecycle tracking under ISO 27001 A.8.8."))
    return matched[:3]


def sync_finding_controls(db: Session, vuln: Vulnerability) -> list[str]:
    """Attach ISO 27001 mappings to a vulnerability if not already mapped."""
    controls = ensure_iso_controls(db)
    existing_mappings = db.query(FindingControlMapping).filter(FindingControlMapping.vulnerability_id == vuln.id).all()
    if existing_mappings:
        return [controls_by_id.control_code for m in existing_mappings if (controls_by_id := db.get(IsoControl, m.iso_control_id))]

    suggestions = infer_control_mappings(vuln.title, vuln.description, vuln.cve_or_cwe)
    codes: list[str] = []
    for code, rationale in suggestions:
        ctrl = controls.get(code)
        if ctrl:
            db.add(FindingControlMapping(vulnerability_id=vuln.id, iso_control_id=ctrl.id, mapping_rationale=rationale))
            codes.append(code)
    db.flush()
    return codes


def compute_compliance_summary(db: Session) -> dict:
    """Compute live ISO 27001 Annex A control status & overall compliance percentage."""
    controls = ensure_iso_controls(db)
    mappings = db.query(FindingControlMapping).all()
    vulns = {v.id: v for v in db.query(Vulnerability).all()}

    by_code: dict[str, list[Vulnerability]] = {code: [] for code in controls}
    for m in mappings:
        ctrl = next((c for c in controls.values() if c.id == m.iso_control_id), None)
        v = vulns.get(m.vulnerability_id)
        if ctrl and v:
            by_code[ctrl.control_code].append(v)

    control_rows = []
    total_score = 0.0
    max_score = 0.0
    compliant_count = 0
    partial_count = 0
    non_compliant_count = 0

    for code, ctrl in sorted(controls.items()):
        linked = by_code.get(code, [])
        active = [v for v in linked if v.status not in ("Verified", "False Positive")]
        verified = [v for v in linked if v.status == "Verified"]
        crit_or_high = sum(1 for v in active if v.severity in ("Critical", "High"))

        if not active:
            status = "Compliant"
            attainment = 1.0
            compliant_count += 1
        elif crit_or_high == 0:
            status = "Partial"
            attainment = 0.55
            partial_count += 1
        else:
            status = "Non-Compliant"
            attainment = 0.15
            non_compliant_count += 1

        total_score += ctrl.baseline_weight * attainment
        max_score += ctrl.baseline_weight

        control_rows.append({
            "id": ctrl.id,
            "control_code": ctrl.control_code,
            "domain": ctrl.domain,
            "title": ctrl.title,
            "objective": ctrl.objective,
            "status": status,
            "attainment_pct": round(attainment * 100, 1),
            "open_findings": len(active),
            "verified_findings": len(verified),
            "total_mapped": len(linked),
        })

    overall_pct = round((total_score / max_score) * 100.0, 1) if max_score else 100.0
    return {
        "compliance_percentage": overall_pct,
        "total_controls": len(control_rows),
        "compliant_controls": compliant_count,
        "partial_controls": partial_count,
        "non_compliant_controls": non_compliant_count,
        "controls": control_rows,
    }
