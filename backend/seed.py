"""Database seeding, audit helper, and unified finding ingestion pipeline."""

from __future__ import annotations

import hashlib
from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from backend.auth import hash_password
from backend.compliance_engine import ensure_iso_controls, sync_finding_controls
from backend.models import (
    Asset,
    AuditEvidence,
    AuditLog,
    RemediationTask,
    RiskAssessment,
    ScanJob,
    User,
    Vulnerability,
)
from backend.risk_engine import calculate_risk_metrics
from backend.scanners.greenbone_parser import parse_greenbone_xml
from backend.scanners.lab_demo_data import (
    SAMPLE_GREENBONE_WINDOWS_XML,
    SAMPLE_NMAP_WINDOWS_XML,
    SAMPLE_ZAP_UBUNTU_JSON,
)
from backend.scanners.nmap_parser import parse_nmap_xml
from backend.scanners.zap_parser import parse_zap_json


def append_audit_log(
    db: Session,
    *,
    actor: str,
    actor_role: str,
    action: str,
    entity_type: str,
    entity_id: str,
    details: str,
) -> AuditLog:
    """Append an immutable SHA-256 chained audit log record."""
    last = db.query(AuditLog).order_by(AuditLog.id.desc()).first()
    prev_hash = last.entry_hash if last else "GENESIS_CYBERSENTINEL_GRC"
    payload = f"{prev_hash}|{actor}|{actor_role}|{action}|{entity_type}|{entity_id}|{details}"
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    entry = AuditLog(
        actor=actor,
        actor_role=actor_role,
        action=action,
        entity_type=entity_type,
        entity_id=entity_id,
        details=details,
        entry_hash=digest,
    )
    db.add(entry)
    return entry


def recalculate_vulnerability_risk(
    db: Session,
    vuln: Vulnerability,
    *,
    likelihood_override: float | None = None,
    impact_override: float | None = None,
) -> RiskAssessment:
    """Synchronize ISO 27001 controls and recompute RiskAssessment for a vulnerability."""
    control_codes = sync_finding_controls(db, vuln)
    asset = db.get(Asset, vuln.asset_id)
    metrics = calculate_risk_metrics(
        asset_name=asset.name,
        asset_type=asset.asset_type,
        business_criticality=asset.business_criticality,
        confidentiality_weight=asset.confidentiality_weight,
        integrity_weight=asset.integrity_weight,
        availability_weight=asset.availability_weight,
        exposure=asset.exposure,
        vuln_title=vuln.title,
        severity=vuln.severity,
        cvss_score=vuln.cvss_score,
        vuln_status=vuln.status,
        control_codes=control_codes,
        finding_kind=vuln.finding_kind,
        likelihood_override=likelihood_override,
        impact_override=impact_override,
    )

    existing = db.query(RiskAssessment).filter(RiskAssessment.vulnerability_id == vuln.id).first()
    if existing:
        for k, v in metrics.items():
            setattr(existing, k, v)
        existing.updated_at = datetime.now(timezone.utc).replace(tzinfo=None)
        ra = existing
    else:
        ra = RiskAssessment(vulnerability_id=vuln.id, asset_id=asset.id, **metrics)
        db.add(ra)
    db.flush()
    return ra


def ingest_finding(
    db: Session,
    *,
    asset: Asset,
    scan_job_id: int | None,
    title: str,
    cve_or_cwe: str,
    scanner_source: str,
    finding_kind: str,
    severity: str,
    cvss_score: float,
    port_or_endpoint: str,
    evidence_type: str,
    raw_evidence: str,
    description: str,
    poc_steps: str = "",
    tester_name: str = "",
    actor: str = "system",
) -> Vulnerability:
    """Create a finding, auto-map ISO controls, score organizational risk, and open remediation SLA task."""
    dup = (
        db.query(Vulnerability)
        .filter(
            Vulnerability.asset_id == asset.id,
            Vulnerability.title == title,
            Vulnerability.status != "Verified",
        )
        .first()
    )
    if dup:
        dup.raw_evidence = raw_evidence or dup.raw_evidence
        dup.evidence_type = evidence_type
        recalculate_vulnerability_risk(db, dup)
        return dup

    vuln = Vulnerability(
        asset_id=asset.id,
        scan_job_id=scan_job_id,
        title=title,
        cve_or_cwe=cve_or_cwe,
        scanner_source=scanner_source,
        finding_kind=finding_kind,
        severity=severity,
        cvss_score=cvss_score,
        port_or_endpoint=port_or_endpoint,
        evidence_type=evidence_type,
        raw_evidence=raw_evidence,
        description=description,
        poc_steps=poc_steps,
        tester_name=tester_name,
        status="Open",
    )
    db.add(vuln)
    db.flush()

    ra = recalculate_vulnerability_risk(db, vuln)
    priority_map = {
        "Critical": "P1-Critical",
        "High": "P2-High",
        "Medium": "P3-Medium",
        "Low": "P4-Low",
    }
    due = (datetime.now(timezone.utc) + timedelta(days=ra.sla_days)).strftime("%Y-%m-%d")
    task = RemediationTask(
        vulnerability_id=vuln.id,
        title=f"Remediate: {title[:120]} ({asset.name})",
        assigned_to=asset.owner_team,
        priority=priority_map.get(ra.risk_level, "P2-High"),
        status="Open",
        due_date=due,
        fix_action_plan=(
            f"Apply security hardening on {asset.name} ({port_or_endpoint}) to mitigate {cve_or_cwe}, "
            f"attach verification evidence, and request Security Verification."
        ),
    )
    db.add(task)
    db.flush()
    append_audit_log(
        db,
        actor=actor,
        actor_role="system" if actor == "system" else "analyst",
        action="FINDING_INGESTED_AND_RISK_SCORED",
        entity_type="Vulnerability",
        entity_id=str(vuln.id),
        details=f"Ingested '{title}' on '{asset.name}' ({evidence_type}) -> {ra.risk_level} Risk {ra.residual_risk_score}/100.",
    )
    return vuln


def ensure_users_and_controls(db: Session) -> None:
    """Seed RBAC demo accounts and ISO 27001 controls."""
    default_users = [
        ("admin", "Aarav Menon (CISO Admin)", "admin@cybersentinel.local", "admin", "Admin@123!"),
        ("analyst", "Priya Nair (SecOps Analyst)", "analyst@cybersentinel.local", "analyst", "Analyst@123!"),
        ("auditor", "Vikram Rao (ISO Lead Auditor)", "auditor@cybersentinel.local", "auditor", "Auditor@123!"),
        ("owner", "Deepak Kumar (Infra Owner)", "owner@cybersentinel.local", "owner", "Owner@123!"),
    ]
    for uname, fname, email, role, pwd in default_users:
        if not db.query(User).filter(User.username == uname).first():
            db.add(User(
                username=uname,
                full_name=fname,
                email=email,
                role=role,
                password_hash=hash_password(pwd),
                auth_provider="local",
            ))
    ensure_iso_controls(db)
    db.commit()


def import_controlled_lab_dataset(db: Session, triggered_by: str = "admin") -> dict:
    """Populate the controlled 3-target lab environment (labeled SAMPLE_LAB_SIMULATION until live scan runs)."""
    ensure_users_and_controls(db)

    lab_assets = [
        {
            "name": "WinSrv-Finance-01",
            "asset_type": "server",
            "environment": "Demo-Windows-VM",
            "ip_or_url": "10.20.14.15",
            "os_or_stack": "Windows Server 2022 / ERP + SMB",
            "owner_team": "Finance Infrastructure",
            "business_criticality": 5,
            "confidentiality_weight": 5,
            "integrity_weight": 5,
            "availability_weight": 5,
            "exposure": "Internal-DMZ",
            "data_provenance": "LAB_SIMULATION",
        },
        {
            "name": "Ubuntu-API-GW-01",
            "asset_type": "api",
            "environment": "Demo-Ubuntu-VM",
            "ip_or_url": "10.20.14.22",
            "os_or_stack": "Ubuntu 24.04 LTS / Nginx + FastAPI",
            "owner_team": "Platform API Squad",
            "business_criticality": 5,
            "confidentiality_weight": 5,
            "integrity_weight": 5,
            "availability_weight": 4,
            "exposure": "Internet-Facing",
            "data_provenance": "LAB_SIMULATION",
        },
        {
            "name": "SentinelPay Test Web App",
            "asset_type": "website",
            "environment": "Demo-Vuln-App",
            "ip_or_url": "http://127.0.0.1:8099",
            "os_or_stack": "Python Flask Vulnerable Target App",
            "owner_team": "AppSec Engineering",
            "business_criticality": 4,
            "confidentiality_weight": 4,
            "integrity_weight": 5,
            "availability_weight": 4,
            "exposure": "Internet-Facing",
            "data_provenance": "ACTUAL_SCAN",
        },
        {
            "name": "Identity-SSO-Keycloak",
            "asset_type": "application",
            "environment": "Core-Auth",
            "ip_or_url": "https://sso.cybersentinel.local",
            "os_or_stack": "Keycloak 25 / PostgreSQL 16",
            "owner_team": "IAM Security Team",
            "business_criticality": 5,
            "confidentiality_weight": 5,
            "integrity_weight": 5,
            "availability_weight": 5,
            "exposure": "Internal-DMZ",
            "data_provenance": "USER_REGISTERED",
        },
    ]

    asset_map: dict[str, Asset] = {}
    for spec in lab_assets:
        existing = db.query(Asset).filter(Asset.name == spec["name"]).first()
        if not existing:
            existing = Asset(**spec)
            db.add(existing)
            db.flush()
        asset_map[spec["name"]] = existing

    imported = 0
    if db.query(Vulnerability).count() == 0:
        win_asset = asset_map["WinSrv-Finance-01"]
        ubuntu_asset = asset_map["Ubuntu-API-GW-01"]

        # 1. Sample Nmap XML for Windows VM
        job_nmap = ScanJob(
            scanner_tool="Nmap",
            target_label="10.20.14.15 (WinSrv-Finance-01)",
            status="Completed",
            evidence_type="SAMPLE_LAB_SIMULATION",
            raw_summary="Sample Nmap XML -sV --script vuln output from Controlled Windows VM simulation.",
            triggered_by=triggered_by,
        )
        db.add(job_nmap)
        db.flush()
        nmap_findings = parse_nmap_xml(SAMPLE_NMAP_WINDOWS_XML)
        for item in nmap_findings:
            ingest_finding(
                db,
                asset=win_asset,
                scan_job_id=job_nmap.id,
                title=item["title"],
                cve_or_cwe=item["cve_or_cwe"],
                scanner_source="Nmap",
                finding_kind="Automated",
                severity=item["severity"],
                cvss_score=item["cvss_score"],
                port_or_endpoint=item["port_or_endpoint"],
                evidence_type="SAMPLE_LAB_SIMULATION",
                raw_evidence=item["raw_evidence"],
                description=item["description"],
                actor=triggered_by,
            )
            imported += 1
        job_nmap.findings_imported = len(nmap_findings)

        # 2. Sample Greenbone XML for Windows VM
        job_gb = ScanJob(
            scanner_tool="Greenbone",
            target_label="10.20.14.15 (WinSrv-Finance-01)",
            status="Completed",
            evidence_type="SAMPLE_LAB_SIMULATION",
            raw_summary="Sample Greenbone GMP XML NVT report for Controlled Windows VM.",
            triggered_by=triggered_by,
        )
        db.add(job_gb)
        db.flush()
        gb_findings = parse_greenbone_xml(SAMPLE_GREENBONE_WINDOWS_XML)
        for item in gb_findings:
            ingest_finding(
                db,
                asset=win_asset,
                scan_job_id=job_gb.id,
                title=item["title"],
                cve_or_cwe=item["cve_or_cwe"],
                scanner_source="Greenbone",
                finding_kind="Automated",
                severity=item["severity"],
                cvss_score=item["cvss_score"],
                port_or_endpoint=item["port_or_endpoint"],
                evidence_type="SAMPLE_LAB_SIMULATION",
                raw_evidence=item["raw_evidence"],
                description=item["description"],
                actor=triggered_by,
            )
            imported += 1
        job_gb.findings_imported = len(gb_findings)

        # 3. Sample OWASP ZAP JSON for Ubuntu VM
        job_zap = ScanJob(
            scanner_tool="OWASP ZAP",
            target_label="10.20.14.22 (Ubuntu-API-GW-01)",
            status="Completed",
            evidence_type="SAMPLE_LAB_SIMULATION",
            raw_summary="Sample OWASP ZAP baseline JSON scan against Controlled Ubuntu VM API Gateway.",
            triggered_by=triggered_by,
        )
        db.add(job_zap)
        db.flush()
        zap_findings = parse_zap_json(SAMPLE_ZAP_UBUNTU_JSON)
        for item in zap_findings:
            ingest_finding(
                db,
                asset=ubuntu_asset,
                scan_job_id=job_zap.id,
                title=item["title"],
                cve_or_cwe=item["cve_or_cwe"],
                scanner_source="OWASP ZAP",
                finding_kind="Automated",
                severity=item["severity"],
                cvss_score=item["cvss_score"],
                port_or_endpoint=item["port_or_endpoint"],
                evidence_type="SAMPLE_LAB_SIMULATION",
                raw_evidence=item["raw_evidence"],
                description=item["description"],
                actor=triggered_by,
            )
            imported += 1
        job_zap.findings_imported = len(zap_findings)

        # 4. Manual VAPT Finding on Ubuntu VM
        vapt_vuln = ingest_finding(
            db,
            asset=ubuntu_asset,
            scan_job_id=None,
            title="Broken Object Level Authorization (IDOR) on Invoice API",
            cve_or_cwe="CWE-639",
            scanner_source="VAPT",
            finding_kind="VAPT",
            severity="Critical",
            cvss_score=9.4,
            port_or_endpoint="GET /api/v2/invoices/{id}",
            evidence_type="SAMPLE_LAB_SIMULATION",
            raw_evidence="HTTP 200 returned cross-tenant invoice JSON when altering X-User-Token sub=1042 to id=1001.",
            description="Authenticated user can retrieve arbitrary organization invoices by incrementing numeric invoice ID.",
            poc_steps="1. Authenticate as Tenant B user.\n2. Replay GET /api/v2/invoices/1001.\n3. Observe Tenant A PDF metadata returned.",
            tester_name="Priya Nair (OSCP VAPT Lead)",
            actor=triggered_by,
        )
        imported += 1

        # 5. Verified Identity baseline artifact so Audit Vault starts populated with 1 Verified item
        sso_vuln = ingest_finding(
            db,
            asset=asset_map["Identity-SSO-Keycloak"],
            scan_job_id=None,
            title="Legacy TLS 1.1 Fallback Enabled on Keycloak Edge Listener",
            cve_or_cwe="CWE-326",
            scanner_source="VAPT",
            finding_kind="VAPT",
            severity="Medium",
            cvss_score=5.5,
            port_or_endpoint="8443/tcp",
            evidence_type="SAMPLE_LAB_SIMULATION",
            raw_evidence="TLS 1.1 handshake completed during initial staging assessment; subsequently patched to TLS 1.3 only.",
            description="Staging SSO edge accepted TLS 1.1 before enforcement of TLS 1.2/1.3 hardening policy.",
            poc_steps="openssl s_client -connect sso.cybersentinel.local:8443 -tls1_1",
            tester_name="Aarav Menon",
            actor=triggered_by,
        )
        sso_vuln.status = "Verified"
        sso_vuln.verified_at = datetime.now(timezone.utc).replace(tzinfo=None)
        recalculate_vulnerability_risk(db, sso_vuln)
        sso_task = db.query(RemediationTask).filter(RemediationTask.vulnerability_id == sso_vuln.id).first()
        if sso_task:
            sso_task.status = "Verified"
            sso_task.verified_by = "auditor"
            sso_task.verification_notes = "Confirmed TLS 1.0/1.1 disabled; only TLS 1.2 AEAD & TLS 1.3 cipher suites accepted."
            ev_text = "openssl s_client -tls1_1 -> handshake failure (protocol version unsupported)"
            db.add(AuditEvidence(
                remediation_task_id=sso_task.id,
                control_code="A.8.24",
                artifact_name="keycloak-tls13-verification.txt",
                artifact_summary=ev_text,
                sha256_hash=hashlib.sha256(ev_text.encode()).hexdigest(),
                evidence_origin="SAMPLE_LAB_SIMULATION",
                uploaded_by="auditor",
            ))
        imported += 1

    db.commit()
    return {"assets_ready": len(asset_map), "findings_seeded": imported}
