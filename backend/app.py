"""CyberSentinel GRC — Unified Cybersecurity Risk & Compliance Management FastAPI Server."""

from __future__ import annotations

import csv
import hashlib
import io
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Optional

from fastapi import Depends, FastAPI, File, Form, Header, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.ai_engine import analyze_security_document, get_ai_status, run_sarvam_chat
from backend.auth import (
    create_access_token,
    get_auth_config,
    get_current_user,
    hash_password,
    require_roles,
    verify_password,
)
from backend.compliance_engine import compute_compliance_summary, ensure_iso_controls
from backend.config import FRONTEND_DIST
from backend.database import Base, engine, get_db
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
from backend.pdf_report import build_executive_pdf
from backend.risk_engine import calculate_risk_metrics
from backend.scanners.greenbone_parser import parse_greenbone_xml
from backend.scanners.lab_demo_data import LAB_ENVIRONMENT_TOPOLOGY
from backend.scanners.nmap_parser import parse_nmap_xml, probe_authorized_local_ports
from backend.scanners.zap_parser import (
    parse_zap_json,
    parse_zap_xml,
    run_authorized_http_passive_scan,
)
from backend.seed import (
    append_audit_log,
    ensure_users_and_controls,
    import_controlled_lab_dataset,
    ingest_finding,
    recalculate_vulnerability_risk,
)

Base.metadata.create_all(bind=engine)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Initialize users, ISO 27001 controls, and controlled demonstration environment on boot."""
    from sqlalchemy import text
    from backend.config import BASE_DIR
    from backend.database import SessionLocal

    if engine.dialect.name == "postgresql":
        views_sql = (BASE_DIR / "deploy" / "postgres" / "grafana_views.sql").read_text(encoding="utf-8")
        with engine.begin() as conn:
            for stmt in views_sql.split(";"):
                if stmt.strip() and not stmt.strip().startswith("--"):
                    conn.execute(text(stmt))

    db = SessionLocal()
    try:
        import_controlled_lab_dataset(db, triggered_by="system")
    finally:
        db.close()
    yield


app = FastAPI(
    title="CyberSentinel GRC API",
    description="Unified Vulnerability, VAPT, Business Risk & ISO 27001 Compliance Management Platform",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ---------------------------------------------------------------------------
# Pydantic Schemas
# ---------------------------------------------------------------------------

class LoginRequest(BaseModel):
    username: str
    password: str


class RegisterRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=60)
    full_name: str = Field(..., min_length=2, max_length=120)
    email: str
    password: str = Field(..., min_length=6)
    role: str = "analyst"


class AssetCreate(BaseModel):
    name: str = Field(..., min_length=2, max_length=140)
    asset_type: str = "server"
    environment: str = "Production"
    ip_or_url: str
    os_or_stack: str = "Linux / Nginx"
    owner_team: str = "Security Operations"
    business_criticality: int = Field(4, ge=1, le=5)
    confidentiality_weight: int = Field(4, ge=1, le=5)
    integrity_weight: int = Field(4, ge=1, le=5)
    availability_weight: int = Field(4, ge=1, le=5)
    exposure: str = "Internet-Facing"


class VaptCreate(BaseModel):
    asset_id: int
    title: str = Field(..., min_length=4, max_length=220)
    cve_or_cwe: str = "CWE-79"
    severity: str = "High"
    cvss_score: float = Field(7.5, ge=0.1, le=10.0)
    port_or_endpoint: str = "/api/v1/resource"
    description: str
    poc_steps: str = ""
    raw_evidence: str = ""
    tester_name: str = "Security VAPT Engineer"


class LiveScanRequest(BaseModel):
    asset_id: Optional[int] = None
    target_url: str = "http://127.0.0.1:8099"
    ports: list[int] = [8099, 8000, 5432, 8080]


class VulnerabilityStatusUpdate(BaseModel):
    status: str  # Open | In Progress | Remediated | Verified | False Positive


class RiskSimulateRequest(BaseModel):
    asset_id: Optional[int] = None
    severity: str = "Critical"
    cvss_score: float = Field(9.1, ge=1.0, le=10.0)
    business_criticality: int = Field(5, ge=1, le=5)
    exposure: str = "Internet-Facing"
    likelihood_override: Optional[float] = Field(None, ge=1.0, le=5.0)
    impact_override: Optional[float] = Field(None, ge=1.0, le=5.0)
    vuln_title: str = "Simulated Zero-Day Exposure"


class RemediationCreate(BaseModel):
    vulnerability_id: int
    title: str
    assigned_to: str = "Platform Engineering"
    priority: str = "P1-Critical"
    due_date: str
    fix_action_plan: str


class RemediationUpdate(BaseModel):
    status: str  # Open | In Progress | Fixed | Verified
    verification_notes: str = ""
    evidence_summary: Optional[str] = None
    evidence_name: Optional[str] = None


class EvidenceCreate(BaseModel):
    remediation_task_id: Optional[int] = None
    control_code: str = "A.8.8"
    artifact_name: str
    artifact_summary: str
    evidence_origin: str = "MANUAL_VERIFICATION"


class AiChatRequest(BaseModel):
    message: str = Field(..., min_length=2, max_length=2000)
    language: str = "en-IN"  # en-IN | ta-IN | hi-IN


# ---------------------------------------------------------------------------
# Serializers & Helpers
# ---------------------------------------------------------------------------

def _serialize_finding(db: Session, v: Vulnerability) -> dict:
    asset = db.get(Asset, v.asset_id)
    ra = db.query(RiskAssessment).filter(RiskAssessment.vulnerability_id == v.id).first()
    controls = [m.iso_control.control_code for m in v.control_mappings if m.iso_control]
    control_details = [
        {"code": m.iso_control.control_code, "title": m.iso_control.title, "rationale": m.mapping_rationale}
        for m in v.control_mappings
        if m.iso_control
    ]
    return {
        "id": v.id,
        "asset_id": v.asset_id,
        "asset_name": asset.name if asset else "Unknown",
        "asset_type": asset.asset_type if asset else "server",
        "asset_criticality": asset.business_criticality if asset else 3,
        "asset_exposure": asset.exposure if asset else "Internal-DMZ",
        "title": v.title,
        "cve_or_cwe": v.cve_or_cwe,
        "scanner_source": v.scanner_source,
        "finding_kind": v.finding_kind,
        "severity": v.severity,
        "cvss_score": v.cvss_score,
        "port_or_endpoint": v.port_or_endpoint,
        "evidence_type": v.evidence_type,
        "raw_evidence": v.raw_evidence,
        "description": v.description,
        "poc_steps": v.poc_steps,
        "tester_name": v.tester_name,
        "status": v.status,
        "detected_at": v.detected_at.isoformat(),
        "likelihood_score": ra.likelihood_score if ra else 3.0,
        "impact_score": ra.impact_score if ra else 3.0,
        "inherent_risk_score": ra.inherent_risk_score if ra else 50.0,
        "residual_risk_score": ra.residual_risk_score if ra else 50.0,
        "risk_level": ra.risk_level if ra else v.severity,
        "sla_days": ra.sla_days if ra else 7,
        "business_narrative": ra.business_narrative if ra else "",
        "control_codes": controls,
        "control_details": control_details,
    }


def _build_dashboard_payload(db: Session) -> dict:
    assets = db.query(Asset).all()
    vulns = db.query(Vulnerability).order_by(Vulnerability.id.desc()).all()
    assessments = db.query(RiskAssessment).all()
    tasks = db.query(RemediationTask).all()
    compliance = compute_compliance_summary(db)

    active_vulns = [v for v in vulns if v.status not in ("Verified", "False Positive")]
    critical_count = sum(1 for v in active_vulns if v.severity == "Critical")

    asset_risk_scores: dict[int, float] = {}
    for a in assets:
        a_ra = [r.residual_risk_score for r in assessments if r.asset_id == a.id and r.residual_risk_score > 0]
        asset_risk_scores[a.id] = round(max(a_ra) if a_ra else 8.0, 1)

    high_risk_assets = sum(1 for score in asset_risk_scores.values() if score >= 58.0)

    active_scores = [
        r.residual_risk_score
        for r in assessments
        if (v := db.get(Vulnerability, r.vulnerability_id)) and v.status not in ("Verified", "False Positive")
    ]
    overall_risk = round(sum(active_scores) / len(active_scores), 1) if active_scores else 10.0

    sev_dist = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    for v in active_vulns:
        sev_dist[v.severity if v.severity in sev_dist else "Medium"] += 1

    open_remediations = sum(1 for t in tasks if t.status != "Verified")

    serialized_recent = [_serialize_finding(db, v) for v in vulns[:10]]
    provenance_counts = {
        "actual_scan_findings": sum(1 for v in vulns if v.evidence_type == "ACTUAL_SCAN_EVIDENCE"),
        "lab_simulation_findings": sum(1 for v in vulns if v.evidence_type != "ACTUAL_SCAN_EVIDENCE"),
    }

    return {
        "kpis": {
            "total_assets": len(assets),
            "critical_vulnerabilities": critical_count,
            "high_risk_assets": high_risk_assets,
            "overall_risk_score": overall_risk,
            "compliance_percentage": compliance["compliance_percentage"],
            "open_remediations": open_remediations,
            "total_active_findings": len(active_vulns),
            "verified_fixes": sum(1 for v in vulns if v.status == "Verified"),
        },
        "severity_distribution": sev_dist,
        "provenance_counts": provenance_counts,
        "recent_findings": serialized_recent,
        "asset_risk_breakdown": [
            {
                "id": a.id,
                "name": a.name,
                "asset_type": a.asset_type,
                "criticality": a.business_criticality,
                "risk_score": asset_risk_scores.get(a.id, 8.0),
                "exposure": a.exposure,
                "provenance": a.data_provenance,
            }
            for a in assets
        ],
    }


# ---------------------------------------------------------------------------
# Phase 1: Auth & User Management
# ---------------------------------------------------------------------------

@app.get("/api/health")
def health(db: Session = Depends(get_db)) -> dict:
    return {
        "status": "ok",
        "platform": "CyberSentinel GRC",
        "assets": db.query(Asset).count(),
        "auth": get_auth_config(),
    }


@app.get("/api/auth/config")
def auth_config() -> dict:
    return get_auth_config()


@app.post("/api/auth/login")
def login(body: LoginRequest, db: Session = Depends(get_db)) -> dict:
    user = db.query(User).filter(User.username == body.username, User.is_active.is_(True)).first()
    if not user or not verify_password(body.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid username or password")
    token = create_access_token(user)
    append_audit_log(
        db,
        actor=user.username,
        actor_role=user.role,
        action="USER_LOGIN",
        entity_type="User",
        entity_id=str(user.id),
        details=f"Authenticated via {user.auth_provider} session token.",
    )
    db.commit()
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": {
            "id": user.id,
            "username": user.username,
            "full_name": user.full_name,
            "email": user.email,
            "role": user.role,
            "auth_provider": user.auth_provider,
        },
    }


@app.post("/api/auth/register")
def register(body: RegisterRequest, db: Session = Depends(get_db)) -> dict:
    if db.query(User).filter((User.username == body.username) | (User.email == body.email)).first():
        raise HTTPException(status_code=409, detail="Username or email already registered")
    safe_role = body.role if body.role in ("analyst", "auditor", "owner") else "analyst"
    user = User(
        username=body.username,
        full_name=body.full_name,
        email=body.email,
        role=safe_role,
        password_hash=hash_password(body.password),
        auth_provider="local",
    )
    db.add(user)
    db.flush()
    append_audit_log(
        db,
        actor=user.username,
        actor_role=user.role,
        action="USER_REGISTERED",
        entity_type="User",
        entity_id=str(user.id),
        details=f"Registered account with role '{safe_role}'.",
    )
    db.commit()
    return {"id": user.id, "username": user.username, "role": user.role, "access_token": create_access_token(user)}


@app.get("/api/auth/me")
def me(user: User = Depends(get_current_user)) -> dict:
    return {
        "id": user.id,
        "username": user.username,
        "full_name": user.full_name,
        "email": user.email,
        "role": user.role,
        "auth_provider": user.auth_provider,
    }


@app.get("/api/users")
def list_users(db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> list[dict]:
    return [
        {
            "id": u.id,
            "username": u.username,
            "full_name": u.full_name,
            "email": u.email,
            "role": u.role,
            "auth_provider": u.auth_provider,
        }
        for u in db.query(User).all()
    ]


# ---------------------------------------------------------------------------
# Phase 9: Dashboard
# ---------------------------------------------------------------------------

@app.get("/api/dashboard")
def get_dashboard(db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> dict:
    return _build_dashboard_payload(db)


# ---------------------------------------------------------------------------
# Phase 2: Asset Management
# ---------------------------------------------------------------------------

@app.get("/api/assets")
def list_assets(db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> list[dict]:
    assets = db.query(Asset).order_by(Asset.business_criticality.desc(), Asset.id.asc()).all()
    out = []
    for a in assets:
        active = [v for v in a.vulnerabilities if v.status not in ("Verified", "False Positive")]
        scores = [
            ra.residual_risk_score
            for ra in a.risk_assessments
            if ra.vulnerability and ra.vulnerability.status not in ("Verified", "False Positive")
        ]
        out.append({
            "id": a.id,
            "name": a.name,
            "asset_type": a.asset_type,
            "environment": a.environment,
            "ip_or_url": a.ip_or_url,
            "os_or_stack": a.os_or_stack,
            "owner_team": a.owner_team,
            "business_criticality": a.business_criticality,
            "confidentiality_weight": a.confidentiality_weight,
            "integrity_weight": a.integrity_weight,
            "availability_weight": a.availability_weight,
            "exposure": a.exposure,
            "data_provenance": a.data_provenance,
            "open_vulnerabilities": len(active),
            "highest_risk_score": round(max(scores) if scores else 8.0, 1),
        })
    return out


@app.post("/api/assets")
def create_asset(
    body: AssetCreate,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("admin", "analyst")),
) -> dict:
    if db.query(Asset).filter(Asset.name == body.name).first():
        raise HTTPException(status_code=409, detail=f"Asset '{body.name}' already exists")
    asset = Asset(**body.model_dump(), data_provenance="USER_REGISTERED")
    db.add(asset)
    db.flush()
    append_audit_log(
        db,
        actor=user.username,
        actor_role=user.role,
        action="ASSET_REGISTERED",
        entity_type="Asset",
        entity_id=str(asset.id),
        details=f"Registered {asset.asset_type} '{asset.name}' ({asset.ip_or_url}) with criticality {asset.business_criticality}/5.",
    )
    db.commit()
    return {"id": asset.id, "name": asset.name, "status": "created"}


@app.delete("/api/assets/{asset_id}")
def delete_asset(
    asset_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("admin")),
) -> dict:
    asset = db.get(Asset, asset_id)
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found")
    name = asset.name
    db.delete(asset)
    append_audit_log(
        db,
        actor=user.username,
        actor_role=user.role,
        action="ASSET_DELETED",
        entity_type="Asset",
        entity_id=str(asset_id),
        details=f"Removed asset '{name}'.",
    )
    db.commit()
    return {"deleted": True, "name": name}


# ---------------------------------------------------------------------------
# Phase 3 & 4: Vulnerability Scanner Integration & VAPT Findings
# ---------------------------------------------------------------------------

@app.get("/api/scans")
def list_scans(db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> list[dict]:
    jobs = db.query(ScanJob).order_by(ScanJob.id.desc()).all()
    return [
        {
            "id": j.id,
            "scanner_tool": j.scanner_tool,
            "target_label": j.target_label,
            "status": j.status,
            "evidence_type": j.evidence_type,
            "findings_imported": j.findings_imported,
            "raw_summary": j.raw_summary,
            "triggered_by": j.triggered_by,
            "created_at": j.created_at.isoformat(),
        }
        for j in jobs
    ]


@app.post("/api/scans/upload")
async def upload_scan_report(
    scanner_type: str = Form(...),  # nmap_xml | greenbone_xml | zap_json | zap_xml
    asset_id: int = Form(...),
    evidence_label: str = Form("ACTUAL_SCAN_EVIDENCE"),
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("admin", "analyst")),
) -> dict:
    asset = db.get(Asset, asset_id)
    if not asset:
        raise HTTPException(status_code=404, detail="Target asset not found")

    raw_bytes = await file.read()
    text = raw_bytes.decode("utf-8", errors="replace")
    try:
        if scanner_type == "nmap_xml":
            parsed = parse_nmap_xml(text)
            tool_name = "Nmap"
        elif scanner_type == "greenbone_xml":
            parsed = parse_greenbone_xml(text)
            tool_name = "Greenbone"
        elif scanner_type == "zap_json":
            parsed = parse_zap_json(text)
            tool_name = "OWASP ZAP"
        elif scanner_type == "zap_xml":
            parsed = parse_zap_xml(text)
            tool_name = "OWASP ZAP"
        else:
            raise HTTPException(status_code=400, detail=f"Unsupported scanner_type '{scanner_type}'")
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Failed parsing {scanner_type} report: {exc}") from exc

    ev_type = "ACTUAL_SCAN_EVIDENCE" if evidence_label == "ACTUAL_SCAN_EVIDENCE" else "SAMPLE_LAB_SIMULATION"
    job = ScanJob(
        scanner_tool=tool_name,
        target_label=f"{asset.name} ({file.filename})",
        status="Completed",
        evidence_type=ev_type,
        findings_imported=len(parsed),
        raw_summary=f"Uploaded {file.filename} ({len(raw_bytes)} bytes) parsed by {tool_name} parser.",
        triggered_by=user.username,
    )
    db.add(job)
    db.flush()

    created_ids = []
    for item in parsed:
        v = ingest_finding(
            db,
            asset=asset,
            scan_job_id=job.id,
            title=item["title"],
            cve_or_cwe=item["cve_or_cwe"],
            scanner_source=tool_name,
            finding_kind="Automated",
            severity=item["severity"],
            cvss_score=item["cvss_score"],
            port_or_endpoint=item["port_or_endpoint"],
            evidence_type=ev_type,
            raw_evidence=item["raw_evidence"],
            description=item["description"],
            actor=user.username,
        )
        created_ids.append(v.id)

    db.commit()
    return {
        "scan_job_id": job.id,
        "scanner": tool_name,
        "imported_count": len(created_ids),
        "finding_ids": created_ids,
        "evidence_type": ev_type,
    }


@app.post("/api/scans/run-live")
def run_live_local_scan(
    body: LiveScanRequest,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("admin", "analyst")),
) -> dict:
    """Execute a REAL non-destructive passive HTTP + TCP probe against an authorized localhost target."""
    asset = db.get(Asset, body.asset_id) if body.asset_id else None
    if not asset:
        asset = db.query(Asset).filter(Asset.ip_or_url.contains("127.0.0.1")).first()
    if not asset:
        asset = Asset(
            name="SentinelPay Test Web App",
            asset_type="website",
            environment="Demo-Vuln-App",
            ip_or_url=body.target_url,
            os_or_stack="Localhost HTTP Target",
            owner_team="AppSec Engineering",
            business_criticality=4,
            confidentiality_weight=4,
            integrity_weight=5,
            availability_weight=4,
            exposure="Internet-Facing",
            data_provenance="ACTUAL_SCAN",
        )
        db.add(asset)
        db.flush()

    collected = []
    scan_errors = []
    try:
        collected.extend(run_authorized_http_passive_scan(body.target_url))
    except Exception as exc:
        scan_errors.append(f"HTTP probe note: {exc}")

    try:
        collected.extend(probe_authorized_local_ports("127.0.0.1", body.ports))
    except Exception as exc:
        scan_errors.append(f"TCP probe note: {exc}")

    if not collected:
        raise HTTPException(
            status_code=503,
            detail=f"Target '{body.target_url}' is offline or unreachable. Start lab/vuln_demo_app.py on port 8099 first. {'; '.join(scan_errors)}",
        )

    job = ScanJob(
        scanner_tool="Live HTTP/TCP Probe",
        target_label=f"{asset.name} -> {body.target_url}",
        status="Completed",
        evidence_type="ACTUAL_SCAN_EVIDENCE",
        findings_imported=len(collected),
        raw_summary=f"Live authorized passive HTTP + localhost TCP check captured {len(collected)} measured findings.",
        triggered_by=user.username,
    )
    db.add(job)
    db.flush()

    created_ids = []
    for item in collected:
        v = ingest_finding(
            db,
            asset=asset,
            scan_job_id=job.id,
            title=item["title"],
            cve_or_cwe=item["cve_or_cwe"],
            scanner_source=item["scanner_source"],
            finding_kind="Automated",
            severity=item["severity"],
            cvss_score=item["cvss_score"],
            port_or_endpoint=item["port_or_endpoint"],
            evidence_type="ACTUAL_SCAN_EVIDENCE",
            raw_evidence=item["raw_evidence"],
            description=item["description"],
            actor=user.username,
        )
        created_ids.append(v.id)

    db.commit()
    return {
        "scan_job_id": job.id,
        "evidence_type": "ACTUAL_SCAN_EVIDENCE",
        "imported_count": len(created_ids),
        "finding_ids": created_ids,
        "target": body.target_url,
    }


@app.get("/api/vulnerabilities")
def list_vulnerabilities(
    severity: Optional[str] = None,
    status: Optional[str] = None,
    finding_kind: Optional[str] = None,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> list[dict]:
    q = db.query(Vulnerability)
    if severity:
        q = q.filter(Vulnerability.severity == severity)
    if status:
        q = q.filter(Vulnerability.status == status)
    if finding_kind:
        q = q.filter(Vulnerability.finding_kind == finding_kind)
    return [_serialize_finding(db, v) for v in q.order_by(Vulnerability.id.desc()).all()]


@app.post("/api/vapt")
def create_vapt_finding(
    body: VaptCreate,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("admin", "analyst")),
) -> dict:
    asset = db.get(Asset, body.asset_id)
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found")
    v = ingest_finding(
        db,
        asset=asset,
        scan_job_id=None,
        title=body.title,
        cve_or_cwe=body.cve_or_cwe,
        scanner_source="VAPT",
        finding_kind="VAPT",
        severity=body.severity,
        cvss_score=body.cvss_score,
        port_or_endpoint=body.port_or_endpoint,
        evidence_type="ACTUAL_SCAN_EVIDENCE",
        raw_evidence=body.raw_evidence or body.poc_steps,
        description=body.description,
        poc_steps=body.poc_steps,
        tester_name=body.tester_name,
        actor=user.username,
    )
    db.commit()
    return _serialize_finding(db, v)


@app.patch("/api/vulnerabilities/{vuln_id}/status")
def update_vulnerability_status(
    vuln_id: int,
    body: VulnerabilityStatusUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("admin", "analyst", "auditor")),
) -> dict:
    v = db.get(Vulnerability, vuln_id)
    if not v:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    v.status = body.status
    if body.status == "Verified":
        v.verified_at = datetime.now(timezone.utc).replace(tzinfo=None)
    recalculate_vulnerability_risk(db, v)
    append_audit_log(
        db,
        actor=user.username,
        actor_role=user.role,
        action="VULNERABILITY_STATUS_UPDATED",
        entity_type="Vulnerability",
        entity_id=str(v.id),
        details=f"Transitioned '{v.title}' to '{body.status}' and recalculated business risk.",
    )
    db.commit()
    return _serialize_finding(db, v)


# ---------------------------------------------------------------------------
# Phase 5 & 6: Risk Engine & ISO 27001 Compliance
# ---------------------------------------------------------------------------

@app.get("/api/risks")
def list_risk_assessments(db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> list[dict]:
    items = db.query(RiskAssessment).order_by(RiskAssessment.residual_risk_score.desc()).all()
    out = []
    for ra in items:
        v = ra.vulnerability
        a = ra.asset
        controls = [m.iso_control.control_code for m in v.control_mappings if m.iso_control] if v else []
        out.append({
            "id": ra.id,
            "vulnerability_id": ra.vulnerability_id,
            "vuln_title": v.title if v else "Finding",
            "vuln_status": v.status if v else "Open",
            "asset_name": a.name if a else "Asset",
            "asset_criticality": a.business_criticality if a else 3,
            "likelihood_score": ra.likelihood_score,
            "impact_score": ra.impact_score,
            "exposure_multiplier": ra.exposure_multiplier,
            "inherent_risk_score": ra.inherent_risk_score,
            "residual_risk_score": ra.residual_risk_score,
            "risk_level": ra.risk_level,
            "sla_days": ra.sla_days,
            "control_codes": controls,
            "business_narrative": ra.business_narrative,
            "evidence_type": v.evidence_type if v else "SAMPLE_LAB_SIMULATION",
        })
    return out


@app.post("/api/risks/simulate")
def simulate_business_risk(body: RiskSimulateRequest, db: Session = Depends(get_db)) -> dict:
    """Interactive what-if simulator showing how Business Criticality & Exposure transform raw CVSS into Org Risk."""
    asset = db.get(Asset, body.asset_id) if body.asset_id else None
    asset_name = asset.name if asset else "Selected Target Asset"
    asset_type = asset.asset_type if asset else "server"
    result = calculate_risk_metrics(
        asset_name=asset_name,
        asset_type=asset_type,
        business_criticality=body.business_criticality,
        confidentiality_weight=asset.confidentiality_weight if asset else body.business_criticality,
        integrity_weight=asset.integrity_weight if asset else body.business_criticality,
        availability_weight=asset.availability_weight if asset else body.business_criticality,
        exposure=body.exposure,
        vuln_title=body.vuln_title,
        severity=body.severity,
        cvss_score=body.cvss_score,
        vuln_status="Open",
        control_codes=["A.8.8", "A.8.20"],
        likelihood_override=body.likelihood_override,
        impact_override=body.impact_override,
    )
    return {**result, "simulation_note": "SIMULATED_WHAT_IF_MODEL"}


@app.get("/api/compliance/iso27001")
def get_iso_compliance(db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> dict:
    return compute_compliance_summary(db)


# ---------------------------------------------------------------------------
# Phase 7 & 8: Remediation Workflow, SHA-256 Evidence Vault & Audit Trail
# ---------------------------------------------------------------------------

@app.get("/api/remediations")
def list_remediations(db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> list[dict]:
    tasks = db.query(RemediationTask).order_by(RemediationTask.id.desc()).all()
    out = []
    for t in tasks:
        v = t.vulnerability
        a = v.asset if v else None
        controls = [m.iso_control.control_code for m in v.control_mappings if m.iso_control] if v else []
        out.append({
            "id": t.id,
            "vulnerability_id": t.vulnerability_id,
            "vuln_title": v.title if v else "",
            "asset_name": a.name if a else "",
            "severity": v.severity if v else "Medium",
            "title": t.title,
            "assigned_to": t.assigned_to,
            "priority": t.priority,
            "status": t.status,
            "due_date": t.due_date,
            "fix_action_plan": t.fix_action_plan,
            "verification_notes": t.verification_notes,
            "verified_by": t.verified_by,
            "control_codes": controls,
            "evidence_count": len(t.evidence_items),
        })
    return out


@app.post("/api/remediations")
def create_remediation(
    body: RemediationCreate,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("admin", "analyst")),
) -> dict:
    v = db.get(Vulnerability, body.vulnerability_id)
    if not v:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    task = RemediationTask(**body.model_dump(), status="Open")
    db.add(task)
    db.flush()
    append_audit_log(
        db,
        actor=user.username,
        actor_role=user.role,
        action="REMEDIATION_ASSIGNED",
        entity_type="RemediationTask",
        entity_id=str(task.id),
        details=f"Assigned remediation '{task.title}' to {task.assigned_to} (SLA {task.due_date}).",
    )
    db.commit()
    return {"id": task.id, "status": task.status}


@app.patch("/api/remediations/{task_id}")
def update_remediation(
    task_id: int,
    body: RemediationUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("admin", "analyst", "auditor", "owner")),
) -> dict:
    task = db.get(RemediationTask, task_id)
    if not task:
        raise HTTPException(status_code=404, detail="Remediation task not found")

    if body.status == "Verified" and user.role == "owner":
        raise HTTPException(status_code=403, detail="Only Admin, Security Analyst, or Auditor can verify fixes.")

    task.status = body.status
    task.verification_notes = body.verification_notes or task.verification_notes
    task.updated_at = datetime.now(timezone.utc).replace(tzinfo=None)

    vuln = db.get(Vulnerability, task.vulnerability_id)
    if vuln:
        if body.status == "Verified":
            task.verified_by = user.username
            vuln.status = "Verified"
            vuln.verified_at = datetime.now(timezone.utc).replace(tzinfo=None)
        elif body.status == "Fixed":
            vuln.status = "Remediated"
        elif body.status == "In Progress":
            vuln.status = "In Progress"
        else:
            vuln.status = "Open"
        recalculate_vulnerability_risk(db, vuln)

    if body.evidence_summary:
        digest = hashlib.sha256(body.evidence_summary.encode("utf-8")).hexdigest()
        first_ctrl = "A.8.8"
        if vuln and vuln.control_mappings and vuln.control_mappings[0].iso_control:
            first_ctrl = vuln.control_mappings[0].iso_control.control_code
        db.add(AuditEvidence(
            remediation_task_id=task.id,
            control_code=first_ctrl,
            artifact_name=body.evidence_name or f"remediation-{task.id}-proof.txt",
            artifact_summary=body.evidence_summary,
            sha256_hash=digest,
            evidence_origin="FIX_VERIFICATION_EVIDENCE",
            uploaded_by=user.username,
        ))

    append_audit_log(
        db,
        actor=user.username,
        actor_role=user.role,
        action=f"REMEDIATION_{body.status.upper().replace(' ', '_')}",
        entity_type="RemediationTask",
        entity_id=str(task.id),
        details=f"Task #{task.id} transitioned to '{body.status}'. Notes: {body.verification_notes or 'n/a'}",
    )
    db.commit()
    return {
        "id": task.id,
        "status": task.status,
        "vulnerability_status": vuln.status if vuln else "Unknown",
        "compliance": compute_compliance_summary(db)["compliance_percentage"],
    }


@app.get("/api/audit/evidence")
def list_evidence(db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> list[dict]:
    items = db.query(AuditEvidence).order_by(AuditEvidence.id.desc()).all()
    return [
        {
            "id": e.id,
            "remediation_task_id": e.remediation_task_id,
            "control_code": e.control_code,
            "artifact_name": e.artifact_name,
            "artifact_summary": e.artifact_summary,
            "sha256_hash": e.sha256_hash,
            "evidence_origin": e.evidence_origin,
            "uploaded_by": e.uploaded_by,
            "created_at": e.created_at.isoformat(),
        }
        for e in items
    ]


@app.post("/api/audit/evidence")
def add_evidence(
    body: EvidenceCreate,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("admin", "analyst", "auditor", "owner")),
) -> dict:
    digest = hashlib.sha256(f"{body.artifact_name}:{body.artifact_summary}".encode("utf-8")).hexdigest()
    ev = AuditEvidence(
        remediation_task_id=body.remediation_task_id,
        control_code=body.control_code,
        artifact_name=body.artifact_name,
        artifact_summary=body.artifact_summary,
        sha256_hash=digest,
        evidence_origin=body.evidence_origin,
        uploaded_by=user.username,
    )
    db.add(ev)
    db.flush()
    append_audit_log(
        db,
        actor=user.username,
        actor_role=user.role,
        action="AUDIT_EVIDENCE_STORED",
        entity_type="AuditEvidence",
        entity_id=str(ev.id),
        details=f"Stored '{ev.artifact_name}' for {ev.control_code} (SHA-256 {digest[:16]}...).",
    )
    db.commit()
    return {"id": ev.id, "sha256_hash": digest}


@app.get("/api/audit/logs")
def list_audit_logs(db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> list[dict]:
    logs = db.query(AuditLog).order_by(AuditLog.id.desc()).limit(100).all()
    return [
        {
            "id": l.id,
            "actor": l.actor,
            "actor_role": l.actor_role,
            "action": l.action,
            "entity_type": l.entity_type,
            "entity_id": l.entity_id,
            "details": l.details,
            "entry_hash": l.entry_hash,
            "created_at": l.created_at.isoformat(),
        }
        for l in logs
    ]


# ---------------------------------------------------------------------------
# Phase 10: PDF Reporting, CSV Export & Controlled Lab Topology
# ---------------------------------------------------------------------------

@app.get("/api/reports/pdf")
def download_pdf_report(db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> Response:
    dash = _build_dashboard_payload(db)
    findings = [_serialize_finding(db, v) for v in db.query(Vulnerability).order_by(Vulnerability.id.desc()).all()]
    compliance = compute_compliance_summary(db)
    rems = list_remediations(db, user)
    pdf_bytes = build_executive_pdf(dash, findings, compliance["controls"], rems)
    append_audit_log(
        db,
        actor=user.username,
        actor_role=user.role,
        action="EXECUTIVE_PDF_GENERATED",
        entity_type="Report",
        entity_id="executive-pdf",
        details="Generated Executive Risk & ISO 27001 PDF Report.",
    )
    db.commit()
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": 'attachment; filename="CyberSentinel_GRC_Executive_Report.pdf"'},
    )


@app.get("/api/reports/findings.csv")
def download_csv(db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> Response:
    findings = [_serialize_finding(db, v) for v in db.query(Vulnerability).order_by(Vulnerability.id.desc()).all()]
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "ID", "Asset", "Severity", "CVSS", "Residual Risk", "Risk Level",
        "ISO Controls", "Scanner", "Provenance", "Status", "Title", "Narrative",
    ])
    for f in findings:
        writer.writerow([
            f["id"], f["asset_name"], f["severity"], f["cvss_score"], f["residual_risk_score"],
            f["risk_level"], "|".join(f["control_codes"]), f["scanner_source"],
            f["evidence_type"], f["status"], f["title"], f["business_narrative"],
        ])
    return Response(
        content=buf.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="cybersentinel_findings_risk.csv"'},
    )


@app.get("/api/lab/topology")
def get_lab_topology(db: Session = Depends(get_db)) -> dict:
    return LAB_ENVIRONMENT_TOPOLOGY


@app.post("/api/lab/reset")
def reset_lab_environment(
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("admin", "analyst")),
) -> dict:
    """Restore clean baseline lab dataset cleanly."""
    db.query(AuditEvidence).delete()
    db.query(RemediationTask).delete()
    db.query(RiskAssessment).delete()
    db.query(Vulnerability).delete()
    db.query(ScanJob).delete()
    db.query(Asset).delete()
    db.commit()
    ensure_iso_controls(db)
    ensure_users_and_controls(db)
    res = import_controlled_lab_dataset(db, triggered_by=user.username)
    append_audit_log(
        db,
        actor=user.username,
        actor_role=user.role,
        action="CONTROLLED_LAB_RESET",
        entity_type="Lab",
        entity_id="demo-env",
        details="Reset controlled lab assets and sample simulation baseline.",
    )
    db.commit()
    return res


# ---------------------------------------------------------------------------
# AI Engine (Sarvam AI Chat API + Document Intelligence) & Grafana Metrics
# ---------------------------------------------------------------------------

@app.get("/api/ai/status")
def ai_status(x_sarvam_api_key: Optional[str] = Header(default=None)) -> dict:
    return get_ai_status(x_sarvam_api_key)


@app.post("/api/ai/chat")
def ai_chat(
    body: AiChatRequest,
    x_sarvam_api_key: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict:
    result = run_sarvam_chat(
        db,
        message=body.message,
        language=body.language,
        api_key_override=x_sarvam_api_key,
    )
    append_audit_log(
        db,
        actor=user.username,
        actor_role=user.role,
        action="SARVAM_AI_COPILOT_QUERY",
        entity_type="AIEngine",
        entity_id=result["inference_mode"],
        details=f"Queried AI Copilot ({body.language}): {body.message[:120]}",
    )
    db.commit()
    return result


@app.post("/api/ai/document")
async def ai_document_analyze(
    language: str = Form("en-IN"),
    save_evidence: bool = Form(True),
    file: UploadFile = File(...),
    x_sarvam_api_key: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("admin", "analyst", "auditor")),
) -> dict:
    raw_bytes = await file.read()
    res = analyze_security_document(
        db,
        filename=file.filename or "document.txt",
        raw_bytes=raw_bytes,
        language=language,
        save_evidence=save_evidence,
        actor=user.username,
        api_key_override=x_sarvam_api_key,
    )
    append_audit_log(
        db,
        actor=user.username,
        actor_role=user.role,
        action="SARVAM_DOCUMENT_AI_PARSED",
        entity_type="AuditEvidence",
        entity_id=str(res["stored_evidence_id"] or "preview"),
        details=f"Parsed '{res['filename']}' via {res['extraction_mode']} (SHA-256 {res['sha256_hash'][:14]}...).",
    )
    db.commit()
    return res


@app.get("/api/metrics")
def prometheus_metrics(db: Session = Depends(get_db)) -> Response:
    """Prometheus & Grafana scrape endpoint exposing live GRC telemetry."""
    dash = _build_dashboard_payload(db)
    k = dash["kpis"]
    sev = dash["severity_distribution"]
    lines = [
        "# HELP cybersentinel_registered_assets Total registered company assets",
        "# TYPE cybersentinel_registered_assets gauge",
        f"cybersentinel_registered_assets {k['total_assets']}",
        "# HELP cybersentinel_overall_risk_score Organizational weighted risk score (0-100)",
        "# TYPE cybersentinel_overall_risk_score gauge",
        f"cybersentinel_overall_risk_score {k['overall_risk_score']}",
        "# HELP cybersentinel_iso27001_compliance_pct ISO 27001 Annex A compliance percentage",
        "# TYPE cybersentinel_iso27001_compliance_pct gauge",
        f"cybersentinel_iso27001_compliance_pct {k['compliance_percentage']}",
        "# HELP cybersentinel_open_remediations Open SLA remediation tasks",
        "# TYPE cybersentinel_open_remediations gauge",
        f"cybersentinel_open_remediations {k['open_remediations']}",
        "# HELP cybersentinel_open_vulnerabilities Active vulnerabilities partitioned by severity",
        "# TYPE cybersentinel_open_vulnerabilities gauge",
    ]
    for s_name, count in sev.items():
        lines.append(f'cybersentinel_open_vulnerabilities{{severity="{s_name}"}} {count}')
    return Response(content="\n".join(lines) + "\n", media_type="text/plain; version=0.0.4")


# ---------------------------------------------------------------------------
# Built React Frontend Static Hosting
# ---------------------------------------------------------------------------

if FRONTEND_DIST.exists():
    assets_dir = FRONTEND_DIST / "assets"
    if assets_dir.exists():
        app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

    @app.get("/{full_path:path}")
    def serve_spa(full_path: str):
        if full_path.startswith("api/"):
            raise HTTPException(status_code=404, detail="API endpoint not found")
        candidate = FRONTEND_DIST / full_path
        if full_path and candidate.is_file():
            return FileResponse(str(candidate))
        return FileResponse(str(FRONTEND_DIST / "index.html"))
