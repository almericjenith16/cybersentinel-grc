"""ORM models for CyberSentinel GRC (Assets, Findings, VAPT, Risk, ISO 27001, Remediation, Audit)."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import relationship

from backend.database import Base


def utcnow() -> datetime:
    """Return timezone-naive UTC datetime for portable SQLite/PostgreSQL columns."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(80), unique=True, nullable=False, index=True)
    full_name = Column(String(120), nullable=False)
    email = Column(String(160), unique=True, nullable=False)
    role = Column(String(40), nullable=False, default="analyst")  # admin | analyst | auditor | owner
    password_hash = Column(String(256), nullable=False)
    auth_provider = Column(String(40), nullable=False, default="local")  # local | keycloak
    is_active = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime, nullable=False, default=utcnow)


class Asset(Base):
    __tablename__ = "assets"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(140), nullable=False, unique=True)
    asset_type = Column(String(40), nullable=False)  # server | website | api | application
    environment = Column(String(40), nullable=False, default="Production")
    ip_or_url = Column(String(240), nullable=False)
    os_or_stack = Column(String(140), nullable=False, default="Unknown")
    owner_team = Column(String(120), nullable=False, default="Security Operations")
    business_criticality = Column(Integer, nullable=False, default=4)  # 1=Low..5=Mission-Critical
    confidentiality_weight = Column(Integer, nullable=False, default=4)  # 1..5
    integrity_weight = Column(Integer, nullable=False, default=4)  # 1..5
    availability_weight = Column(Integer, nullable=False, default=4)  # 1..5
    exposure = Column(String(40), nullable=False, default="Internet-Facing")  # Internet-Facing | Internal-DMZ | Restricted-LAN
    data_provenance = Column(String(40), nullable=False, default="USER_REGISTERED")  # ACTUAL_SCAN | LAB_SIMULATION | USER_REGISTERED
    created_at = Column(DateTime, nullable=False, default=utcnow)

    vulnerabilities = relationship("Vulnerability", back_populates="asset", cascade="all, delete-orphan")
    risk_assessments = relationship("RiskAssessment", back_populates="asset", cascade="all, delete-orphan")


class ScanJob(Base):
    __tablename__ = "scan_jobs"

    id = Column(Integer, primary_key=True, index=True)
    scanner_tool = Column(String(60), nullable=False)  # Nmap | Greenbone | OWASP ZAP | Live HTTP/TCP | VAPT Manual
    target_label = Column(String(200), nullable=False)
    status = Column(String(40), nullable=False, default="Completed")
    evidence_type = Column(String(40), nullable=False, default="ACTUAL_SCAN_EVIDENCE")  # ACTUAL_SCAN_EVIDENCE | SAMPLE_LAB_SIMULATION
    findings_imported = Column(Integer, nullable=False, default=0)
    raw_summary = Column(Text, nullable=False, default="")
    triggered_by = Column(String(80), nullable=False, default="system")
    created_at = Column(DateTime, nullable=False, default=utcnow)


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"

    id = Column(Integer, primary_key=True, index=True)
    asset_id = Column(Integer, ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True)
    scan_job_id = Column(Integer, ForeignKey("scan_jobs.id", ondelete="SET NULL"), nullable=True)
    title = Column(String(220), nullable=False)
    cve_or_cwe = Column(String(60), nullable=False, default="CWE-16")
    scanner_source = Column(String(60), nullable=False, default="OWASP ZAP")  # Nmap | Greenbone | OWASP ZAP | Live HTTP/TCP | VAPT
    finding_kind = Column(String(30), nullable=False, default="Automated")  # Automated | VAPT
    severity = Column(String(20), nullable=False, default="High")  # Critical | High | Medium | Low
    cvss_score = Column(Float, nullable=False, default=7.5)
    port_or_endpoint = Column(String(180), nullable=False, default="443/tcp")
    evidence_type = Column(String(40), nullable=False, default="ACTUAL_SCAN_EVIDENCE")  # ACTUAL_SCAN_EVIDENCE | SAMPLE_LAB_SIMULATION
    raw_evidence = Column(Text, nullable=False, default="")
    description = Column(Text, nullable=False, default="")
    poc_steps = Column(Text, nullable=False, default="")  # Used especially for VAPT findings
    tester_name = Column(String(100), nullable=False, default="")
    status = Column(String(30), nullable=False, default="Open")  # Open | In Progress | Remediated | Verified | False Positive
    detected_at = Column(DateTime, nullable=False, default=utcnow)
    verified_at = Column(DateTime, nullable=True)

    asset = relationship("Asset", back_populates="vulnerabilities")
    risk_assessment = relationship("RiskAssessment", back_populates="vulnerability", uselist=False, cascade="all, delete-orphan")
    control_mappings = relationship("FindingControlMapping", back_populates="vulnerability", cascade="all, delete-orphan")
    remediation_tasks = relationship("RemediationTask", back_populates="vulnerability", cascade="all, delete-orphan")


class RiskAssessment(Base):
    __tablename__ = "risk_assessments"

    id = Column(Integer, primary_key=True, index=True)
    vulnerability_id = Column(Integer, ForeignKey("vulnerabilities.id", ondelete="CASCADE"), unique=True, nullable=False)
    asset_id = Column(Integer, ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True)
    likelihood_score = Column(Float, nullable=False)  # 1.0 - 5.0
    impact_score = Column(Float, nullable=False)  # 1.0 - 5.0
    exposure_multiplier = Column(Float, nullable=False, default=1.0)
    inherent_risk_score = Column(Float, nullable=False)  # 0 - 100
    residual_risk_score = Column(Float, nullable=False)  # 0 - 100
    risk_level = Column(String(20), nullable=False)  # Critical | High | Medium | Low
    sla_days = Column(Integer, nullable=False, default=7)
    assessment_mode = Column(String(40), nullable=False, default="DETERMINISTIC_BUSINESS_MODEL")
    business_narrative = Column(Text, nullable=False)
    updated_at = Column(DateTime, nullable=False, default=utcnow)

    vulnerability = relationship("Vulnerability", back_populates="risk_assessment")
    asset = relationship("Asset", back_populates="risk_assessments")


class IsoControl(Base):
    __tablename__ = "iso_controls"

    id = Column(Integer, primary_key=True, index=True)
    control_code = Column(String(20), unique=True, nullable=False, index=True)  # e.g. A.8.8
    domain = Column(String(80), nullable=False)  # Technological | Organizational | People | Physical
    title = Column(String(180), nullable=False)
    objective = Column(Text, nullable=False)
    baseline_weight = Column(Integer, nullable=False, default=10)


class FindingControlMapping(Base):
    __tablename__ = "finding_control_mappings"

    id = Column(Integer, primary_key=True, index=True)
    vulnerability_id = Column(Integer, ForeignKey("vulnerabilities.id", ondelete="CASCADE"), nullable=False, index=True)
    iso_control_id = Column(Integer, ForeignKey("iso_controls.id", ondelete="CASCADE"), nullable=False, index=True)
    mapping_rationale = Column(String(260), nullable=False)

    vulnerability = relationship("Vulnerability", back_populates="control_mappings")
    iso_control = relationship("IsoControl")


class RemediationTask(Base):
    __tablename__ = "remediation_tasks"

    id = Column(Integer, primary_key=True, index=True)
    vulnerability_id = Column(Integer, ForeignKey("vulnerabilities.id", ondelete="CASCADE"), nullable=False, index=True)
    title = Column(String(220), nullable=False)
    assigned_to = Column(String(100), nullable=False, default="Platform Engineering")
    priority = Column(String(20), nullable=False, default="P1-Critical")
    status = Column(String(30), nullable=False, default="Open")  # Open | In Progress | Fixed | Verified
    due_date = Column(String(30), nullable=False)
    fix_action_plan = Column(Text, nullable=False)
    verification_notes = Column(Text, nullable=False, default="")
    verified_by = Column(String(80), nullable=False, default="")
    created_at = Column(DateTime, nullable=False, default=utcnow)
    updated_at = Column(DateTime, nullable=False, default=utcnow)

    vulnerability = relationship("Vulnerability", back_populates="remediation_tasks")
    evidence_items = relationship("AuditEvidence", back_populates="remediation_task", cascade="all, delete-orphan")


class AuditEvidence(Base):
    __tablename__ = "audit_evidence"

    id = Column(Integer, primary_key=True, index=True)
    remediation_task_id = Column(Integer, ForeignKey("remediation_tasks.id", ondelete="CASCADE"), nullable=True)
    control_code = Column(String(20), nullable=False, default="A.8.8")
    artifact_name = Column(String(180), nullable=False)
    artifact_summary = Column(Text, nullable=False)
    sha256_hash = Column(String(64), nullable=False)
    evidence_origin = Column(String(40), nullable=False, default="VERIFICATION_CAPTURE")
    uploaded_by = Column(String(80), nullable=False, default="admin")
    created_at = Column(DateTime, nullable=False, default=utcnow)

    remediation_task = relationship("RemediationTask", back_populates="evidence_items")


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    actor = Column(String(80), nullable=False)
    actor_role = Column(String(40), nullable=False)
    action = Column(String(100), nullable=False)
    entity_type = Column(String(60), nullable=False)
    entity_id = Column(String(60), nullable=False)
    details = Column(Text, nullable=False)
    entry_hash = Column(String(64), nullable=False)
    created_at = Column(DateTime, nullable=False, default=utcnow)
