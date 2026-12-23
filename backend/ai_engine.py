"""Sarvam AI Integration: Grounded Chat API (sarvam-105b) & Document Intelligence (Vision Parse)."""

from __future__ import annotations

import hashlib
import re
import time
import zlib
from typing import Any, Optional

import httpx
from sqlalchemy.orm import Session

from backend.compliance_engine import compute_compliance_summary, infer_control_mappings
from backend.config import SARVAM_API_KEY, SARVAM_BASE_URL, SARVAM_CHAT_MODEL
from backend.models import Asset, AuditEvidence, RemediationTask, RiskAssessment, Vulnerability


def _resolve_api_key(override_key: Optional[str]) -> str:
    val = (override_key or SARVAM_API_KEY or "").strip()
    return val


def get_ai_status(override_key: Optional[str] = None) -> dict[str, Any]:
    """Return Sarvam AI runtime configuration metadata without ever exposing secret values."""
    key = _resolve_api_key(override_key)
    return {
        "provider": "Sarvam AI",
        "chat_endpoint": f"{SARVAM_BASE_URL}/v2/chat/completions",
        "document_ai_endpoint": f"{SARVAM_BASE_URL}/doc-ai/v1/job/parse",
        "default_model": SARVAM_CHAT_MODEL,
        "supported_languages": ["en-IN", "ta-IN", "hi-IN"],
        "api_key_configured": bool(key),
        "mode": "SARVAM_CLOUD_READY" if key else "OFFLINE_DETERMINISTIC_GROUNDED",
    }


def _collect_grounded_context(db: Session) -> tuple[str, list[dict[str, Any]], dict[str, Any]]:
    """Build deterministic context summary from live PostgreSQL/SQLite tables for strict AI grounding."""
    assets = db.query(Asset).all()
    vulns = db.query(Vulnerability).order_by(Vulnerability.id.desc()).all()
    assessments = {ra.vulnerability_id: ra for ra in db.query(RiskAssessment).all()}
    rems = db.query(RemediationTask).all()
    comp = compute_compliance_summary(db)

    active = [v for v in vulns if v.status not in ("Verified", "False Positive")]
    scored_rows = []
    for v in active:
        ra = assessments.get(v.id)
        asset = next((a for a in assets if a.id == v.asset_id), None)
        scored_rows.append({
            "id": v.id,
            "title": v.title,
            "asset": asset.name if asset else "Unknown",
            "criticality": asset.business_criticality if asset else 3,
            "severity": v.severity,
            "cvss": v.cvss_score,
            "risk_score": ra.residual_risk_score if ra else 50.0,
            "sla_days": ra.sla_days if ra else 7,
            "evidence_type": v.evidence_type,
            "controls": [m.iso_control.control_code for m in v.control_mappings if m.iso_control],
        })
    scored_rows.sort(key=lambda x: x["risk_score"], reverse=True)

    non_comp = [c for c in comp["controls"] if c["status"] != "Compliant"]
    context_lines = [
        f"Summary Metrics: Assets={len(assets)}, ActiveFindings={len(active)}, ISO27001Compliance={comp['compliance_percentage']}%, OpenRemediations={sum(1 for t in rems if t.status != 'Verified')}.",
        "Top Open Security Risks (Cite exact [F-#] IDs):",
    ]
    for r in scored_rows[:8]:
        prov = "ACTUAL_SCAN" if r["evidence_type"] == "ACTUAL_SCAN_EVIDENCE" else "LAB_SIMULATION"
        context_lines.append(
            f"- [F-{r['id']}] Asset='{r['asset']}' (Crit {r['criticality']}/5) | '{r['title']}' | Severity={r['severity']} CVSS={r['cvss']} | OrgRisk={r['risk_score']}/100 | Controls={','.join(r['controls']) or 'A.8.8'} | Provenance={prov}"
        )
    context_lines.append("Non-Compliant / Partial ISO 27001 Controls:")
    for c in non_comp[:8]:
        context_lines.append(f"- {c['control_code']} {c['title']}: status={c['status']} (open={c['open_findings']})")

    return "\n".join(context_lines), scored_rows, comp


def _offline_grounded_answer(question: str, language: str, scored_rows: list[dict[str, Any]], comp: dict[str, Any]) -> str:
    """Deterministic fallback answer strictly citing retrieved DB records when no SARVAM_API_KEY is supplied."""
    q = question.lower()
    top = scored_rows[:3]
    non_comp = [c for c in comp["controls"] if c["status"] != "Compliant"][:4]

    if language == "ta-IN":
        bullets = "\n".join(
            f"• [F-{r['id']}] {r['asset']} — {r['title']} ({r['severity']}, Org Risk {r['risk_score']}/100, ISO {', '.join(r['controls']) or 'A.8.8'})"
            for r in top
        ) or "• செயலில் உள்ள அதிக அபாயங்கள் எதுவும் இல்லை."
        return (
            f"[Offline Grounded GRC Copilot • Tamil (ta-IN)]\n"
            f"தற்போதைய ISO 27001 இணக்க விகிதம்: {comp['compliance_percentage']}%.\n"
            f"முதன்மை வணிக அபாயங்கள்:\n{bullets}\n"
            f"குறிப்பு: நேரடி Sarvam-105B கிளவுட் பதிலுக்கு SARVAM_API_KEY-ஐ உள்ளமைக்கவும்."
        )

    if language == "hi-IN":
        bullets = "\n".join(
            f"• [F-{r['id']}] {r['asset']} — {r['title']} ({r['severity']}, Risk {r['risk_score']}/100)"
            for r in top
        ) or "• कोई सक्रिय उच्च-जोखिम निष्कर्ष नहीं मिला।"
        return (
            f"[Offline Grounded GRC Copilot • Hindi (hi-IN)]\n"
            f"वर्तमान ISO 27001 अनुपालन स्कोर: {comp['compliance_percentage']}%.\n"
            f"शीर्ष प्राथमिकता जोखिम:\n{bullets}\n"
            f"नोट: लाइव Sarvam-105B क्लाउड AI के लिए SARVAM_API_KEY सेट करें।"
        )

    if any(k in q for k in ("iso", "compliance", "control", "annex", "audit")):
        ctrl_lines = "\n".join(
            f"• **{c['control_code']} ({c['title']})** — {c['status']} ({c['open_findings']} open findings, {c['verified_findings']} verified)"
            for c in non_comp
        ) or "• All tracked ISO/IEC 27001:2022 Annex A controls are currently Compliant."
        return (
            f"ISO/IEC 27001:2022 Compliance stands at **{comp['compliance_percentage']}%** "
            f"({comp['compliant_controls']}/{comp['total_controls']} controls Compliant).\n\n"
            f"Priority control gaps based on active database mappings:\n{ctrl_lines}"
        )

    if any(k in q for k in ("live", "actual", "proof", "evidence", "scan", "sentinelpay")):
        actual = [r for r in scored_rows if r["evidence_type"] == "ACTUAL_SCAN_EVIDENCE"]
        if not actual:
            return (
                "No ACTUAL_SCAN_EVIDENCE findings are present yet. Run **Live HTTP + TCP Probe** against "
                "`http://127.0.0.1:8099` in the Scanner & VAPT tab to capture live measured evidence."
            )
        lines = "\n".join(
            f"• [F-{r['id']}] **{r['title']}** on `{r['asset']}` — Org Risk **{r['risk_score']}/100** (ISO {', '.join(r['controls']) or 'A.8.8'})"
            for r in actual[:5]
        )
        return f"Measured **ACTUAL_SCAN_EVIDENCE** findings currently verified in database ({len(actual)} active):\n{lines}"

    bullets = "\n".join(
        f"• **[F-{r['id']}] {r['title']}** on `{r['asset']}` (Tier {r['criticality']}/5) — "
        f"Org Risk **{r['risk_score']}/100** ({r['severity']}), SLA {r['sla_days']}d, ISO `{', '.join(r['controls']) or 'A.8.8'}` "
        f"[{'LIVE SCAN' if r['evidence_type'] == 'ACTUAL_SCAN_EVIDENCE' else 'LAB SAMPLE'}]"
        for r in top
    ) or "• No open security findings remain; posture is healthy."
    return (
        f"Top prioritized organizational risks grounded in CyberSentinel GRC (ISO 27001 Compliance: **{comp['compliance_percentage']}%**):\n"
        f"{bullets}\n\n"
        f"Recommended next step: Assign/verify remediation tasks for the highest Org Risk findings above to lift ISO compliance."
    )


def run_sarvam_chat(
    db: Session,
    *,
    message: str,
    language: str = "en-IN",
    api_key_override: Optional[str] = None,
) -> dict[str, Any]:
    """Query Sarvam AI /v2/chat/completions with strict GRC DB grounding, or fall back transparently offline."""
    context_text, scored_rows, comp = _collect_grounded_context(db)
    api_key = _resolve_api_key(api_key_override)

    if not api_key:
        return {
            "answer": _offline_grounded_answer(message, language, scored_rows, comp),
            "model": "deterministic-grc-fallback",
            "inference_mode": "OFFLINE_DETERMINISTIC_FALLBACK",
            "language": language,
            "citations": [f"F-{r['id']}" for r in scored_rows[:5]],
        }

    system_prompt = (
        "You are CyberSentinel GRC Copilot powered by Sarvam AI. "
        "CRITICAL RULES: Answer strictly from the provided VERIFIED_CONTEXT below. "
        "Always cite finding IDs like [F-1] and ISO 27001 control codes like A.8.8. "
        "Distinguish ACTUAL_SCAN from LAB_SIMULATION findings cleanly. "
        f"Respond clearly in language code '{language}'. If something is absent in VERIFIED_CONTEXT, state insufficient evidence.\n\n"
        f"VERIFIED_CONTEXT:\n{context_text}"
    )

    try:
        with httpx.Client(timeout=25.0) as client:
            resp = client.post(
                f"{SARVAM_BASE_URL}/v2/chat/completions",
                headers={
                    "api-subscription-key": api_key,
                    "Content-Type": "application/json",
                },
                json={
                    "model": SARVAM_CHAT_MODEL,
                    "messages": [
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": message},
                    ],
                    "temperature": 0.2,
                },
            )
            resp.raise_for_status()
            data = resp.json()
            answer = data["choices"][0]["message"]["content"]
            return {
                "answer": answer,
                "model": SARVAM_CHAT_MODEL,
                "inference_mode": "SARVAM_AI_CLOUD",
                "language": language,
                "citations": [f"F-{r['id']}" for r in scored_rows[:5]],
            }
    except Exception as exc:
        fallback = _offline_grounded_answer(message, language, scored_rows, comp)
        return {
            "answer": f"[Sarvam Cloud API unreachable ({exc}); switched cleanly to Grounded Fallback]\n\n{fallback}",
            "model": SARVAM_CHAT_MODEL,
            "inference_mode": "OFFLINE_FALLBACK_AFTER_CLOUD_ERROR",
            "language": language,
            "citations": [f"F-{r['id']}" for r in scored_rows[:5]],
        }


def _extract_local_document_text(filename: str, raw_bytes: bytes) -> str:
    """Extract clean readable text from TXT/MD/JSON/XML or uncompressed/deflated PDF streams locally."""
    lower = filename.lower()
    if not lower.endswith(".pdf"):
        return raw_bytes.decode("utf-8", errors="replace")

    text_chunks: list[str] = []
    # Basic literal string / FlateDecode fallback for text-based PDFs without external native dependencies
    raw_latin = raw_bytes.decode("latin-1", errors="replace")
    for m in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", raw_bytes, re.DOTALL):
        blob = m.group(1)
        try:
            blob = zlib.decompress(blob)
        except Exception:
            pass
        decoded = blob.decode("latin-1", errors="ignore")
        for tj in re.findall(r"\(([^()]{2,200})\)", decoded):
            text_chunks.append(tj)
    if not text_chunks:
        text_chunks = re.findall(r"[A-Za-z0-9][A-Za-z0-9 ,.:;/_-]{12,}", raw_latin)
    return "\n".join(text_chunks[:250]) or "Binary PDF uploaded (no embedded plaintext stream found; configure SARVAM_API_KEY for Sarvam Vision OCR)."


def analyze_security_document(
    db: Session,
    *,
    filename: str,
    raw_bytes: bytes,
    language: str = "en-IN",
    save_evidence: bool = True,
    actor: str = "admin",
    api_key_override: Optional[str] = None,
) -> dict[str, Any]:
    """Extract text via Sarvam Document Intelligence (/doc-ai/v1/job/parse) or local parser, and map ISO 27001 controls."""
    api_key = _resolve_api_key(api_key_override)
    extraction_mode = "LOCAL_DOCUMENT_EXTRACTOR"
    sarvam_job_id: Optional[str] = None
    extracted_text = ""

    if api_key and filename.lower().endswith((".pdf", ".png", ".jpg", ".jpeg", ".zip")):
        try:
            with httpx.Client(timeout=20.0) as client:
                up = client.post(
                    f"{SARVAM_BASE_URL}/doc-ai/v1/job/parse",
                    headers={"api-subscription-key": api_key},
                    data={"language": language},
                    files={"file": (filename, raw_bytes)},
                )
                up.raise_for_status()
                job_data = up.json()
                sarvam_job_id = job_data.get("job_id")
                if sarvam_job_id:
                    for _ in range(8):
                        st = client.get(
                            f"{SARVAM_BASE_URL}/doc-ai/v1/job/{sarvam_job_id}/status",
                            headers={"api-subscription-key": api_key},
                        ).json()
                        state = str(st.get("status", "")).lower()
                        if state == "completed":
                            res = client.get(
                                f"{SARVAM_BASE_URL}/doc-ai/v1/job/{sarvam_job_id}/results",
                                headers={"api-subscription-key": api_key},
                            ).json()
                            extracted_text = str(res.get("text") or res)
                            extraction_mode = "SARVAM_DOCUMENT_AI_VISION"
                            break
                        if state in ("failed", "error"):
                            break
                        time.sleep(0.6)
        except Exception:
            extracted_text = ""

    if not extracted_text:
        extracted_text = _extract_local_document_text(filename, raw_bytes)

    mapped_controls = infer_control_mappings(filename, extracted_text[:4000], "DOC-AUDIT")
    digest = hashlib.sha256(raw_bytes).hexdigest()

    evidence_id = None
    if save_evidence:
        ev = AuditEvidence(
            remediation_task_id=None,
            control_code=mapped_controls[0][0] if mapped_controls else "A.8.8",
            artifact_name=filename,
            artifact_summary=(
                f"Document AI ({extraction_mode}) mapped controls: "
                f"{', '.join(c for c, _ in mapped_controls)}. Excerpt: {extracted_text[:220]}"
            ),
            sha256_hash=digest,
            evidence_origin="SARVAM_DOCUMENT_AI" if extraction_mode == "SARVAM_DOCUMENT_AI_VISION" else "DOCUMENT_ANALYZER",
            uploaded_by=actor,
        )
        db.add(ev)
        db.commit()
        db.refresh(ev)
        evidence_id = ev.id

    return {
        "filename": filename,
        "sha256_hash": digest,
        "extraction_mode": extraction_mode,
        "sarvam_job_id": sarvam_job_id,
        "extracted_preview": extracted_text[:900],
        "mapped_iso_controls": [
            {"control_code": code, "rationale": rationale} for code, rationale in mapped_controls
        ],
        "stored_evidence_id": evidence_id,
    }
