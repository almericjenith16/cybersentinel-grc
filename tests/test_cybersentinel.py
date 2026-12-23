"""End-to-end pytest suite for CyberSentinel GRC (all 8 modules + live localhost scan + PDF)."""

from __future__ import annotations

import importlib
import os
import socket
import sys
import threading
import time
from pathlib import Path

import pytest
import uvicorn
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


@pytest.fixture(scope="module")
def client(tmp_path_factory):
    """Boot CyberSentinel GRC against an isolated temporary SQLite database."""
    data_dir = tmp_path_factory.mktemp("cybersentinel_test_data")
    os.environ["CYBERSENTINEL_DATA_DIR"] = str(data_dir)
    os.environ["DATABASE_URL"] = f"sqlite:///{(data_dir / 'test_grc.db').as_posix()}"

    import backend.config as cfg
    import backend.database as dbmod
    import backend.models as mdl
    import backend.app as appmod

    importlib.reload(cfg)
    importlib.reload(dbmod)
    importlib.reload(mdl)
    importlib.reload(appmod)

    with TestClient(appmod.app) as c:
        yield c


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_health_and_controlled_seed(client: TestClient):
    r = client.get("/api/health")
    assert r.status_code == 200
    assert r.json()["platform"] == "CyberSentinel GRC"

    dash = client.get("/api/dashboard").json()
    assert dash["kpis"]["total_assets"] >= 4
    assert dash["kpis"]["critical_vulnerabilities"] >= 1
    assert 0.0 <= dash["kpis"]["compliance_percentage"] <= 100.0
    assert "business-critical" in dash["recent_findings"][0]["business_narrative"] or len(dash["recent_findings"]) >= 5


def test_auth_jwt_and_rbac(client: TestClient):
    bad = client.post("/api/auth/login", json={"username": "admin", "password": "WrongPassword"})
    assert bad.status_code == 401

    ok = client.post("/api/auth/login", json={"username": "admin", "password": "Admin@123!"})
    assert ok.status_code == 200
    token = ok.json()["access_token"]
    me = client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me.status_code == 200
    assert me.json()["role"] == "admin"

    # Owner role cannot verify remediation fixes (403 Forbidden)
    rems = client.get("/api/remediations").json()
    open_task = next(t for t in rems if t["status"] != "Verified")
    denied = client.patch(
        f"/api/remediations/{open_task['id']}",
        headers={"X-Demo-Role": "owner"},
        json={"status": "Verified", "verification_notes": "Attempt verify as owner"},
    )
    assert denied.status_code == 403


def test_asset_scanners_vapt_risk_and_live_local_scan(client: TestClient):
    # 1. Register new business-critical asset
    a_resp = client.post(
        "/api/assets",
        headers={"X-Demo-Role": "admin"},
        json={
            "name": "Payment-HSM-Gateway",
            "asset_type": "api",
            "environment": "Production",
            "ip_or_url": "https://pay.corp.local",
            "os_or_stack": "FastAPI / Vault",
            "owner_team": "Payments Core",
            "business_criticality": 5,
            "confidentiality_weight": 5,
            "integrity_weight": 5,
            "availability_weight": 5,
            "exposure": "Internet-Facing",
        },
    )
    assert a_resp.status_code == 200
    asset_id = a_resp.json()["id"]

    # 2. Upload real Nmap XML report
    nmap_xml = b"""<?xml version="1.0"?>
    <nmaprun><host><address addr="10.99.1.5"/><ports>
      <port protocol="tcp" portid="6379"><state state="open"/><service name="redis"/></port>
    </ports></host></nmaprun>"""
    up_nmap = client.post(
        "/api/scans/upload",
        data={"scanner_type": "nmap_xml", "asset_id": str(asset_id), "evidence_label": "ACTUAL_SCAN_EVIDENCE"},
        files={"file": ("scan.xml", nmap_xml, "application/xml")},
    )
    assert up_nmap.status_code == 200
    assert up_nmap.json()["imported_count"] == 1

    # 3. Upload real Greenbone XML & OWASP ZAP JSON
    gb_xml = b"""<?xml version="1.0"?><report><results><result>
      <name>Outdated OpenSSL Library</name><host>10.99.1.5</host><port>443/tcp</port>
      <threat>High</threat><severity>7.9</severity>
      <nvt><refs><ref type="cve" id="CVE-2024-5535"/></refs></nvt>
    </result></results></report>"""
    up_gb = client.post(
        "/api/scans/upload",
        data={"scanner_type": "greenbone_xml", "asset_id": str(asset_id), "evidence_label": "ACTUAL_SCAN_EVIDENCE"},
        files={"file": ("gb.xml", gb_xml, "application/xml")},
    )
    assert up_gb.status_code == 200

    zap_json = b'{"site":[{"@name":"pay.corp.local","alerts":[{"pluginid":"10038","name":"Missing HSTS Header","riskcode":"2","cweid":"319","desc":"HSTS missing","instances":[{"uri":"/pay","evidence":"no Strict-Transport-Security"}]}]}]}'
    up_zap = client.post(
        "/api/scans/upload",
        data={"scanner_type": "zap_json", "asset_id": str(asset_id), "evidence_label": "ACTUAL_SCAN_EVIDENCE"},
        files={"file": ("zap.json", zap_json, "application/json")},
    )
    assert up_zap.status_code == 200

    # 4. Log VAPT finding
    vapt = client.post(
        "/api/vapt",
        json={
            "asset_id": asset_id,
            "title": "JWT None Algorithm Signature Bypass",
            "cve_or_cwe": "CWE-347",
            "severity": "Critical",
            "cvss_score": 9.8,
            "port_or_endpoint": "POST /api/v1/token",
            "description": "Endpoint accepts unsigned alg=none JWT tokens.",
            "poc_steps": "Modify header alg to none and strip signature.",
            "tester_name": "VAPT Lead",
        },
    )
    assert vapt.status_code == 200
    assert vapt.json()["risk_level"] == "Critical"
    assert "A.8.5" in vapt.json()["control_codes"] or "A.8.24" in vapt.json()["control_codes"]

    # 5. Boot real intentionally vulnerable demo app on localhost and run ACTUAL live scan!
    from lab.vuln_demo_app import vuln_app

    port = _free_port()
    srv = uvicorn.Server(uvicorn.Config(vuln_app, host="127.0.0.1", port=port, log_level="error"))
    t = threading.Thread(target=srv.run, daemon=True)
    t.start()
    try:
        deadline = time.time() + 5.0
        while not srv.started and time.time() < deadline:
            time.sleep(0.05)

        live = client.post(
            "/api/scans/run-live",
            json={"target_url": f"http://127.0.0.1:{port}", "ports": [port]},
        )
        assert live.status_code == 200
        assert live.json()["evidence_type"] == "ACTUAL_SCAN_EVIDENCE"
        assert live.json()["imported_count"] >= 5  # Missing headers + debug + .env.example + open redirect + open TCP port
    finally:
        srv.should_exit = True
        t.join(timeout=3.0)


def test_remediation_verification_audit_hash_and_pdf(client: TestClient):
    before_comp = client.get("/api/compliance/iso27001").json()["compliance_percentage"]
    rems = client.get("/api/remediations").json()
    open_rems = [r for r in rems if r["status"] != "Verified"]
    assert len(open_rems) >= 1

    # Verify all open remediations on one finding and verify risk drop + audit SHA-256
    target = open_rems[0]
    res = client.patch(
        f"/api/remediations/{target['id']}",
        headers={"X-Demo-Role": "auditor"},
        json={
            "status": "Verified",
            "verification_notes": "Retested endpoint after WAF & CSP deployment.",
            "evidence_name": "retest-proof.txt",
            "evidence_summary": "HTTP 200 response confirmed Content-Security-Policy & patch applied.",
        },
    )
    assert res.status_code == 200
    assert res.json()["vulnerability_status"] == "Verified"
    assert res.json()["compliance"] >= before_comp

    # Confirm SHA-256 Audit Evidence + Audit Log
    ev_list = client.get("/api/audit/evidence").json()
    assert any(len(e["sha256_hash"]) == 64 and e["artifact_name"] == "retest-proof.txt" for e in ev_list)
    logs = client.get("/api/audit/logs").json()
    assert any(l["action"] == "REMEDIATION_VERIFIED" for l in logs)

    # Generate PDF Executive Report & CSV
    pdf = client.get("/api/reports/pdf")
    assert pdf.status_code == 200
    assert pdf.headers["content-type"] == "application/pdf"
    assert pdf.content.startswith(b"%PDF")
    assert len(pdf.content) > 2000

    csv_resp = client.get("/api/reports/findings.csv")
    assert csv_resp.status_code == 200
    assert "Business" in csv_resp.text or "Narrative" in csv_resp.text


def test_sarvam_ai_document_ai_and_grafana_metrics(client: TestClient):
    status = client.get("/api/ai/status")
    assert status.status_code == 200
    assert status.json()["default_model"] == "sarvam-105b"
    assert "/v2/chat/completions" in status.json()["chat_endpoint"]

    # Grounded Copilot Chat (English + Tamil fallback cleanly grounded in DB)
    chat_en = client.post("/api/ai/chat", json={"message": "Which ISO 27001 controls need attention?", "language": "en-IN"})
    assert chat_en.status_code == 200
    assert "A." in chat_en.json()["answer"]
    assert len(chat_en.json()["citations"]) >= 1

    chat_ta = client.post("/api/ai/chat", json={"message": "Explain risks", "language": "ta-IN"})
    assert chat_ta.status_code == 200
    assert "ta-IN" in chat_ta.json()["language"]

    # Document AI Security Policy Analyzer + Evidence Vault SHA-256
    policy_bytes = b"Access Control Policy: enforce TLS 1.3 cryptography, CSP header baseline, and patch exposed SSH port 22 vulnerabilities."
    doc_res = client.post(
        "/api/ai/document",
        data={"language": "en-IN", "save_evidence": "true"},
        files={"file": ("sec-policy-2026.txt", policy_bytes, "text/plain")},
    )
    assert doc_res.status_code == 200
    doc_json = doc_res.json()
    assert len(doc_json["sha256_hash"]) == 64
    assert len(doc_json["mapped_iso_controls"]) >= 1
    assert doc_json["stored_evidence_id"] is not None

    # Prometheus / Grafana metrics endpoint
    metrics = client.get("/api/metrics")
    assert metrics.status_code == 200
    assert "cybersentinel_registered_assets" in metrics.text
    assert "cybersentinel_iso27001_compliance_pct" in metrics.text

