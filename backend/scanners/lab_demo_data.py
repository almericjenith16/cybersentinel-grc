"""Controlled Multi-VM Demo Lab Scenario (clearly labeled SAMPLE_LAB_SIMULATION vs ACTUAL_SCAN_EVIDENCE)."""

from __future__ import annotations

LAB_ENVIRONMENT_TOPOLOGY = {
    "title": "Controlled Placement & College Demonstration Environment",
    "nodes": [
        {
            "id": "win-vm",
            "name": "WinSrv-Finance-01 (Windows Server VM)",
            "ip": "10.20.14.15",
            "role": "Finance ERP & Payroll Database Host",
            "scanners": ["Nmap", "Greenbone"],
            "criticality": 5,
            "evidence_type": "SAMPLE_LAB_SIMULATION",
            "summary": "Simulates a Tier-1 enterprise Windows host assessed via Nmap & Greenbone GMP XML feeds.",
        },
        {
            "id": "ubuntu-vm",
            "name": "Ubuntu-API-GW-01 (Ubuntu 24.04 VM)",
            "ip": "10.20.14.22",
            "role": "Customer Portal & Identity API Gateway",
            "scanners": ["Nmap", "OWASP ZAP", "VAPT"],
            "criticality": 5,
            "evidence_type": "SAMPLE_LAB_SIMULATION",
            "summary": "Simulates an Ubuntu edge API gateway assessed with Nmap, OWASP ZAP & manual VAPT retesting.",
        },
        {
            "id": "vuln-webapp",
            "name": "SentinelPay Test Web App (Live Local Target)",
            "ip": "http://127.0.0.1:8099",
            "role": "Intentionally Vulnerable Localhost Test Web Application",
            "scanners": ["Live HTTP/TCP Probe", "OWASP ZAP"],
            "criticality": 4,
            "evidence_type": "ACTUAL_SCAN_EVIDENCE",
            "summary": "Real localhost Flask target (`lab/vuln_demo_app.py`) scanned live over HTTP/TCP to capture real evidence.",
        },
        {
            "id": "grc-platform",
            "name": "CyberSentinel GRC Core (Control Plane)",
            "ip": "http://127.0.0.1:8000",
            "role": "Unified Risk, ISO 27001, Remediation & Audit Platform",
            "scanners": ["Correlation Engine", "ReportLab PDF"],
            "criticality": 5,
            "evidence_type": "ACTIVE_PLATFORM",
            "summary": "Correlates assets, likelihood x business impact, ISO 27001:2022 controls, remediation SLAs, and PDF reporting.",
        },
    ],
}

SAMPLE_NMAP_WINDOWS_XML = """<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -sV --script vuln 10.20.14.15">
  <host>
    <address addr="10.20.14.15" addrtype="ipv4"/>
    <hostnames><hostname name="WinSrv-Finance-01"/></hostnames>
    <ports>
      <port protocol="tcp" portid="445">
        <state state="open"/>
        <service name="microsoft-ds" product="Windows Server SMB" version="2022"/>
        <script id="smb-vuln-signing" output="SMB message signing disabled (CWE-300 / VULNERABLE to relay)"/>
      </port>
      <port protocol="tcp" portid="3389">
        <state state="open"/>
        <service name="ms-wbt-server" product="Microsoft Terminal Services"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""

SAMPLE_GREENBONE_WINDOWS_XML = """<?xml version="1.0"?>
<report>
  <results>
    <result>
      <name>Weak TLS 1.0/1.1 Cipher Suites Enabled on Finance ERP</name>
      <host>10.20.14.15</host>
      <port>443/tcp</port>
      <threat>High</threat>
      <severity>7.6</severity>
      <nvt><refs><ref type="cve" id="CVE-2016-2183"/></refs></nvt>
      <description>Legacy SWEET32 64-bit block ciphers and TLS 1.0/1.1 accepted on WinSrv-Finance-01 port 443/tcp.</description>
    </result>
    <result>
      <name>Missing Windows Defender Attack Surface Reduction Audit Policy</name>
      <host>10.20.14.15</host>
      <port>host/policy</port>
      <threat>Medium</threat>
      <severity>5.8</severity>
      <description>Event forwarding and ASR enforcement audit checks failed baseline benchmark.</description>
    </result>
  </results>
</report>
"""

SAMPLE_ZAP_UBUNTU_JSON = """{
  "site": [
    {
      "@name": "Ubuntu-API-GW-01",
      "alerts": [
        {
          "pluginid": "40018",
          "name": "SQL Injection in Payroll Export Query Parameter",
          "riskcode": "3",
          "cweid": "89",
          "desc": "<p>Unsanitized tenant_id parameter reaches SQL statement execution in API Gateway.</p>",
          "instances": [
            {
              "uri": "/api/v2/payroll/export?tenant_id=1' OR '1'='1",
              "evidence": "PostgreSQL syntax error near OR 1=1"
            }
          ]
        },
        {
          "pluginid": "10038",
          "name": "Content-Security-Policy (CSP) Header Missing on Portal",
          "riskcode": "2",
          "cweid": "693",
          "desc": "<p>CSP header not returned by nginx reverse proxy.</p>",
          "instances": [
            {
              "uri": "/portal/dashboard",
              "evidence": "Missing Content-Security-Policy header"
            }
          ]
        }
      ]
    }
  ]
}"""
