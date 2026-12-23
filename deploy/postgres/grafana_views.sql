-- Executed automatically after SQLAlchemy Base.metadata.create_all on PostgreSQL
CREATE OR REPLACE VIEW v_grc_severity_summary AS
SELECT severity, status, evidence_type, COUNT(*) AS finding_count, AVG(cvss_score) AS avg_cvss
FROM vulnerabilities
GROUP BY severity, status, evidence_type;

CREATE OR REPLACE VIEW v_grc_asset_risk AS
SELECT a.id, a.name, a.asset_type, a.business_criticality, a.exposure,
       COALESCE(MAX(r.residual_risk_score), 8.0) AS max_residual_risk,
       COUNT(v.id) AS total_findings
FROM assets a
LEFT JOIN vulnerabilities v ON v.asset_id = a.id AND v.status NOT IN ('Verified', 'False Positive')
LEFT JOIN risk_assessments r ON r.vulnerability_id = v.id
GROUP BY a.id, a.name, a.asset_type, a.business_criticality, a.exposure;
