export type RoleName = 'admin' | 'analyst' | 'auditor' | 'owner';
export type TabId = 'dashboard' | 'assets' | 'scanner' | 'risk' | 'remediation' | 'ai' | 'lab';
export type NotifyTone = 'info' | 'success' | 'error';

export interface UserProfile {
  id: number;
  username: string;
  full_name: string;
  email: string;
  role: RoleName;
  auth_provider: string;
}

export interface AuthConfig {
  auth_mode: string;
  keycloak: {
    server_url: string;
    realm: string;
    client_id: string;
    oidc_discovery_url: string;
  };
  supported_roles: RoleName[];
}

export interface ControlDetail {
  code: string;
  title: string;
  rationale: string;
}

export interface Finding {
  id: number;
  asset_id: number;
  asset_name: string;
  asset_type: string;
  asset_criticality: number;
  asset_exposure: string;
  title: string;
  cve_or_cwe: string;
  scanner_source: string;
  finding_kind: string;
  severity: 'Critical' | 'High' | 'Medium' | 'Low' | string;
  cvss_score: number;
  port_or_endpoint: string;
  evidence_type: string;
  raw_evidence: string;
  description: string;
  poc_steps: string;
  tester_name: string;
  status: string;
  detected_at: string;
  likelihood_score: number;
  impact_score: number;
  inherent_risk_score: number;
  residual_risk_score: number;
  risk_level: string;
  sla_days: number;
  business_narrative: string;
  control_codes: string[];
  control_details: ControlDetail[];
}

export interface AssetRecord {
  id: number;
  name: string;
  asset_type: string;
  environment: string;
  ip_or_url: string;
  os_or_stack: string;
  owner_team: string;
  business_criticality: number;
  confidentiality_weight: number;
  integrity_weight: number;
  availability_weight: number;
  exposure: string;
  data_provenance: string;
  open_vulnerabilities: number;
  highest_risk_score: number;
}

export interface DashboardPayload {
  kpis: {
    total_assets: number;
    critical_vulnerabilities: number;
    high_risk_assets: number;
    overall_risk_score: number;
    compliance_percentage: number;
    open_remediations: number;
    total_active_findings: number;
    verified_fixes: number;
  };
  severity_distribution: { Critical: number; High: number; Medium: number; Low: number };
  provenance_counts: { actual_scan_findings: number; lab_simulation_findings: number };
  recent_findings: Finding[];
  asset_risk_breakdown: Array<{
    id: number;
    name: string;
    asset_type: string;
    criticality: number;
    risk_score: number;
    exposure: string;
    provenance: string;
  }>;
}

export interface ScanJobRecord {
  id: number;
  scanner_tool: string;
  target_label: string;
  status: string;
  evidence_type: string;
  findings_imported: number;
  raw_summary: string;
  triggered_by: string;
  created_at: string;
}

export interface RiskRecord {
  id: number;
  vulnerability_id: number;
  vuln_title: string;
  vuln_status: string;
  asset_name: string;
  asset_criticality: number;
  likelihood_score: number;
  impact_score: number;
  exposure_multiplier: number;
  inherent_risk_score: number;
  residual_risk_score: number;
  risk_level: string;
  sla_days: number;
  control_codes: string[];
  business_narrative: string;
  evidence_type: string;
}

export interface IsoControlRow {
  id: number;
  control_code: string;
  domain: string;
  title: string;
  objective: string;
  status: 'Compliant' | 'Partial' | 'Non-Compliant' | string;
  attainment_pct: number;
  open_findings: number;
  verified_findings: number;
  total_mapped: number;
}

export interface ComplianceSummary {
  compliance_percentage: number;
  total_controls: number;
  compliant_controls: number;
  partial_controls: number;
  non_compliant_controls: number;
  controls: IsoControlRow[];
}

export interface RemediationTaskRecord {
  id: number;
  vulnerability_id: number;
  vuln_title: string;
  asset_name: string;
  severity: string;
  title: string;
  assigned_to: string;
  priority: string;
  status: string;
  due_date: string;
  fix_action_plan: string;
  verification_notes: string;
  verified_by: string;
  control_codes: string[];
  evidence_count: number;
}

export interface AuditEvidenceRecord {
  id: number;
  remediation_task_id: number | null;
  control_code: string;
  artifact_name: string;
  artifact_summary: string;
  sha256_hash: string;
  evidence_origin: string;
  uploaded_by: string;
  created_at: string;
}

export interface AuditLogRecord {
  id: number;
  actor: string;
  actor_role: string;
  action: string;
  entity_type: string;
  entity_id: string;
  details: string;
  entry_hash: string;
  created_at: string;
}

export interface LabTopology {
  title: string;
  nodes: Array<{
    id: string;
    name: string;
    ip: string;
    role: string;
    scanners: string[];
    criticality: number;
    evidence_type: string;
    summary: string;
  }>;
}

export interface AiStatus {
  provider: string;
  chat_endpoint: string;
  document_ai_endpoint: string;
  default_model: string;
  supported_languages: string[];
  api_key_configured: boolean;
  mode: string;
}

export interface AiChatResponse {
  answer: string;
  model: string;
  inference_mode: string;
  language: string;
  citations: string[];
}

export interface AiDocumentResponse {
  filename: string;
  sha256_hash: string;
  extraction_mode: string;
  sarvam_job_id: string | null;
  extracted_preview: string;
  mapped_iso_controls: Array<{ control_code: string; rationale: string }>;
  stored_evidence_id: number | null;
}
