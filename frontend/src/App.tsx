import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  apiRequest,
  clearAuthSession,
  getStoredRole,
  getStoredToken,
  provenanceBadge,
  setAuthSession,
  SEVERITY_STYLES,
} from './api';
import AiSarvamView from './components/AiSarvamView';
import AssetManagerView from './components/AssetManagerView';
import DashboardView from './components/DashboardView';
import LabDemoReportingView from './components/LabDemoReportingView';
import LoginGatewayView from './components/LoginGatewayView';
import RemediationAuditView from './components/RemediationAuditView';
import RiskComplianceView from './components/RiskComplianceView';
import ScannerVaptView from './components/ScannerVaptView';
import type {
  AssetRecord,
  AuditEvidenceRecord,
  AuditLogRecord,
  AuthConfig,
  ComplianceSummary,
  DashboardPayload,
  Finding,
  LabTopology,
  NotifyTone,
  RemediationTaskRecord,
  RiskRecord,
  RoleName,
  ScanJobRecord,
  TabId,
  UserProfile,
} from './types';

const NAV_TABS: Array<{ id: TabId; label: string; badgeColor: string }> = [
  { id: 'dashboard', label: 'Executive Dashboard', badgeColor: 'bg-[#7c3aed]' },
  { id: 'assets', label: 'Asset Inventory', badgeColor: 'bg-[#2563eb]' },
  { id: 'scanner', label: 'Scanner & VAPT', badgeColor: 'bg-[#e11d48]' },
  { id: 'risk', label: 'Risk & ISO 27001', badgeColor: 'bg-[#059669]' },
  { id: 'remediation', label: 'Remediation & Audit', badgeColor: 'bg-[#d97706]' },
  { id: 'ai', label: 'Sarvam AI Copilot', badgeColor: 'bg-[#9333ea]' },
  { id: 'lab', label: 'Lab, Grafana & PDF', badgeColor: 'bg-[#0891b2]' },
];

export default function App() {
  const [portalEntered, setPortalEntered] = useState<boolean>(
    () => Boolean(getStoredToken() || window.sessionStorage.getItem('cs_entered') === '1')
  );
  const [activeTab, setActiveTab] = useState<TabId>('dashboard');
  const [userRole, setUserRole] = useState<RoleName>(getStoredRole());
  const [currentUser, setCurrentUser] = useState<UserProfile | null>(null);
  const [authConfig, setAuthConfig] = useState<AuthConfig | null>(null);

  const [dashboard, setDashboard] = useState<DashboardPayload | null>(null);
  const [assets, setAssets] = useState<AssetRecord[]>([]);
  const [scans, setScans] = useState<ScanJobRecord[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [risks, setRisks] = useState<RiskRecord[]>([]);
  const [compliance, setCompliance] = useState<ComplianceSummary | null>(null);
  const [remediations, setRemediations] = useState<RemediationTaskRecord[]>([]);
  const [evidence, setEvidence] = useState<AuditEvidenceRecord[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogRecord[]>([]);
  const [topology, setTopology] = useState<LabTopology | null>(null);

  const [toast, setToast] = useState<{ message: string; tone: NotifyTone } | null>(null);
  const [selectedFinding, setSelectedFinding] = useState<Finding | null>(null);
  const [loginCreds, setLoginCreds] = useState({ username: 'admin', password: '' });

  const findingDialogRef = useRef<HTMLDialogElement>(null);
  const loginDialogRef = useRef<HTMLDialogElement>(null);

  const notify = useCallback((message: string, tone: NotifyTone = 'info') => {
    setToast({ message, tone });
    setTimeout(() => setToast(null), 5000);
  }, []);

  const refreshAll = useCallback(async () => {
    try {
      const [me, cfg, dash, ast, sc, vuln, rsk, comp, rem, ev, logs, topo] = await Promise.all([
        apiRequest<UserProfile>('/auth/me'),
        apiRequest<AuthConfig>('/auth/config'),
        apiRequest<DashboardPayload>('/dashboard'),
        apiRequest<AssetRecord[]>('/assets'),
        apiRequest<ScanJobRecord[]>('/scans'),
        apiRequest<Finding[]>('/vulnerabilities'),
        apiRequest<RiskRecord[]>('/risks'),
        apiRequest<ComplianceSummary>('/compliance/iso27001'),
        apiRequest<RemediationTaskRecord[]>('/remediations'),
        apiRequest<AuditEvidenceRecord[]>('/audit/evidence'),
        apiRequest<AuditLogRecord[]>('/audit/logs'),
        apiRequest<LabTopology>('/lab/topology'),
      ]);
      setCurrentUser(me);
      setAuthConfig(cfg);
      setDashboard(dash);
      setAssets(ast);
      setScans(sc);
      setFindings(vuln);
      setRisks(rsk);
      setCompliance(comp);
      setRemediations(rem);
      setEvidence(ev);
      setAuditLogs(logs);
      setTopology(topo);
    } catch (err) {
      notify((err as Error).message, 'error');
    }
  }, [notify]);

  useEffect(() => {
    apiRequest<AuthConfig>('/auth/config')
      .then(setAuthConfig)
      .catch(() => {});
    if (portalEntered) {
      refreshAll();
    }
  }, [portalEntered, refreshAll]);

  function openFindingModal(f: Finding) {
    setSelectedFinding(f);
    setTimeout(() => findingDialogRef.current?.showModal(), 0);
  }

  function handleSignOutToGateway() {
    clearAuthSession();
    window.sessionStorage.removeItem('cs_entered');
    setCurrentUser(null);
    setPortalEntered(false);
    notify('Signed out to CyberSentinel GRC Gateway.', 'info');
  }

  async function handleGatewayAuthenticated(user: UserProfile) {
    window.sessionStorage.setItem('cs_entered', '1');
    setUserRole(user.role);
    setCurrentUser(user);
    setPortalEntered(true);
    await refreshAll();
  }

  async function handleQuickEnterRole(role: RoleName) {
    clearAuthSession();
    window.localStorage.setItem('cs_demo_role', role);
    window.sessionStorage.setItem('cs_entered', '1');
    setUserRole(role);
    setPortalEntered(true);
    await refreshAll();
  }

  if (!portalEntered) {
    return (
      <>
        {toast && (
          <div role="status" aria-live="polite" className="fixed top-4 right-4 z-50 max-w-md">
            <div
              className={`px-4 py-3 rounded-xl font-extrabold text-sm border-2 shadow-lg ${
                toast.tone === 'error'
                  ? 'bg-[#fdf0f3] text-[#9f1239] border-[#e11d48]'
                  : toast.tone === 'success'
                  ? 'bg-[#edf7ef] text-[#065f46] border-[#059669]'
                  : 'bg-[#ebf3fe] text-[#1e40af] border-[#2563eb]'
              }`}
            >
              {toast.message}
            </div>
          </div>
        )}
        <LoginGatewayView
          authConfig={authConfig}
          onAuthenticated={(u) => handleGatewayAuthenticated(u)}
          onQuickEnterRole={handleQuickEnterRole}
          notify={notify}
        />
      </>
    );
  }

  function handleRoleSwitch(nextRole: RoleName) {
    clearAuthSession();
    window.localStorage.setItem('cs_demo_role', nextRole);
    setUserRole(nextRole);
    notify(`Switched active RBAC persona to '${nextRole.toUpperCase()}'.`, 'info');
    setTimeout(() => refreshAll(), 50);
  }

  async function handleJwtLogin(e: React.FormEvent) {
    e.preventDefault();
    try {
      const res = await apiRequest<{ access_token: string; user: UserProfile }>('/auth/login', {
        method: 'POST',
        body: JSON.stringify(loginCreds),
      });
      setAuthSession(res.access_token, res.user);
      setUserRole(res.user.role);
      setCurrentUser(res.user);
      loginDialogRef.current?.close();
      notify(`Authenticated via signed Bearer JWT as ${res.user.full_name} (${res.user.role}).`, 'success');
      await refreshAll();
    } catch (err) {
      notify((err as Error).message, 'error');
    }
  }

  return (
    <div className="min-h-screen w-full overflow-x-clip flex flex-col">
      <header className="border-b-2 border-[#c6bfa9] bg-[#fffdf8]/90 backdrop-blur-md sticky top-0 z-40 w-full">
        <div className="h-1.5 w-full ultra-spectrum-bar" aria-hidden="true" />
        <div className="max-w-[1440px] w-full min-w-0 mx-auto px-3 sm:px-4 md:px-6 py-3 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3">
          <div className="flex items-center gap-3 min-w-0">
            <div
              className="w-11 h-11 rounded-2xl shrink-0 flex items-center justify-center font-black text-white text-lg shadow-sm"
              style={{ background: 'linear-gradient(135deg, #7c3aed, #e11d48)' }}
              aria-hidden="true"
            >
              CS
            </div>
            <div className="min-w-0">
              <h1 className="text-xl md:text-2xl font-black tracking-tight text-[#141923]">
                CyberSentinel <span className="text-[#7c3aed]">GRC</span>
              </h1>
              <p className="text-xs font-bold text-[#475569] break-words">
                React + TypeScript • FastAPI • VAPT • ISO 27001 • Sarvam AI • PostgreSQL &amp; Grafana
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 max-w-full min-w-0">
            {authConfig?.keycloak && (
              <span className="px-2.5 py-1 rounded-full text-[11px] font-extrabold bg-[#eef2ff] text-[#3730a3] border border-[#a5b4fc]">
                Keycloak OIDC ({authConfig.keycloak.realm})
              </span>
            )}

            <div className="flex flex-wrap items-center gap-1.5 bg-[#f4efe2] px-2.5 py-1 rounded-xl border border-[#c6bfa9] max-w-full">
              <label htmlFor="rbac-role" className="text-xs font-extrabold text-[#334155]">
                Role:
              </label>
              <select
                id="rbac-role"
                value={userRole}
                onChange={(e) => handleRoleSwitch(e.target.value as RoleName)}
                className="bg-white rounded-lg px-2 py-1 text-xs font-extrabold text-[#5b21b6] border border-[#c4b5fd]"
              >
                <option value="admin">Admin (CISO)</option>
                <option value="analyst">Security Analyst</option>
                <option value="auditor">ISO Lead Auditor</option>
                <option value="owner">Asset Owner</option>
              </select>
            </div>

            <button
              type="button"
              onClick={() => loginDialogRef.current?.showModal()}
              className="px-3.5 py-1.5 rounded-xl text-xs font-extrabold bg-[#141923] text-white hover:bg-[#293245]"
            >
              {currentUser ? `${currentUser.username} • Auth` : 'JWT Login'}
            </button>
            <button
              type="button"
              onClick={handleSignOutToGateway}
              className="px-3 py-1.5 rounded-xl text-xs font-extrabold bg-[#fdf0f3] text-[#be123c] border border-[#e9a3b6] hover:bg-[#fbe2e8]"
            >
              Login Portal
            </button>
          </div>
        </div>

        <nav aria-label="Primary" className="max-w-[1440px] mx-auto px-4 md:px-6 pb-2.5 overflow-x-auto">
          <div className="flex items-center gap-2 min-w-max">
            {NAV_TABS.map((tab) => {
              const active = activeTab === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setActiveTab(tab.id)}
                  aria-current={active ? 'page' : undefined}
                  className={`relative px-3.5 py-2 rounded-xl text-xs md:text-sm font-extrabold transition flex items-center gap-2 ${
                    active
                      ? 'bg-[#fffdf8] text-[#141923] border-2 border-[#7c3aed] shadow-sm'
                      : 'bg-[#f3eee1] text-[#334155] border border-[#d6d0c0] hover:bg-[#ebe4d2]'
                  }`}
                >
                  <span className={`w-2.5 h-2.5 rounded-full ${tab.badgeColor}`} aria-hidden="true" />
                  {tab.label}
                </button>
              );
            })}
          </div>
        </nav>
      </header>

      {toast && (
        <div role="status" aria-live="polite" className="max-w-[1440px] w-full mx-auto px-4 md:px-6 pt-4">
          <div
            className={`px-4 py-3 rounded-xl font-extrabold text-sm border-2 shadow-sm ${
              toast.tone === 'error'
                ? 'bg-[#fdf0f3] text-[#9f1239] border-[#e11d48]'
                : toast.tone === 'success'
                ? 'bg-[#edf7ef] text-[#065f46] border-[#059669]'
                : 'bg-[#ebf3fe] text-[#1e40af] border-[#2563eb]'
            }`}
          >
            {toast.message}
          </div>
        </div>
      )}

      <main id="main-content" className="flex-1 max-w-[1440px] w-full min-w-0 mx-auto px-3 sm:px-4 md:px-6 py-6">
        {activeTab === 'dashboard' && (
          <DashboardView
            dashboard={dashboard}
            compliance={compliance}
            onNavigate={setActiveTab}
            onInspectFinding={openFindingModal}
          />
        )}
        {activeTab === 'assets' && (
          <AssetManagerView assets={assets} userRole={userRole} onRefresh={refreshAll} notify={notify} />
        )}
        {activeTab === 'scanner' && (
          <ScannerVaptView
            assets={assets}
            scans={scans}
            findings={findings}
            userRole={userRole}
            onRefresh={refreshAll}
            onInspectFinding={openFindingModal}
            notify={notify}
          />
        )}
        {activeTab === 'risk' && (
          <RiskComplianceView assets={assets} risks={risks} compliance={compliance} notify={notify} />
        )}
        {activeTab === 'remediation' && (
          <RemediationAuditView
            remediations={remediations}
            evidence={evidence}
            auditLogs={auditLogs}
            userRole={userRole}
            onRefresh={refreshAll}
            notify={notify}
          />
        )}
        {activeTab === 'ai' && <AiSarvamView onRefresh={refreshAll} notify={notify} />}
        {activeTab === 'lab' && (
          <LabDemoReportingView topology={topology} onRefresh={refreshAll} notify={notify} />
        )}
      </main>

      <dialog ref={findingDialogRef} className="grc-dialog" aria-labelledby="finding-modal-title">
        {selectedFinding && (
          <div className="space-y-4">
            <div className="flex items-start justify-between gap-3">
              <div>
                <div className="flex flex-wrap gap-2 mb-1.5">
                  <span
                    className={`px-2.5 py-0.5 rounded-full text-xs font-extrabold ${
                      (SEVERITY_STYLES[selectedFinding.severity] || SEVERITY_STYLES.Medium).pill
                    }`}
                  >
                    {selectedFinding.severity} (CVSS {selectedFinding.cvss_score})
                  </span>
                  <span
                    className={`px-2.5 py-0.5 rounded-full text-xs font-extrabold ${
                      provenanceBadge(selectedFinding.evidence_type).cls
                    }`}
                  >
                    {provenanceBadge(selectedFinding.evidence_type).label}
                  </span>
                </div>
                <h2 id="finding-modal-title" className="text-xl font-black text-[#141923]">
                  {selectedFinding.title}
                </h2>
              </div>
              <button
                type="button"
                onClick={() => findingDialogRef.current?.close()}
                className="px-3 py-1.5 rounded-lg text-xs font-extrabold bg-[#fee2e2] text-[#991b1b]"
              >
                Close
              </button>
            </div>

            <div className="pastel-card pastel-lavender p-4">
              <div className="text-xs font-extrabold uppercase text-[#6d28d9] mb-1">
                Organizational Business Risk Statement
              </div>
              <p className="text-sm font-bold text-[#141923]">{selectedFinding.business_narrative}</p>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
              <div className="p-3 rounded-xl bg-[#faf6ec] border border-[#c6bfa9]">
                <div className="font-bold text-[#475569]">Affected Asset</div>
                <div className="font-extrabold text-sm text-[#141923]">{selectedFinding.asset_name}</div>
                <div className="text-[#6d28d9] font-bold">
                  Criticality {selectedFinding.asset_criticality}/5 • {selectedFinding.asset_exposure}
                </div>
              </div>
              <div className="p-3 rounded-xl bg-[#faf6ec] border border-[#c6bfa9]">
                <div className="font-bold text-[#475569]">Risk Formula Breakdown</div>
                <div className="font-extrabold text-sm text-[#e11d48] tabular-nums">
                  Inherent {selectedFinding.inherent_risk_score} -&gt; Residual {selectedFinding.residual_risk_score}
                </div>
                <div className="font-mono text-[#334155]">
                  L {selectedFinding.likelihood_score} × I {selectedFinding.impact_score}
                </div>
              </div>
              <div className="p-3 rounded-xl bg-[#faf6ec] border border-[#c6bfa9]">
                <div className="font-bold text-[#475569]">Mapped ISO 27001 Controls</div>
                <div className="flex flex-wrap gap-1 mt-1">
                  {selectedFinding.control_details?.map((cd) => (
                    <span key={cd.code} className="px-2 py-0.5 rounded bg-[#cffafe] text-[#0e7490] font-extrabold">
                      {cd.code} {cd.title}
                    </span>
                  ))}
                </div>
              </div>
            </div>

            <div className="p-3 rounded-xl bg-[#1e293b] text-[#f8fafc] font-mono text-xs overflow-x-auto">
              <div className="text-[#38bdf8] font-bold mb-1">Captured Raw Scan / VAPT Evidence:</div>
              <pre className="whitespace-pre-wrap m-0">{selectedFinding.raw_evidence || selectedFinding.description}</pre>
            </div>
          </div>
        )}
      </dialog>

      <dialog ref={loginDialogRef} className="grc-dialog" aria-labelledby="login-modal-title">
        <div className="space-y-4">
          <div className="flex items-center justify-between">
            <h2 id="login-modal-title" className="text-xl font-black text-[#141923]">
              Authenticate Session (Local JWT / Keycloak OIDC Config)
            </h2>
            <button
              type="button"
              onClick={() => loginDialogRef.current?.close()}
              className="px-3 py-1.5 rounded-lg text-xs font-extrabold bg-[#fee2e2] text-[#991b1b]"
            >
              Close
            </button>
          </div>
          <p className="text-xs font-semibold text-[#475569]">
            Demo local credentials: <code className="font-mono bg-[#f4efe2] px-1 rounded">admin / Admin@123!</code>,{' '}
            <code className="font-mono bg-[#f4efe2] px-1 rounded">analyst / Analyst@123!</code>,{' '}
            <code className="font-mono bg-[#f4efe2] px-1 rounded">auditor / Auditor@123!</code>,{' '}
            <code className="font-mono bg-[#f4efe2] px-1 rounded">owner / Owner@123!</code>.
          </p>
          <form onSubmit={handleJwtLogin} className="space-y-3">
            <div>
              <label htmlFor="login-user" className="block text-xs font-extrabold mb-1">
                Username
              </label>
              <input
                id="login-user"
                value={loginCreds.username}
                onChange={(e) => setLoginCreds({ ...loginCreds, username: e.target.value })}
                className="w-full px-3 py-2 rounded-xl border-2 border-[#c6bfa9]"
              />
            </div>
            <div>
              <label htmlFor="login-pass" className="block text-xs font-extrabold mb-1">
                Password
              </label>
              <input
                id="login-pass"
                type="password"
                value={loginCreds.password}
                onChange={(e) => setLoginCreds({ ...loginCreds, password: e.target.value })}
                className="w-full px-3 py-2 rounded-xl border-2 border-[#c6bfa9]"
              />
            </div>
            <button type="submit" className="w-full py-2.5 rounded-xl font-extrabold text-sm text-white bg-[#7c3aed]">
              Sign In with Signed Bearer JWT
            </button>
          </form>
        </div>
      </dialog>
    </div>
  );
}
