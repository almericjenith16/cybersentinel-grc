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

const NAV_TABS: Array<{ id: TabId; label: string; dotColor: string }> = [
  { id: 'dashboard', label: 'Executive Dashboard', dotColor: 'bg-sky-400' },
  { id: 'assets', label: 'Asset Inventory', dotColor: 'bg-blue-400' },
  { id: 'scanner', label: 'Scanner & VAPT', dotColor: 'bg-rose-400' },
  { id: 'risk', label: 'Risk & ISO 27001', dotColor: 'bg-emerald-400' },
  { id: 'remediation', label: 'Remediation & Audit', dotColor: 'bg-amber-400' },
  { id: 'ai', label: 'Sarvam AI Copilot', dotColor: 'bg-indigo-400' },
  { id: 'lab', label: 'Lab, Grafana & PDF', dotColor: 'bg-cyan-400' },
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
    apiRequest<AuthConfig>('/auth/config').then(setAuthConfig).catch(() => {});
    if (portalEntered) refreshAll();
  }, [portalEntered, refreshAll]);

  function openFindingModal(f: Finding) {
    setSelectedFinding(f);
    setTimeout(() => findingDialogRef.current?.showModal(), 0);
  }

  function handleRoleSwitch(nextRole: RoleName) {
    clearAuthSession();
    window.localStorage.setItem('cs_demo_role', nextRole);
    setUserRole(nextRole);
    notify(`Switched active RBAC role to '${nextRole.toUpperCase()}'.`, 'info');
    setTimeout(() => refreshAll(), 50);
  }

  function handleSignOutToGateway() {
    clearAuthSession();
    window.sessionStorage.removeItem('cs_entered');
    setCurrentUser(null);
    setPortalEntered(false);
    notify('Signed out to CyberSentinel GRC Command Portal.', 'info');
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
      notify(`Authenticated via Bearer JWT as ${res.user.full_name} (${res.user.role}).`, 'success');
      await refreshAll();
    } catch (err) {
      notify((err as Error).message, 'error');
    }
  }

  if (!portalEntered) {
    return (
      <>
        {toast && (
          <div role="status" aria-live="polite" className="fixed top-4 right-4 z-50 max-w-md">
            <div
              className={`px-4 py-3 rounded-xl font-semibold text-xs border shadow-xl ${
                toast.tone === 'error'
                  ? 'bg-rose-950/95 text-rose-200 border-rose-500/50'
                  : toast.tone === 'success'
                  ? 'bg-emerald-950/95 text-emerald-200 border-emerald-500/50'
                  : 'bg-slate-900/95 text-sky-200 border-sky-500/50'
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

  return (
    <div className="min-h-screen w-full overflow-x-clip flex flex-col">
      <header className="border-b border-slate-800 bg-[#090d15]/95 backdrop-blur-md sticky top-0 z-40 w-full">
        <div className="h-[3px] w-full ultra-spectrum-bar" aria-hidden="true" />
        <div className="max-w-[1440px] w-full min-w-0 mx-auto px-3 sm:px-4 md:px-6 py-3 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3">
          <div className="flex items-center gap-3 min-w-0">
            <div
              className="w-10 h-10 rounded-xl shrink-0 flex items-center justify-center font-black text-sky-400 text-base bg-slate-900 border border-sky-500/40"
              aria-hidden="true"
            >
              CS
            </div>
            <div className="min-w-0">
              <h1 className="text-lg md:text-xl font-extrabold tracking-tight text-slate-50">
                CyberSentinel <span className="text-sky-400">GRC</span>
              </h1>
              <p className="text-[11px] font-medium text-slate-400 break-words">
                React + TypeScript • FastAPI • VAPT • ISO 27001 • Sarvam AI • PostgreSQL &amp; Grafana
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 max-w-full min-w-0">
            {authConfig?.keycloak && (
              <span className="px-2.5 py-1 rounded-md text-[11px] font-semibold bg-slate-900 text-indigo-300 border border-indigo-500/30">
                Keycloak OIDC ({authConfig.keycloak.realm})
              </span>
            )}

            <div className="flex flex-wrap items-center gap-1.5 bg-slate-900 px-2.5 py-1 rounded-lg border border-slate-700 max-w-full">
              <label htmlFor="rbac-role" className="text-xs font-semibold text-slate-400">
                Role:
              </label>
              <select
                id="rbac-role"
                value={userRole}
                onChange={(e) => handleRoleSwitch(e.target.value as RoleName)}
                className="bg-slate-950 rounded px-2 py-0.5 text-xs font-bold text-sky-300 border border-slate-700"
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
              className="px-3 py-1.5 rounded-lg text-xs font-bold bg-slate-800 text-slate-100 border border-slate-700 hover:bg-slate-700"
            >
              {currentUser ? `${currentUser.username} • Auth` : 'JWT Login'}
            </button>
            <button
              type="button"
              onClick={handleSignOutToGateway}
              className="px-3 py-1.5 rounded-lg text-xs font-bold bg-rose-500/10 text-rose-300 border border-rose-500/35 hover:bg-rose-500/20"
            >
              Login Portal
            </button>
          </div>
        </div>

        <nav aria-label="Primary" className="max-w-[1440px] mx-auto px-4 md:px-6 pb-2.5 overflow-x-auto">
          <div className="flex items-center gap-1.5 min-w-max">
            {NAV_TABS.map((tab) => {
              const active = activeTab === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setActiveTab(tab.id)}
                  aria-current={active ? 'page' : undefined}
                  className={`relative px-3.5 py-2 rounded-lg text-xs md:text-sm font-semibold transition flex items-center gap-2 ${
                    active
                      ? 'bg-slate-800/90 text-slate-50 border border-sky-400/60 shadow-sm'
                      : 'bg-slate-900/60 text-slate-400 border border-slate-800 hover:text-slate-200 hover:border-slate-700'
                  }`}
                >
                  <span className={`w-2 h-2 rounded-full ${tab.dotColor}`} aria-hidden="true" />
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
            className={`px-4 py-2.5 rounded-lg font-semibold text-xs border ${
              toast.tone === 'error'
                ? 'bg-rose-950/70 text-rose-200 border-rose-500/50'
                : toast.tone === 'success'
                ? 'bg-emerald-950/70 text-emerald-200 border-emerald-500/50'
                : 'bg-slate-900 text-sky-200 border-sky-500/50'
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
                    className={`px-2.5 py-0.5 rounded text-xs font-bold ${
                      (SEVERITY_STYLES[selectedFinding.severity] || SEVERITY_STYLES.Medium).pill
                    }`}
                  >
                    {selectedFinding.severity} (CVSS {selectedFinding.cvss_score})
                  </span>
                  <span
                    className={`px-2.5 py-0.5 rounded text-xs font-bold ${
                      provenanceBadge(selectedFinding.evidence_type).cls
                    }`}
                  >
                    {provenanceBadge(selectedFinding.evidence_type).label}
                  </span>
                </div>
                <h2 id="finding-modal-title" className="text-lg font-extrabold text-slate-50">
                  {selectedFinding.title}
                </h2>
              </div>
              <button
                type="button"
                onClick={() => findingDialogRef.current?.close()}
                className="px-3 py-1 rounded-lg text-xs font-bold bg-slate-800 text-slate-300 border border-slate-700 hover:bg-slate-700"
              >
                Close
              </button>
            </div>

            <div className="p-4 rounded-xl bg-slate-900 border border-indigo-500/35">
              <div className="text-[11px] font-bold uppercase text-indigo-300 mb-1">
                Organizational Business Risk Statement
              </div>
              <p className="text-sm font-medium text-slate-100 leading-relaxed">{selectedFinding.business_narrative}</p>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
              <div className="p-3 rounded-lg bg-slate-900 border border-slate-800">
                <div className="text-slate-400 font-semibold">Affected Asset</div>
                <div className="font-bold text-sm text-slate-100 mt-0.5">{selectedFinding.asset_name}</div>
                <div className="text-sky-400 font-semibold mt-0.5">
                  Criticality {selectedFinding.asset_criticality}/5 • {selectedFinding.asset_exposure}
                </div>
              </div>
              <div className="p-3 rounded-lg bg-slate-900 border border-slate-800">
                <div className="text-slate-400 font-semibold">Risk Formula Breakdown</div>
                <div className="font-bold text-sm text-rose-400 tabular-nums mt-0.5">
                  Inherent {selectedFinding.inherent_risk_score} -&gt; Residual {selectedFinding.residual_risk_score}
                </div>
                <div className="font-mono text-slate-300 mt-0.5">
                  L {selectedFinding.likelihood_score} × I {selectedFinding.impact_score}
                </div>
              </div>
              <div className="p-3 rounded-lg bg-slate-900 border border-slate-800">
                <div className="text-slate-400 font-semibold">Mapped ISO 27001 Controls</div>
                <div className="flex flex-wrap gap-1 mt-1">
                  {selectedFinding.control_details?.map((cd) => (
                    <span key={cd.code} className="px-2 py-0.5 rounded bg-sky-500/15 text-sky-300 border border-sky-500/30 font-bold">
                      {cd.code} {cd.title}
                    </span>
                  ))}
                </div>
              </div>
            </div>

            <div className="p-3 rounded-lg bg-black/60 border border-slate-800 text-slate-200 font-mono text-xs overflow-x-auto">
              <div className="text-sky-400 font-bold mb-1">Captured Raw Scan / VAPT Evidence:</div>
              <pre className="whitespace-pre-wrap m-0">{selectedFinding.raw_evidence || selectedFinding.description}</pre>
            </div>
          </div>
        )}
      </dialog>

      <dialog ref={loginDialogRef} className="grc-dialog" aria-labelledby="login-modal-title">
        <div className="space-y-4">
          <div className="flex items-center justify-between">
            <h2 id="login-modal-title" className="text-lg font-extrabold text-slate-50">
              Authenticate Session (Local JWT / Keycloak OIDC)
            </h2>
            <button
              type="button"
              onClick={() => loginDialogRef.current?.close()}
              className="px-3 py-1 rounded-lg text-xs font-bold bg-slate-800 text-slate-300 border border-slate-700"
            >
              Close
            </button>
          </div>
          <p className="text-xs text-slate-400">
            Demo local credentials: <code className="font-mono text-sky-300">admin / Admin@123!</code>,{' '}
            <code className="font-mono text-sky-300">analyst / Analyst@123!</code>,{' '}
            <code className="font-mono text-sky-300">auditor / Auditor@123!</code>,{' '}
            <code className="font-mono text-sky-300">owner / Owner@123!</code>.
          </p>
          <form onSubmit={handleJwtLogin} className="space-y-3">
            <div>
              <label htmlFor="login-user" className="block text-xs font-semibold text-slate-300 mb-1">
                Username
              </label>
              <input
                id="login-user"
                value={loginCreds.username}
                onChange={(e) => setLoginCreds({ ...loginCreds, username: e.target.value })}
                className="w-full px-3 py-2 rounded-lg border border-slate-700 bg-slate-950 text-slate-100"
              />
            </div>
            <div>
              <label htmlFor="login-pass" className="block text-xs font-semibold text-slate-300 mb-1">
                Password
              </label>
              <input
                id="login-pass"
                type="password"
                value={loginCreds.password}
                onChange={(e) => setLoginCreds({ ...loginCreds, password: e.target.value })}
                className="w-full px-3 py-2 rounded-lg border border-slate-700 bg-slate-950 text-slate-100"
              />
            </div>
            <button type="submit" className="w-full py-2.5 rounded-lg font-bold text-sm text-slate-950 bg-sky-400 hover:bg-sky-300">
              Sign In with Signed Bearer JWT
            </button>
          </form>
        </div>
      </dialog>
    </div>
  );
}
