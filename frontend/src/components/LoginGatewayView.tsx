import React, { useState } from 'react';
import { apiRequest, setAuthSession } from '../api';
import type { AuthConfig, NotifyTone, RoleName, UserProfile } from '../types';

interface Props {
  authConfig: AuthConfig | null;
  onAuthenticated: (user: UserProfile, token: string) => Promise<void>;
  onQuickEnterRole: (role: RoleName) => Promise<void>;
  notify: (message: string, tone?: NotifyTone) => void;
}

const PERSONA_CARDS: Array<{
  role: RoleName;
  username: string;
  password: string;
  title: string;
  badge: string;
  tint: string;
  pill: string;
  scope: string;
}> = [
  {
    role: 'admin',
    username: 'admin',
    password: 'Admin@123!',
    title: 'Aarav Menon • CISO Admin',
    badge: 'FULL COMMAND',
    tint: 'pastel-lavender',
    pill: 'bg-[#7c3aed] text-white',
    scope: 'Full asset governance, live scanning, verification & audit exports',
  },
  {
    role: 'analyst',
    username: 'analyst',
    password: 'Analyst@123!',
    title: 'Priya Nair • SecOps Analyst',
    badge: 'VAPT & SCANS',
    tint: 'pastel-blush',
    pill: 'bg-[#e11d48] text-white',
    scope: 'Run live HTTP/TCP probes, parse Nmap/ZAP/Greenbone, score risks',
  },
  {
    role: 'auditor',
    username: 'auditor',
    password: 'Auditor@123!',
    title: 'Vikram Rao • ISO Lead Auditor',
    badge: 'COMPLIANCE',
    tint: 'pastel-sage',
    pill: 'bg-[#059669] text-white',
    scope: 'Inspect SHA-256 vault, approve fix closures & sign ISO Annex A checks',
  },
  {
    role: 'owner',
    username: 'owner',
    password: 'Owner@123!',
    title: 'Deepak Kumar • Infra Owner',
    badge: 'REMEDIATION',
    tint: 'pastel-cream',
    pill: 'bg-[#d97706] text-white',
    scope: 'Patch servers/APIs & upload fix proof (verification restricted)',
  },
];

const ARCHITECTURE_PILLARS = [
  {
    code: '01',
    title: 'Multi-Scanner & Live Probe Ingestion',
    subtitle: 'Nmap XML • Greenbone • OWASP ZAP • Live TCP/HTTP',
    copy: 'Captures genuine HTTP header/endpoint scan proof while strictly labeling simulated multi-VM lab telemetry.',
    surface: 'pastel-sky',
    accent: 'bg-[#2563eb] text-white',
  },
  {
    code: '02',
    title: 'Deterministic Business-Risk Engine',
    subtitle: 'Likelihood × Asset Criticality × Exposure',
    copy: 'Translates raw CVSS severity into weighted 0–100 organizational exposure, SLA deadlines, and boardroom narratives.',
    surface: 'pastel-blush',
    accent: 'bg-[#e11d48] text-white',
  },
  {
    code: '03',
    title: 'ISO/IEC 27001:2022 Annex A Telemetry',
    subtitle: '14 Mapped Technical & Governance Controls',
    copy: 'Automatically recalculates live compliance percentages and records SHA-256 evidence artifacts when fixes verify.',
    surface: 'pastel-sage',
    accent: 'bg-[#059669] text-white',
  },
  {
    code: '04',
    title: 'Sarvam AI Copilot & Document Intelligence',
    subtitle: 'sarvam-105b • English, Tamil & Hindi',
    copy: 'Delivers multilingual AI insights grounded strictly in database findings, Document AI parsing, and Grafana telemetry.',
    surface: 'pastel-lavender',
    accent: 'bg-[#7c3aed] text-white',
  },
];

export default function LoginGatewayView({ authConfig, onAuthenticated, onQuickEnterRole, notify }: Props) {
  const [mode, setMode] = useState<'login' | 'register'>('login');
  const [username, setUsername] = useState('admin');
  const [password, setPassword] = useState('Admin@123!');
  const [fullName, setFullName] = useState('');
  const [email, setEmail] = useState('');
  const [registerRole, setRegisterRole] = useState<RoleName>('analyst');
  const [busy, setBusy] = useState(false);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      if (mode === 'login') {
        const res = await apiRequest<{ access_token: string; user: UserProfile }>('/auth/login', {
          method: 'POST',
          body: JSON.stringify({ username, password }),
        });
        setAuthSession(res.access_token, res.user);
        notify(`Welcome back, ${res.user.full_name} — signed JWT session active.`, 'success');
        await onAuthenticated(res.user, res.access_token);
      } else {
        const reg = await apiRequest<{ id: number; username: string; role: RoleName; access_token: string }>('/auth/register', {
          method: 'POST',
          body: JSON.stringify({ username, full_name: fullName, email, password, role: registerRole }),
        });
        const profile: UserProfile = {
          id: reg.id,
          username: reg.username,
          full_name: fullName,
          email,
          role: reg.role,
          auth_provider: 'local',
        };
        setAuthSession(reg.access_token, profile);
        notify(`Account created for ${fullName} (${reg.role}).`, 'success');
        await onAuthenticated(profile, reg.access_token);
      }
    } catch (err) {
      notify((err as Error).message, 'error');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="min-h-screen w-full overflow-x-clip flex flex-col">
      <div className="h-2 w-full ultra-spectrum-bar" aria-hidden="true" />

      {/* Top Gateway Strip */}
      <header className="max-w-[1440px] w-full mx-auto px-4 md:px-8 pt-5 pb-3 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          <div
            className="w-11 h-11 rounded-2xl flex items-center justify-center font-black text-white text-lg shadow-sm"
            style={{ background: 'linear-gradient(135deg, #7c3aed, #e11d48)' }}
            aria-hidden="true"
          >
            CS
          </div>
          <div>
            <span className="text-xl font-black tracking-tight text-[#141923]">
              CyberSentinel <span className="text-[#7c3aed]">GRC</span>
            </span>
            <p className="text-xs font-bold text-[#475569]">
              Enterprise Security Governance, Risk &amp; VAPT Command Center
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs font-extrabold">
          <span className="px-3 py-1.5 rounded-full bg-[#e0f2fe] text-[#0369a1] border border-[#7dd3fc]">
            ISO/IEC 27001:2022 Annex A
          </span>
          <span className="px-3 py-1.5 rounded-full bg-[#ede9fe] text-[#5b21b6] border border-[#c4b5fd]">
            Keycloak OIDC ({authConfig?.keycloak.realm || 'cybersentinel'})
          </span>
          <span className="px-3 py-1.5 rounded-full bg-[#edf7ef] text-[#047857] border border-[#86c9a0]">
            Sarvam AI + PostgreSQL + Grafana
          </span>
        </div>
      </header>

      {/* Main Two-Column Executive Landing + Auth Portal */}
      <main
        id="main-content"
        className="flex-1 max-w-[1440px] w-full mx-auto px-4 md:px-8 py-4 grid grid-cols-1 lg:grid-cols-12 gap-6 items-start"
      >
        {/* Left Showcase Column: Attractive High-Impact Index Story */}
        <section className="lg:col-span-7 space-y-5">
          <div className="pastel-card pastel-lavender p-6 md:p-8 space-y-4">
            <div className="flex flex-wrap items-center gap-2 text-[11px] font-black uppercase tracking-wider">
              <span className="px-3 py-1 rounded-full bg-[#e11d48] text-white">
                Zero Blind Spots
              </span>
              <span className="px-3 py-1 rounded-full bg-[#2563eb] text-white">
                Evidence-Backed VAPT
              </span>
              <span className="px-3 py-1 rounded-full bg-[#059669] text-white">
                Cryptographic Audit Trail
              </span>
            </div>

            <h1 className="text-3xl md:text-5xl font-black tracking-tight text-[#141923] leading-[1.12]">
              Turn Raw Scanner Alerts Into{' '}
              <span className="text-[#7c3aed]">Boardroom Risk Clarity</span>.
            </h1>

            <p className="text-sm md:text-base font-semibold text-[#334155] leading-relaxed">
              Ordinary vulnerability tools stop at technical noise.{' '}
              <strong className="text-[#141923]">CyberSentinel GRC</strong> fuses network discovery,
              penetration testing, business-asset criticality, deterministic risk modeling,{' '}
              <strong className="text-[#047857]">ISO/IEC 27001:2022 Annex A</strong> accountability,
              and <strong className="text-[#6d28d9]">Sarvam AI Copilot</strong> inside one unified command center.
            </p>

            {/* Executive Contrast Statement Quote */}
            <div className="p-4 rounded-2xl bg-white/90 border-2 border-[#c4b5fd] space-y-1.5 shadow-sm">
              <div className="text-[11px] font-black uppercase tracking-wider text-[#7c3aed]">
                The CyberSentinel Difference
              </div>
              <p className="text-xs md:text-sm font-bold text-[#141923] leading-relaxed">
                “This vulnerability doesn’t just exist on port 443 — it exposes a Tier-5 business-critical
                asset, elevates organizational risk to <span className="text-[#e11d48]">96.0 / 100</span>, breaches{' '}
                <span className="text-[#0891b2]">ISO 27001 controls A.8.26 &amp; A.8.8</span>, requires remediation
                within <span className="text-[#ea580c]">3 days</span>, and locks verification with SHA-256 evidence.”
              </p>
            </div>

            {/* Live Pre-Login Architecture Metrics Strip */}
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 pt-1">
              <div className="p-3 rounded-xl bg-white/85 border border-[#c6bfa9]">
                <div className="text-2xl font-black text-[#e11d48] tabular-nums">3 Scanners</div>
                <div className="text-[11px] font-bold text-[#475569]">Nmap • Greenbone • ZAP</div>
              </div>
              <div className="p-3 rounded-xl bg-white/85 border border-[#c6bfa9]">
                <div className="text-2xl font-black text-[#059669] tabular-nums">14 Controls</div>
                <div className="text-[11px] font-bold text-[#475569]">ISO 27001:2022 Annex A</div>
              </div>
              <div className="p-3 rounded-xl bg-white/85 border border-[#c6bfa9]">
                <div className="text-2xl font-black text-[#7c3aed] tabular-nums">Sarvam AI</div>
                <div className="text-[11px] font-bold text-[#475569]">sarvam-105b + Vision OCR</div>
              </div>
              <div className="p-3 rounded-xl bg-white/85 border border-[#c6bfa9]">
                <div className="text-2xl font-black text-[#0891b2] tabular-nums">SHA-256</div>
                <div className="text-[11px] font-bold text-[#475569]">Chained Audit Ledger</div>
              </div>
            </div>
          </div>

          {/* 4 Ultracolored Architecture Pillar Cards */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            {ARCHITECTURE_PILLARS.map((item) => (
              <article key={item.code} className={`pastel-card ${item.surface} p-4 space-y-2`}>
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className={`px-2.5 py-0.5 rounded-full text-[11px] font-black shrink-0 whitespace-nowrap ${item.accent}`}>
                    PILLAR {item.code}
                  </span>
                  <span className="text-[11px] font-extrabold text-[#334155]">{item.subtitle}</span>
                </div>
                <h2 className="text-base font-extrabold text-[#141923]">{item.title}</h2>
                <p className="text-xs font-semibold text-[#334155] leading-relaxed">{item.copy}</p>
              </article>
            ))}
          </div>
        </section>

        {/* Right Authentication Card Column */}
        <section className="lg:col-span-5 space-y-4">
          <div className="pastel-card p-6 md:p-7 space-y-5 bg-[#fffdf8]">
            <div className="flex items-center justify-between gap-3">
              <div>
                <span className="px-2.5 py-1 rounded-full text-[11px] font-extrabold bg-[#141923] text-white uppercase">
                  Authenticated Security Access
                </span>
                <h2 className="mt-2 text-2xl font-black text-[#141923]">
                  {mode === 'login' ? 'Sign In to Command Portal' : 'Provision Security Analyst'}
                </h2>
                <p className="text-xs font-semibold text-[#475569]">
                  PBKDF2-SHA256 verification • Signed Bearer JWT • Keycloak OIDC Compatible
                </p>
              </div>
            </div>

            {/* Mode Switcher */}
            <div className="grid grid-cols-2 gap-2 p-1 rounded-xl bg-[#f3eee1] border border-[#c6bfa9]">
              <button
                type="button"
                onClick={() => setMode('login')}
                className={`py-2 rounded-lg text-xs font-extrabold transition ${
                  mode === 'login'
                    ? 'bg-[#7c3aed] text-white shadow-sm'
                    : 'text-[#334155] hover:bg-white/60'
                }`}
              >
                Authorized Sign In
              </button>
              <button
                type="button"
                onClick={() => {
                  setMode('register');
                  setUsername('');
                  setPassword('');
                }}
                className={`py-2 rounded-lg text-xs font-extrabold transition ${
                  mode === 'register'
                    ? 'bg-[#059669] text-white shadow-sm'
                    : 'text-[#334155] hover:bg-white/60'
                }`}
              >
                Register Operator
              </button>
            </div>

            <form onSubmit={handleSubmit} className="space-y-3.5">
              {mode === 'register' && (
                <>
                  <div>
                    <label htmlFor="auth-fullname" className="block text-xs font-extrabold text-[#1e293b] mb-1">
                      Full Name
                    </label>
                    <input
                      id="auth-fullname"
                      required
                      autoComplete="name"
                      placeholder="e.g. Karthik Subramanian"
                      value={fullName}
                      onChange={(e) => setFullName(e.target.value)}
                      className="w-full px-3.5 py-2.5 rounded-xl border-2 border-[#c6bfa9] bg-white text-sm font-semibold"
                    />
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <div>
                      <label htmlFor="auth-email" className="block text-xs font-extrabold text-[#1e293b] mb-1">
                        Corporate Email
                      </label>
                      <input
                        id="auth-email"
                        type="email"
                        required
                        autoComplete="email"
                        placeholder="analyst@corp.local"
                        value={email}
                        onChange={(e) => setEmail(e.target.value)}
                        className="w-full px-3.5 py-2.5 rounded-xl border-2 border-[#c6bfa9] bg-white text-sm font-semibold"
                      />
                    </div>
                    <div>
                      <label htmlFor="auth-reg-role" className="block text-xs font-extrabold text-[#1e293b] mb-1">
                        RBAC Role
                      </label>
                      <select
                        id="auth-reg-role"
                        value={registerRole}
                        onChange={(e) => setRegisterRole(e.target.value as RoleName)}
                        className="w-full px-3 py-2.5 rounded-xl border-2 border-[#c6bfa9] bg-white text-sm font-bold"
                      >
                        <option value="analyst">Security Analyst</option>
                        <option value="auditor">ISO Lead Auditor</option>
                        <option value="owner">Asset Owner</option>
                      </select>
                    </div>
                  </div>
                </>
              )}

              <div>
                <label htmlFor="auth-username" className="block text-xs font-extrabold text-[#1e293b] mb-1">
                  Operator Username
                </label>
                <input
                  id="auth-username"
                  required
                  autoComplete="username"
                  placeholder="admin / analyst / auditor / owner"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  className="w-full px-3.5 py-2.5 rounded-xl border-2 border-[#c6bfa9] bg-white text-sm font-semibold"
                />
              </div>

              <div>
                <label htmlFor="auth-password" className="block text-xs font-extrabold text-[#1e293b] mb-1">
                  Passphrase
                </label>
                <input
                  id="auth-password"
                  type="password"
                  required
                  autoComplete={mode === 'login' ? 'current-password' : 'new-password'}
                  placeholder="Enter passphrase"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className="w-full px-3.5 py-2.5 rounded-xl border-2 border-[#c6bfa9] bg-white text-sm font-semibold"
                />
              </div>

              <button
                type="submit"
                disabled={busy}
                className="w-full py-3 rounded-xl font-black text-sm text-white bg-[#7c3aed] hover:bg-[#6d28d9] shadow-sm transition disabled:opacity-50"
              >
                {busy
                  ? 'Verifying Credentials...'
                  : mode === 'login'
                  ? 'Authenticate & Launch Command Dashboard'
                  : 'Create Account & Enter Workspace'}
              </button>
            </form>

            {/* Quick Role Selector Personas for Evaluation Walkthrough */}
            <div className="pt-2 border-t border-[#e5dec9] space-y-2.5">
              <div className="flex items-center justify-between">
                <span className="text-xs font-black uppercase tracking-wider text-[#334155]">
                  1-Click Evaluation Personas
                </span>
                <span className="text-[11px] font-semibold text-[#64748b]">
                  Click card to pre-fill credentials
                </span>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                {PERSONA_CARDS.map((p) => (
                  <button
                    key={p.role}
                    type="button"
                    onClick={() => {
                      setMode('login');
                      setUsername(p.username);
                      setPassword(p.password);
                    }}
                    className={`pastel-card ${p.tint} p-2.5 text-left hover:translate-y-[-1px] transition`}
                  >
                    <div className="flex items-center justify-between gap-1">
                      <span className={`px-2 py-0.5 rounded-full text-[10px] font-black ${p.pill}`}>
                        {p.badge}
                      </span>
                      <span className="font-mono text-[10px] font-bold text-[#334155]">
                        {p.username}
                      </span>
                    </div>
                    <div className="mt-1 text-xs font-extrabold text-[#141923]">{p.title}</div>
                    <div className="text-[11px] font-semibold text-[#475569] leading-snug mt-0.5">
                      {p.scope}
                    </div>
                  </button>
                ))}
              </div>

              <button
                type="button"
                onClick={() => onQuickEnterRole('admin')}
                className="w-full py-2.5 rounded-xl font-extrabold text-xs text-[#047857] bg-[#edf7ef] border-2 border-[#059669] hover:bg-[#dcfce7] transition"
              >
                Skip Login &amp; Preview Controlled Demo Workspace as Admin
              </button>
            </div>
          </div>
        </section>
      </main>
    </div>
  );
}
