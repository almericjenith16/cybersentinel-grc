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
    tint: 'border-indigo-500/30 bg-indigo-950/25 hover:border-indigo-400/60',
    pill: 'bg-indigo-500/20 text-indigo-300 border border-indigo-500/40',
    scope: 'Full asset governance, live scanning, verification & audit exports',
  },
  {
    role: 'analyst',
    username: 'analyst',
    password: 'Analyst@123!',
    title: 'Priya Nair • SecOps Analyst',
    badge: 'VAPT & SCANS',
    tint: 'border-rose-500/30 bg-rose-950/20 hover:border-rose-400/60',
    pill: 'bg-rose-500/20 text-rose-300 border border-rose-500/40',
    scope: 'Run live HTTP/TCP probes, parse Nmap/ZAP/Greenbone, score risks',
  },
  {
    role: 'auditor',
    username: 'auditor',
    password: 'Auditor@123!',
    title: 'Vikram Rao • ISO Lead Auditor',
    badge: 'COMPLIANCE',
    tint: 'border-emerald-500/30 bg-emerald-950/20 hover:border-emerald-400/60',
    pill: 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40',
    scope: 'Inspect SHA-256 vault, approve fix closures & sign ISO Annex A checks',
  },
  {
    role: 'owner',
    username: 'owner',
    password: 'Owner@123!',
    title: 'Deepak Kumar • Infra Owner',
    badge: 'REMEDIATION',
    tint: 'border-amber-500/30 bg-amber-950/20 hover:border-amber-400/60',
    pill: 'bg-amber-500/20 text-amber-300 border border-amber-500/40',
    scope: 'Patch servers/APIs & upload fix proof (verification restricted)',
  },
];

const ARCHITECTURE_PILLARS = [
  {
    code: '01',
    title: 'Multi-Scanner & Live Probe Ingestion',
    subtitle: 'Nmap XML • Greenbone • OWASP ZAP • Live TCP/HTTP',
    copy: 'Captures genuine HTTP header and endpoint scan evidence while strictly labeling simulated multi-VM lab telemetry.',
    accent: 'bg-sky-500/15 text-sky-300 border border-sky-500/40',
  },
  {
    code: '02',
    title: 'Deterministic Business-Risk Engine',
    subtitle: 'Likelihood × Asset Criticality × Exposure',
    copy: 'Translates raw CVSS severity into weighted 0–100 organizational exposure, SLA deadlines, and boardroom narratives.',
    accent: 'bg-rose-500/15 text-rose-300 border border-rose-500/40',
  },
  {
    code: '03',
    title: 'ISO/IEC 27001:2022 Annex A Telemetry',
    subtitle: '14 Mapped Technical & Governance Controls',
    copy: 'Automatically recalculates live compliance percentages and records SHA-256 evidence artifacts when fixes verify.',
    accent: 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/40',
  },
  {
    code: '04',
    title: 'Sarvam AI Copilot & Document Intelligence',
    subtitle: 'sarvam-105b • English, Tamil & Hindi',
    copy: 'Delivers multilingual AI insights grounded strictly in database findings, Document AI parsing, and Grafana telemetry.',
    accent: 'bg-indigo-500/15 text-indigo-300 border border-indigo-500/40',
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
        notify(`Authenticated as ${res.user.full_name} — signed JWT session active.`, 'success');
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
        notify(`Provisioned operator ${fullName} (${reg.role}).`, 'success');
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
      <div className="h-[3px] w-full ultra-spectrum-bar" aria-hidden="true" />

      <header className="max-w-[1440px] w-full mx-auto px-4 md:px-8 pt-6 pb-4 flex flex-wrap items-center justify-between gap-3 border-b border-slate-800/80">
        <div className="flex items-center gap-3.5">
          <div
            className="w-10 h-10 rounded-xl flex items-center justify-center font-black text-sky-400 text-base bg-slate-900 border border-sky-500/40 shadow-inner"
            aria-hidden="true"
          >
            CS
          </div>
          <div>
            <span className="text-lg font-extrabold tracking-tight text-slate-100">
              CyberSentinel <span className="text-sky-400">GRC</span>
            </span>
            <p className="text-xs font-medium text-slate-400">
              Enterprise Security Governance, Risk &amp; VAPT Command Center
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-[11px] font-semibold">
          <span className="px-2.5 py-1 rounded-md bg-slate-900 text-slate-300 border border-slate-700">
            ISO/IEC 27001:2022 Annex A
          </span>
          <span className="px-2.5 py-1 rounded-md bg-slate-900 text-sky-300 border border-sky-500/30">
            Keycloak OIDC ({authConfig?.keycloak.realm || 'cybersentinel'})
          </span>
          <span className="px-2.5 py-1 rounded-md bg-slate-900 text-emerald-300 border border-emerald-500/30">
            Sarvam AI + PostgreSQL + Grafana
          </span>
        </div>
      </header>

      <main
        id="main-content"
        className="flex-1 max-w-[1440px] w-full mx-auto px-4 md:px-8 py-6 grid grid-cols-1 lg:grid-cols-12 gap-6 items-start"
      >
        <section className="lg:col-span-7 space-y-5">
          <div className="pastel-card p-6 md:p-8 space-y-5">
            <div className="flex flex-wrap items-center gap-2 text-[11px] font-bold uppercase tracking-wider">
              <span className="px-2.5 py-1 rounded bg-rose-500/15 text-rose-300 border border-rose-500/30">
                Zero Blind Spots
              </span>
              <span className="px-2.5 py-1 rounded bg-sky-500/15 text-sky-300 border border-sky-500/30">
                Evidence-Backed VAPT
              </span>
              <span className="px-2.5 py-1 rounded bg-emerald-500/15 text-emerald-300 border border-emerald-500/30">
                Cryptographic Audit Trail
              </span>
            </div>

            <h1 className="text-3xl md:text-5xl font-extrabold tracking-tight text-slate-50 leading-[1.12]">
              Turn Raw Scanner Alerts Into{' '}
              <span className="text-sky-400">Boardroom Risk Clarity</span>.
            </h1>

            <p className="text-sm md:text-base font-normal text-slate-300 leading-relaxed max-w-[68ch]">
              Ordinary vulnerability tools stop at technical noise.{' '}
              <strong className="text-white font-semibold">CyberSentinel GRC</strong> fuses network discovery,
              penetration testing, business-asset criticality, deterministic risk modeling,{' '}
              <strong className="text-emerald-400 font-semibold">ISO/IEC 27001:2022 Annex A</strong> accountability,
              and <strong className="text-sky-400 font-semibold">Sarvam AI Copilot</strong> inside one unified command center.
            </p>

            <div className="p-4 rounded-xl bg-slate-950/80 border border-slate-800 border-l-4 border-l-sky-400 space-y-1.5">
              <div className="text-[11px] font-bold uppercase tracking-wider text-sky-400">
                The CyberSentinel Difference
              </div>
              <p className="text-xs md:text-sm font-medium text-slate-200 leading-relaxed">
                “This vulnerability doesn’t just exist on port 443 — it exposes a Tier-5 business-critical
                asset, elevates organizational risk to <span className="font-mono font-bold text-rose-400">96.0 / 100</span>, breaches{' '}
                <span className="font-mono font-bold text-sky-300">ISO 27001 controls A.8.26 &amp; A.8.8</span>, requires remediation
                within <span className="font-mono font-bold text-amber-300">3 days</span>, and locks verification with SHA-256 evidence.”
              </p>
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 pt-1">
              <div className="p-3.5 rounded-xl bg-slate-900/90 border border-slate-800">
                <div className="text-xl font-extrabold text-rose-400 tabular-nums">3 Scanners</div>
                <div className="text-[11px] font-medium text-slate-400">Nmap • Greenbone • ZAP</div>
              </div>
              <div className="p-3.5 rounded-xl bg-slate-900/90 border border-slate-800">
                <div className="text-xl font-extrabold text-emerald-400 tabular-nums">14 Controls</div>
                <div className="text-[11px] font-medium text-slate-400">ISO 27001:2022 Annex A</div>
              </div>
              <div className="p-3.5 rounded-xl bg-slate-900/90 border border-slate-800">
                <div className="text-xl font-extrabold text-sky-400 tabular-nums">Sarvam AI</div>
                <div className="text-[11px] font-medium text-slate-400">sarvam-105b + Vision OCR</div>
              </div>
              <div className="p-3.5 rounded-xl bg-slate-900/90 border border-slate-800">
                <div className="text-xl font-extrabold text-indigo-400 tabular-nums">SHA-256</div>
                <div className="text-[11px] font-medium text-slate-400">Chained Audit Ledger</div>
              </div>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            {ARCHITECTURE_PILLARS.map((item) => (
              <article key={item.code} className="pastel-card p-4 space-y-2 hover:border-slate-700 transition">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className={`px-2 py-0.5 rounded text-[10px] font-bold tracking-wide shrink-0 whitespace-nowrap ${item.accent}`}>
                    PILLAR {item.code}
                  </span>
                  <span className="text-[11px] font-medium text-slate-400">{item.subtitle}</span>
                </div>
                <h2 className="text-sm font-bold text-slate-100">{item.title}</h2>
                <p className="text-xs text-slate-400 leading-relaxed">{item.copy}</p>
              </article>
            ))}
          </div>
        </section>

        <section className="lg:col-span-5">
          <div className="pastel-card p-6 md:p-7 space-y-5">
            <div>
              <span className="px-2.5 py-0.5 rounded text-[10px] font-bold tracking-wider bg-slate-800 text-sky-300 border border-slate-700 uppercase">
                Authenticated Security Access
              </span>
              <h2 className="mt-2.5 text-2xl font-extrabold text-slate-50">
                {mode === 'login' ? 'Sign In to Command Portal' : 'Provision Security Analyst'}
              </h2>
              <p className="text-xs font-medium text-slate-400">
                PBKDF2-SHA256 verification • Signed Bearer JWT • Keycloak OIDC Compatible
              </p>
            </div>

            <div className="grid grid-cols-2 gap-1.5 p-1 rounded-lg bg-slate-950 border border-slate-800">
              <button
                type="button"
                onClick={() => setMode('login')}
                className={`py-2 rounded-md text-xs font-bold transition ${
                  mode === 'login'
                    ? 'bg-sky-500 text-slate-950 shadow-sm'
                    : 'text-slate-400 hover:text-slate-200'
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
                className={`py-2 rounded-md text-xs font-bold transition ${
                  mode === 'register'
                    ? 'bg-emerald-500 text-slate-950 shadow-sm'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Register Operator
              </button>
            </div>

            <form onSubmit={handleSubmit} className="space-y-3.5">
              {mode === 'register' && (
                <>
                  <div>
                    <label htmlFor="auth-fullname" className="block text-xs font-semibold text-slate-300 mb-1">
                      Full Name
                    </label>
                    <input
                      id="auth-fullname"
                      required
                      autoComplete="name"
                      placeholder="e.g. Karthik Subramanian"
                      value={fullName}
                      onChange={(e) => setFullName(e.target.value)}
                      className="w-full px-3.5 py-2.5 rounded-lg border border-slate-700 bg-slate-950 text-slate-100 text-sm"
                    />
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <div>
                      <label htmlFor="auth-email" className="block text-xs font-semibold text-slate-300 mb-1">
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
                        className="w-full px-3.5 py-2.5 rounded-lg border border-slate-700 bg-slate-950 text-slate-100 text-sm"
                      />
                    </div>
                    <div>
                      <label htmlFor="auth-reg-role" className="block text-xs font-semibold text-slate-300 mb-1">
                        RBAC Role
                      </label>
                      <select
                        id="auth-reg-role"
                        value={registerRole}
                        onChange={(e) => setRegisterRole(e.target.value as RoleName)}
                        className="w-full px-3 py-2.5 rounded-lg border border-slate-700 bg-slate-950 text-slate-100 text-sm font-semibold"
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
                <label htmlFor="auth-username" className="block text-xs font-semibold text-slate-300 mb-1">
                  Operator Username
                </label>
                <input
                  id="auth-username"
                  required
                  autoComplete="username"
                  placeholder="admin / analyst / auditor / owner"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  className="w-full px-3.5 py-2.5 rounded-lg border border-slate-700 bg-slate-950 text-slate-100 text-sm font-medium"
                />
              </div>

              <div>
                <label htmlFor="auth-password" className="block text-xs font-semibold text-slate-300 mb-1">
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
                  className="w-full px-3.5 py-2.5 rounded-lg border border-slate-700 bg-slate-950 text-slate-100 text-sm font-medium"
                />
              </div>

              <button
                type="submit"
                disabled={busy}
                className="w-full py-2.5 rounded-lg font-bold text-sm text-slate-950 bg-sky-400 hover:bg-sky-300 transition disabled:opacity-50"
              >
                {busy
                  ? 'Verifying Credentials...'
                  : mode === 'login'
                  ? 'Authenticate & Launch Command Dashboard'
                  : 'Create Account & Enter Workspace'}
              </button>
            </form>

            <div className="pt-3 border-t border-slate-800 space-y-2.5">
              <div className="flex items-center justify-between">
                <span className="text-[11px] font-bold uppercase tracking-wider text-slate-400">
                  1-Click Evaluation Personas
                </span>
                <span className="text-[11px] text-slate-500">Click card to pre-fill</span>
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
                    className={`rounded-lg border p-2.5 text-left transition ${p.tint}`}
                  >
                    <div className="flex items-center justify-between gap-1">
                      <span className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${p.pill}`}>
                        {p.badge}
                      </span>
                      <span className="font-mono text-[10px] text-slate-400">{p.username}</span>
                    </div>
                    <div className="mt-1.5 text-xs font-bold text-slate-100">{p.title}</div>
                    <div className="text-[11px] text-slate-400 leading-snug mt-0.5">{p.scope}</div>
                  </button>
                ))}
              </div>

              <button
                type="button"
                onClick={() => onQuickEnterRole('admin')}
                className="w-full py-2.5 rounded-lg font-bold text-xs text-emerald-300 bg-emerald-500/10 border border-emerald-500/35 hover:bg-emerald-500/20 transition"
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
