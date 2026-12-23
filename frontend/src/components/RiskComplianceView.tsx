import React, { useState } from 'react';
import { apiRequest, SEVERITY_STYLES } from '../api';
import type { AssetRecord, ComplianceSummary, NotifyTone, RiskRecord } from '../types';

interface Props {
  assets: AssetRecord[];
  risks: RiskRecord[];
  compliance: ComplianceSummary | null;
  notify: (message: string, tone?: NotifyTone) => void;
}

interface SimResponse {
  simulation_note: string;
  residual_risk_score: number;
  risk_level: string;
  business_narrative: string;
}

export default function RiskComplianceView({ assets, risks, compliance, notify }: Props) {
  const [simForm, setSimForm] = useState({
    asset_id: assets[0]?.id ? String(assets[0].id) : '',
    vuln_title: 'Simulated Critical Auth Bypass',
    severity: 'Critical',
    cvss_score: 9.2,
    business_criticality: 5,
    exposure: 'Internet-Facing',
  });
  const [simResult, setSimResult] = useState<SimResponse | null>(null);

  const controls = compliance?.controls || [];
  const pct = compliance?.compliance_percentage ?? 0;

  async function runSimulation(e: React.FormEvent) {
    e.preventDefault();
    try {
      const res = await apiRequest<SimResponse>('/risks/simulate', {
        method: 'POST',
        body: JSON.stringify({
          ...simForm,
          asset_id: simForm.asset_id ? Number(simForm.asset_id) : null,
          cvss_score: Number(simForm.cvss_score),
          business_criticality: Number(simForm.business_criticality),
        }),
      });
      setSimResult(res);
    } catch (err) {
      notify((err as Error).message, 'error');
    }
  }

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        <section className="xl:col-span-5 pastel-card pastel-lavender p-5 space-y-4">
          <div>
            <span className="px-2.5 py-1 rounded-full text-[11px] font-extrabold bg-[#7c3aed] text-white uppercase">
              Module 4 • Deterministic Risk Engine
            </span>
            <h2 className="mt-2 text-xl font-extrabold text-[#141923]">
              Business-Risk Calculator &amp; Simulator
            </h2>
            <p className="text-xs font-semibold text-[#475569]">
              See how asset business criticality &amp; exposure amplify raw technical severity into organizational risk.
            </p>
          </div>

          <form onSubmit={runSimulation} className="space-y-3">
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label htmlFor="sim-sev" className="block text-xs font-extrabold text-[#1e293b] mb-1">
                  Technical Severity
                </label>
                <select
                  id="sim-sev"
                  value={simForm.severity}
                  onChange={(e) => setSimForm({ ...simForm, severity: e.target.value })}
                  className="w-full px-2.5 py-2 rounded-xl border-2 border-[#b7a2f1] bg-white text-xs font-bold"
                >
                  <option value="Critical">Critical</option>
                  <option value="High">High</option>
                  <option value="Medium">Medium</option>
                  <option value="Low">Low</option>
                </select>
              </div>
              <div>
                <label htmlFor="sim-exp" className="block text-xs font-extrabold text-[#1e293b] mb-1">
                  Exposure Surface
                </label>
                <select
                  id="sim-exp"
                  value={simForm.exposure}
                  onChange={(e) => setSimForm({ ...simForm, exposure: e.target.value })}
                  className="w-full px-2.5 py-2 rounded-xl border-2 border-[#b7a2f1] bg-white text-xs font-bold"
                >
                  <option value="Internet-Facing">Internet-Facing (1.25x)</option>
                  <option value="Internal-DMZ">Internal-DMZ (1.0x)</option>
                  <option value="Restricted-LAN">Restricted-LAN (0.80x)</option>
                </select>
              </div>
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div>
                <label htmlFor="sim-cvss" className="block text-xs font-extrabold text-[#1e293b] mb-1">
                  CVSS Score ({simForm.cvss_score})
                </label>
                <input
                  id="sim-cvss"
                  type="range"
                  min={1}
                  max={10}
                  step={0.1}
                  value={simForm.cvss_score}
                  onChange={(e) => setSimForm({ ...simForm, cvss_score: Number(e.target.value) })}
                  className="w-full accent-[#e11d48]"
                />
              </div>
              <div>
                <label htmlFor="sim-crit" className="block text-xs font-extrabold text-[#1e293b] mb-1">
                  Asset Criticality ({simForm.business_criticality}/5)
                </label>
                <input
                  id="sim-crit"
                  type="range"
                  min={1}
                  max={5}
                  step={1}
                  value={simForm.business_criticality}
                  onChange={(e) => setSimForm({ ...simForm, business_criticality: Number(e.target.value) })}
                  className="w-full accent-[#7c3aed]"
                />
              </div>
            </div>

            <button
              type="submit"
              className="w-full py-2.5 rounded-xl font-extrabold text-sm text-white bg-[#7c3aed] hover:bg-[#6d28d9]"
            >
              Simulate Organizational Business Risk
            </button>
          </form>

          {simResult && (
            <div className="p-4 rounded-xl bg-white border-2 border-[#7c3aed] space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-[11px] font-extrabold uppercase px-2 py-0.5 rounded-full bg-[#fef3c7] text-[#92400e]">
                  {simResult.simulation_note}
                </span>
                <span className="text-2xl font-black text-[#e11d48] tabular-nums">
                  {simResult.residual_risk_score}/100 ({simResult.risk_level})
                </span>
              </div>
              <p className="text-xs font-semibold text-[#1e293b] leading-relaxed">
                {simResult.business_narrative}
              </p>
            </div>
          )}
        </section>

        <section className="xl:col-span-7 pastel-card pastel-sage p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <span className="px-2.5 py-1 rounded-full text-[11px] font-extrabold bg-[#059669] text-white uppercase">
                Module 5 • ISO/IEC 27001:2022 Annex A
              </span>
              <h2 className="mt-2 text-xl font-extrabold text-[#141923]">
                Live Control Compliance Scorecard
              </h2>
            </div>
            <div className="text-right">
              <div className="text-4xl font-black text-[#047857] tabular-nums">{pct}%</div>
              <div className="text-xs font-bold text-[#334155]">
                {compliance?.compliant_controls ?? 0} Compliant • {compliance?.partial_controls ?? 0} Partial •{' '}
                {compliance?.non_compliant_controls ?? 0} Non-Compliant
              </div>
            </div>
          </div>

          <div className="h-4 w-full rounded-full bg-white border border-[#93c5a6] overflow-hidden">
            <div
              className="h-full rounded-full transition-all bg-[#059669]"
              style={{ width: `${Math.max(5, pct)}%` }}
            />
          </div>

          <div tabIndex={0} role="region" aria-label="ISO 27001 Annex A Controls Matrix" className="table-wrapper max-h-[380px]">
            <table>
              <thead>
                <tr>
                  <th scope="col">Control</th>
                  <th scope="col">Title &amp; Domain</th>
                  <th scope="col">Open</th>
                  <th scope="col">Verified</th>
                  <th scope="col">Compliance Status</th>
                </tr>
              </thead>
              <tbody>
                {controls.map((c) => (
                  <tr key={c.control_code}>
                    <th scope="row" className="font-mono font-black text-sm text-[#0891b2]">
                      {c.control_code}
                    </th>
                    <td className="text-xs">
                      <div className="font-extrabold text-[#141923]">{c.title}</div>
                      <div className="text-[#475569]">{c.domain}</div>
                    </td>
                    <td className="font-extrabold text-sm text-center text-[#be123c] tabular-nums">{c.open_findings}</td>
                    <td className="font-extrabold text-sm text-center text-[#047857] tabular-nums">{c.verified_findings}</td>
                    <td>
                      <span
                        className={`px-2.5 py-1 rounded-full text-xs font-extrabold ${
                          c.status === 'Compliant'
                            ? 'bg-[#059669] text-white'
                            : c.status === 'Partial'
                            ? 'bg-[#d97706] text-white'
                            : 'bg-[#e11d48] text-white'
                        }`}
                      >
                        {c.status} ({c.attainment_pct}%)
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      </div>

      <section className="pastel-card p-5 space-y-3">
        <h3 id="risk-register-caption" className="text-lg font-extrabold text-[#141923]">
          Business-Impact Prioritized Risk Register ({risks.length})
        </h3>
        <div tabIndex={0} role="region" aria-labelledby="risk-register-caption" className="table-wrapper">
          <table>
            <thead>
              <tr>
                <th scope="col">Asset (Criticality)</th>
                <th scope="col">Inherent vs Residual</th>
                <th scope="col">L × I × Exp</th>
                <th scope="col">SLA</th>
                <th scope="col">Integrated Business Risk Narrative</th>
              </tr>
            </thead>
            <tbody>
              {risks.map((r) => {
                const st = SEVERITY_STYLES[r.risk_level] || SEVERITY_STYLES.Medium;
                return (
                  <tr key={r.id}>
                    <th scope="row" className="text-xs font-extrabold text-[#141923]">
                      <div>{r.asset_name}</div>
                      <span className="text-[#7c3aed]">Tier {r.asset_criticality}/5 • {r.vuln_status}</span>
                    </th>
                    <td className="text-xs font-extrabold tabular-nums">
                      <span className="text-[#64748b] line-through mr-1.5">{r.inherent_risk_score}</span>
                      <span className={`px-2 py-0.5 rounded-full ${st.pill}`}>{r.residual_risk_score}/100</span>
                    </td>
                    <td className="text-xs font-mono font-bold">
                      {r.likelihood_score} × {r.impact_score} × {r.exposure_multiplier}
                    </td>
                    <td className="text-xs font-extrabold text-[#c2410c]">{r.sla_days}d</td>
                    <td className="text-xs text-[#1e293b] leading-relaxed">{r.business_narrative}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
