import { useMemo } from 'react';
import { SEVERITY_STYLES, provenanceBadge } from '../api';
import type { ComplianceSummary, DashboardPayload, Finding, TabId } from '../types';

interface Props {
  dashboard: DashboardPayload | null;
  compliance: ComplianceSummary | null;
  onNavigate: (tab: TabId) => void;
  onInspectFinding: (finding: Finding) => void;
}

export default function DashboardView({ dashboard, compliance, onNavigate, onInspectFinding }: Props) {
  const kpis = dashboard?.kpis;
  const sev = dashboard?.severity_distribution || { Critical: 0, High: 0, Medium: 0, Low: 0 };
  const recent = dashboard?.recent_findings || [];
  const assets = dashboard?.asset_risk_breakdown || [];
  const prov = dashboard?.provenance_counts || { actual_scan_findings: 0, lab_simulation_findings: 0 };

  const totalSev = Math.max(1, sev.Critical + sev.High + sev.Medium + sev.Low);
  const sevSlices = useMemo(() => {
    const items: Array<{ key: 'Critical' | 'High' | 'Medium' | 'Low'; val: number; color: string; rowCls: string }> = [
      { key: 'Critical', val: sev.Critical, color: '#f43f5e', rowCls: 'bg-rose-950/20 border-rose-500/25' },
      { key: 'High', val: sev.High, color: '#fb923c', rowCls: 'bg-orange-950/20 border-orange-500/25' },
      { key: 'Medium', val: sev.Medium, color: '#fbbf24', rowCls: 'bg-amber-950/20 border-amber-500/25' },
      { key: 'Low', val: sev.Low, color: '#38bdf8', rowCls: 'bg-sky-950/20 border-sky-500/25' },
    ];
    let acc = 0;
    return items.map((item) => {
      const pct = (item.val / totalSev) * 100;
      const start = acc;
      acc += pct;
      return { ...item, pct: Math.round(pct), start, end: acc };
    });
  }, [sev, totalSev]);

  const conicGradient = sevSlices
    .map((s) => `${s.color} ${s.start.toFixed(1)}% ${s.end.toFixed(1)}%`)
    .join(', ');

  const featuredFinding =
    [...recent]
      .filter((f) => f.status !== 'Verified')
      .sort((a, b) => (b.residual_risk_score || 0) - (a.residual_risk_score || 0))[0] || recent[0];

  const kpiCards: Array<{
    label: string;
    value: string | number;
    suffix?: string;
    hint: string;
    accentText: string;
    pill: string;
    borderTop: string;
    onClick: () => void;
  }> = [
    {
      label: 'Total Registered Assets',
      value: kpis?.total_assets ?? 0,
      hint: 'Servers, APIs, Web & Auth',
      accentText: 'text-sky-400',
      pill: 'bg-sky-500/15 text-sky-300 border border-sky-500/35',
      borderTop: 'border-t-2 border-t-sky-400',
      onClick: () => onNavigate('assets'),
    },
    {
      label: 'Critical Vulnerabilities',
      value: kpis?.critical_vulnerabilities ?? 0,
      hint: 'Immediate 72h SLA action',
      accentText: 'text-rose-400',
      pill: 'bg-rose-500/15 text-rose-300 border border-rose-500/35',
      borderTop: 'border-t-2 border-t-rose-400',
      onClick: () => onNavigate('scanner'),
    },
    {
      label: 'High-Risk Assets',
      value: kpis?.high_risk_assets ?? 0,
      hint: 'Residual Risk >= 58 / 100',
      accentText: 'text-orange-400',
      pill: 'bg-orange-500/15 text-orange-300 border border-orange-500/35',
      borderTop: 'border-t-2 border-t-orange-400',
      onClick: () => onNavigate('risk'),
    },
    {
      label: 'Overall Risk Score',
      value: `${kpis?.overall_risk_score ?? 0}`,
      suffix: '/100',
      hint: 'Likelihood × Impact × Exposure',
      accentText: 'text-indigo-400',
      pill: 'bg-indigo-500/15 text-indigo-300 border border-indigo-500/35',
      borderTop: 'border-t-2 border-t-indigo-400',
      onClick: () => onNavigate('risk'),
    },
    {
      label: 'ISO 27001 Compliance',
      value: `${kpis?.compliance_percentage ?? 0}%`,
      hint: `${compliance?.compliant_controls ?? 0}/${compliance?.total_controls ?? 14} Annex A compliant`,
      accentText: 'text-emerald-400',
      pill: 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/35',
      borderTop: 'border-t-2 border-t-emerald-400',
      onClick: () => onNavigate('risk'),
    },
    {
      label: 'Open Remediation Tasks',
      value: kpis?.open_remediations ?? 0,
      hint: `${kpis?.verified_fixes ?? 0} verified closures`,
      accentText: 'text-amber-300',
      pill: 'bg-amber-500/15 text-amber-300 border border-amber-500/35',
      borderTop: 'border-t-2 border-t-amber-400',
      onClick: () => onNavigate('remediation'),
    },
  ];

  return (
    <div className="space-y-6 w-full min-w-0">
      <section className="pastel-card pastel-lavender p-5 md:p-6 min-w-0">
        <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4 min-w-0">
          <div className="space-y-2.5 max-w-3xl min-w-0">
            <div className="flex flex-wrap items-center gap-2 text-[11px] font-bold uppercase tracking-wider">
              <span className="px-2.5 py-0.5 rounded bg-indigo-500/20 text-indigo-300 border border-indigo-500/40">
                Integrated GRC + VAPT + AI Engine
              </span>
              <span className="px-2.5 py-0.5 rounded bg-emerald-500/15 text-emerald-300 border border-emerald-500/40">
                {prov.actual_scan_findings} Live Measured Evidence
              </span>
              <span className="px-2.5 py-0.5 rounded bg-amber-500/15 text-amber-300 border border-amber-500/40">
                {prov.lab_simulation_findings} Sample VM Lab Data
              </span>
            </div>
            <h2 className="text-xl md:text-2xl font-extrabold text-slate-50">
              Business-Context Risk Intelligence
            </h2>
            {featuredFinding ? (
              <p className="text-sm font-medium text-slate-200 leading-relaxed bg-slate-950/75 p-3.5 rounded-lg border border-slate-800 border-l-4 border-l-sky-400 break-words">
                “{featuredFinding.business_narrative}”
              </p>
            ) : (
              <p className="text-sm text-slate-400">No active open findings — posture compliant.</p>
            )}
          </div>
          <div className="flex flex-wrap gap-2.5 shrink-0 max-w-full">
            <button
              type="button"
              onClick={() => onNavigate('ai')}
              className="px-4 py-2.5 rounded-lg font-bold text-xs text-slate-950 bg-sky-400 hover:bg-sky-300 transition"
            >
              Ask Sarvam AI Copilot
            </button>
            <button
              type="button"
              onClick={() => onNavigate('lab')}
              className="px-4 py-2.5 rounded-lg font-bold text-xs text-emerald-300 bg-emerald-500/15 border border-emerald-500/40 hover:bg-emerald-500/25 transition"
            >
              Live Lab &amp; PDF Report
            </button>
            <button
              type="button"
              onClick={() => featuredFinding && onInspectFinding(featuredFinding)}
              className="px-4 py-2.5 rounded-lg font-bold text-xs text-slate-200 bg-slate-800 border border-slate-700 hover:bg-slate-700 transition"
            >
              Inspect Risk Chain
            </button>
          </div>
        </div>
      </section>

      <section aria-label="Core Cybersecurity GRC KPIs">
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
          {kpiCards.map((card) => (
            <button
              key={card.label}
              type="button"
              onClick={card.onClick}
              className={`pastel-card ${card.borderTop} p-5 text-left hover:border-slate-600 transition`}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-bold uppercase tracking-wider text-slate-400">
                  {card.label}
                </span>
                <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${card.pill}`}>
                  Live Metric
                </span>
              </div>
              <div className={`mt-2.5 flex items-baseline gap-1 font-extrabold tracking-tight ${card.accentText}`}>
                <span className="text-4xl md:text-5xl tabular-nums">{card.value}</span>
                {card.suffix && <span className="text-lg font-semibold text-slate-500">{card.suffix}</span>}
              </div>
              <p className="mt-2 text-xs font-medium text-slate-400">{card.hint}</p>
            </button>
          ))}
        </div>
      </section>

      <section className="grid grid-cols-1 xl:grid-cols-12 gap-5 layout-region-isolate">
        <div className="xl:col-span-5 pastel-card p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-base font-bold text-slate-100">Vulnerability Severity Distribution</h3>
            <span className="text-xs font-bold px-2.5 py-0.5 rounded bg-rose-500/15 text-rose-300 border border-rose-500/35">
              {kpis?.total_active_findings ?? 0} Active
            </span>
          </div>

          <div className="flex flex-col sm:flex-row items-center gap-6">
            <div
              className="relative w-40 h-40 rounded-full shrink-0 border border-slate-700 shadow-lg flex items-center justify-center"
              style={{ background: `conic-gradient(${conicGradient || '#10b981 0% 100%'})` }}
              aria-hidden="true"
            >
              <div className="w-24 h-24 rounded-full bg-[#090d15] border border-slate-700 flex flex-col items-center justify-center">
                <span className="text-2xl font-extrabold text-slate-50 tabular-nums">{kpis?.total_active_findings ?? 0}</span>
                <span className="text-[10px] font-bold uppercase text-slate-400">Open Risks</span>
              </div>
            </div>

            <div className="flex-1 w-full space-y-2.5">
              {sevSlices.map((s) => {
                const st = SEVERITY_STYLES[s.key];
                return (
                  <div key={s.key} className={`p-2.5 rounded-lg border ${s.rowCls}`}>
                    <div className="flex items-center justify-between text-xs font-bold mb-1">
                      <span className={st.text}>
                        {st.icon} {s.key}
                      </span>
                      <span className="text-slate-200 tabular-nums">
                        {s.val} findings ({s.pct}%)
                      </span>
                    </div>
                    <div className="h-2 w-full rounded-full bg-slate-900 overflow-hidden border border-slate-800">
                      <div
                        className="h-full rounded-full transition-all"
                        style={{ width: `${Math.max(4, s.pct)}%`, backgroundColor: s.color }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        </div>

        <div className="xl:col-span-7 pastel-card p-5 space-y-4">
          <div className="flex items-center justify-between gap-2 flex-wrap">
            <div>
              <h3 className="text-base font-bold text-slate-100">Asset Organizational Risk Posture</h3>
              <p className="text-xs text-slate-400">
                Weighted by Business Criticality (1–5), CIA Impact &amp; Exposure
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('assets')}
              className="text-xs font-bold px-3 py-1.5 rounded-lg bg-slate-800 text-sky-300 border border-slate-700 hover:bg-slate-700"
            >
              Manage Assets
            </button>
          </div>

          <div className="space-y-3">
            {assets.map((asset) => {
              const score = asset.risk_score;
              const barColor =
                score >= 80 ? '#f43f5e' : score >= 58 ? '#fb923c' : score >= 32 ? '#fbbf24' : '#10b981';
              const provInfo = provenanceBadge(asset.provenance);
              return (
                <div key={asset.id} className="p-3 rounded-lg bg-slate-900/80 border border-slate-800 space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-bold text-sm text-slate-100">{asset.name}</span>
                      <span className="text-[10px] font-bold uppercase px-2 py-0.5 rounded bg-slate-800 text-slate-300 border border-slate-700">
                        {asset.asset_type} • Crit {asset.criticality}/5
                      </span>
                      <span className={`text-[10px] font-bold px-2 py-0.5 rounded ${provInfo.cls}`}>
                        {provInfo.label}
                      </span>
                    </div>
                    <span className="text-base font-extrabold font-mono tabular-nums" style={{ color: barColor }}>
                      {score} / 100
                    </span>
                  </div>
                  <div className="h-2 w-full rounded-full bg-slate-950 overflow-hidden border border-slate-800">
                    <div
                      className="h-full rounded-full transition-all"
                      style={{ width: `${Math.min(100, Math.max(6, score))}%`, backgroundColor: barColor }}
                    />
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      </section>

      <section className="pastel-card p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 id="recent-findings-caption" className="text-base font-bold text-slate-100">
              Recent Integrated Security Findings &amp; ISO Control Mapping
            </h3>
            <p className="text-xs text-slate-400">
              Select any finding to inspect the full Asset -&gt; Business Risk -&gt; ISO 27001 -&gt; Remediation chain.
            </p>
          </div>
          <button
            type="button"
            onClick={() => onNavigate('scanner')}
            className="px-3.5 py-2 rounded-lg text-xs font-bold bg-sky-400 text-slate-950 hover:bg-sky-300"
          >
            + Open Scanner &amp; VAPT Console
          </button>
        </div>

        <div tabIndex={0} role="region" aria-labelledby="recent-findings-caption" className="table-wrapper">
          <table>
            <caption className="sr-only">Recent security findings mapped to assets and ISO 27001 controls</caption>
            <thead>
              <tr>
                <th scope="col">Asset &amp; Provenance</th>
                <th scope="col">Finding &amp; Scanner</th>
                <th scope="col">Severity</th>
                <th scope="col">Org Risk</th>
                <th scope="col">ISO 27001</th>
                <th scope="col">Status</th>
                <th scope="col">Action</th>
              </tr>
            </thead>
            <tbody>
              {recent.map((f) => {
                const st = SEVERITY_STYLES[f.severity] || SEVERITY_STYLES.Medium;
                const pv = provenanceBadge(f.evidence_type);
                return (
                  <tr key={f.id}>
                    <th scope="row" className="font-semibold text-sm text-slate-100">
                      <div>{f.asset_name}</div>
                      <span className={`inline-block mt-1 px-2 py-0.5 rounded text-[10px] font-bold ${pv.cls}`}>
                        {pv.label}
                      </span>
                    </th>
                    <td className="text-sm">
                      <div className="font-semibold text-slate-100">{f.title}</div>
                      <div className="text-xs font-mono text-slate-400 mt-0.5">
                        {f.scanner_source} • {f.cve_or_cwe} • {f.port_or_endpoint}
                      </div>
                    </td>
                    <td>
                      <span className={`inline-flex items-center gap-1 px-2 py-0.5 rounded text-xs font-bold ${st.pill}`}>
                        {st.icon} {f.severity} ({f.cvss_score})
                      </span>
                    </td>
                    <td className="font-extrabold font-mono text-sm tabular-nums" style={{ color: st.bar }}>
                      {f.residual_risk_score}
                    </td>
                    <td>
                      <div className="flex flex-wrap gap-1">
                        {f.control_codes.map((code) => (
                          <span key={code} className="px-2 py-0.5 rounded text-xs font-bold bg-sky-500/15 text-sky-300 border border-sky-500/30 font-mono">
                            {code}
                          </span>
                        ))}
                      </div>
                    </td>
                    <td>
                      <span
                        className={`px-2 py-0.5 rounded text-xs font-bold ${
                          f.status === 'Verified'
                            ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/40'
                            : f.status === 'In Progress' || f.status === 'Remediated'
                            ? 'bg-sky-500/15 text-sky-300 border border-sky-500/40'
                            : 'bg-amber-500/15 text-amber-300 border border-amber-500/40'
                        }`}
                      >
                        {f.status}
                      </span>
                    </td>
                    <td>
                      <button
                        type="button"
                        onClick={() => onInspectFinding(f)}
                        className="px-3 py-1 rounded-md text-xs font-bold bg-slate-800 text-sky-300 border border-slate-700 hover:bg-slate-700"
                      >
                        Explain Risk
                      </button>
                    </td>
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
