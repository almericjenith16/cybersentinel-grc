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
    const items: Array<{ key: 'Critical' | 'High' | 'Medium' | 'Low'; val: number; color: string; pastelBg: string }> = [
      { key: 'Critical', val: sev.Critical, color: '#e11d48', pastelBg: 'bg-[#fdf0f3] border-[#e9a3b6]' },
      { key: 'High', val: sev.High, color: '#ea580c', pastelBg: 'bg-[#fff4ed] border-[#f6b88e]' },
      { key: 'Medium', val: sev.Medium, color: '#d97706', pastelBg: 'bg-[#fef9ec] border-[#ebc66e]' },
      { key: 'Low', val: sev.Low, color: '#2563eb', pastelBg: 'bg-[#ecf4fe] border-[#9bc0f7]' },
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
    surface: string;
    accentText: string;
    pill: string;
    onClick: () => void;
  }> = [
    {
      label: 'Total Registered Assets',
      value: kpis?.total_assets ?? 0,
      hint: 'Servers, APIs, Web & Auth',
      surface: 'pastel-sky',
      accentText: 'text-[#1d4ed8]',
      pill: 'bg-[#2563eb] text-white',
      onClick: () => onNavigate('assets'),
    },
    {
      label: 'Critical Vulnerabilities',
      value: kpis?.critical_vulnerabilities ?? 0,
      hint: 'Immediate 72h SLA action',
      surface: 'pastel-blush',
      accentText: 'text-[#be123c]',
      pill: 'bg-[#e11d48] text-white',
      onClick: () => onNavigate('scanner'),
    },
    {
      label: 'High-Risk Assets',
      value: kpis?.high_risk_assets ?? 0,
      hint: 'Residual Risk >= 58 / 100',
      surface: 'pastel-cream',
      accentText: 'text-[#c2410c]',
      pill: 'bg-[#ea580c] text-white',
      onClick: () => onNavigate('risk'),
    },
    {
      label: 'Overall Risk Score',
      value: `${kpis?.overall_risk_score ?? 0}`,
      suffix: '/100',
      hint: 'Likelihood × Impact × Exposure',
      surface: 'pastel-lavender',
      accentText: 'text-[#6d28d9]',
      pill: 'bg-[#7c3aed] text-white',
      onClick: () => onNavigate('risk'),
    },
    {
      label: 'ISO 27001 Compliance',
      value: `${kpis?.compliance_percentage ?? 0}%`,
      hint: `${compliance?.compliant_controls ?? 0}/${compliance?.total_controls ?? 14} Annex A compliant`,
      surface: 'pastel-sage',
      accentText: 'text-[#047857]',
      pill: 'bg-[#059669] text-white',
      onClick: () => onNavigate('risk'),
    },
    {
      label: 'Open Remediation Tasks',
      value: kpis?.open_remediations ?? 0,
      hint: `${kpis?.verified_fixes ?? 0} verified closures`,
      surface: 'pastel-cream',
      accentText: 'text-[#0891b2]',
      pill: 'bg-[#0891b2] text-white',
      onClick: () => onNavigate('remediation'),
    },
  ];

  return (
    <div className="space-y-6 w-full min-w-0">
      <section className="pastel-card pastel-lavender p-4 sm:p-5 md:p-6 min-w-0">
        <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4 min-w-0">
          <div className="space-y-2 max-w-3xl min-w-0">
            <div className="flex flex-wrap items-center gap-2 text-xs font-extrabold uppercase tracking-wider">
              <span className="px-2.5 py-1 rounded-full bg-[#7c3aed] text-white">Integrated GRC + VAPT + AI Engine</span>
              <span className="px-2.5 py-1 rounded-full bg-[#059669] text-white">
                {prov.actual_scan_findings} Live Measured Evidence
              </span>
              <span className="px-2.5 py-1 rounded-full bg-[#d97706] text-white">
                {prov.lab_simulation_findings} Sample VM Lab Data
              </span>
            </div>
            <h2 className="text-xl md:text-2xl font-extrabold text-[#141923]">
              Business-Context Risk Intelligence (Not Just Raw Scanner Noise)
            </h2>
            {featuredFinding ? (
              <p className="text-sm md:text-base font-semibold text-[#1e293b] leading-relaxed bg-white/80 p-3.5 rounded-xl border border-[#c4b5fd] break-words">
                “{featuredFinding.business_narrative}”
              </p>
            ) : (
              <p className="text-sm text-[#334155]">No active open findings — posture compliant.</p>
            )}
          </div>
          <div className="flex flex-wrap gap-2.5 shrink-0 max-w-full">
            <button
              type="button"
              onClick={() => onNavigate('ai')}
              className="px-4 py-2.5 rounded-xl font-extrabold text-sm text-white bg-[#7c3aed] hover:bg-[#6d28d9] shadow-sm transition"
            >
              Ask Sarvam AI Copilot
            </button>
            <button
              type="button"
              onClick={() => onNavigate('lab')}
              className="px-4 py-2.5 rounded-xl font-extrabold text-sm text-white bg-[#059669] hover:bg-[#047857] shadow-sm transition"
            >
              Live Lab &amp; PDF Report
            </button>
            <button
              type="button"
              onClick={() => featuredFinding && onInspectFinding(featuredFinding)}
              className="px-4 py-2.5 rounded-xl font-extrabold text-sm text-[#5b21b6] bg-white border-2 border-[#7c3aed] hover:bg-[#f5f3ff] transition"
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
              className={`pastel-card ${card.surface} p-5 text-left hover:translate-y-[-2px] transition group`}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-extrabold uppercase tracking-wider text-[#334155]">
                  {card.label}
                </span>
                <span className={`px-2 py-0.5 rounded-full text-[11px] font-extrabold ${card.pill}`}>
                  Live Metric
                </span>
              </div>
              <div className={`mt-2 flex items-baseline gap-1 font-black tracking-tight ${card.accentText}`}>
                <span className="text-4xl md:text-5xl tabular-nums">{card.value}</span>
                {card.suffix && <span className="text-lg font-bold opacity-80">{card.suffix}</span>}
              </div>
              <p className="mt-2 text-xs font-semibold text-[#475569]">{card.hint}</p>
            </button>
          ))}
        </div>
      </section>

      <section className="grid grid-cols-1 xl:grid-cols-12 gap-5 layout-region-isolate">
        <div className="xl:col-span-5 pastel-card p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-lg font-extrabold text-[#141923]">Vulnerability Severity Distribution</h3>
            <span className="text-xs font-extrabold px-2.5 py-1 rounded-full bg-[#e11d48] text-white">
              {kpis?.total_active_findings ?? 0} Active
            </span>
          </div>

          <div className="flex flex-col sm:flex-row items-center gap-6">
            <div
              className="relative w-40 h-40 rounded-full shrink-0 border-4 border-white shadow-md flex items-center justify-center"
              style={{ background: `conic-gradient(${conicGradient || '#059669 0% 100%'})` }}
              aria-hidden="true"
            >
              <div className="w-24 h-24 rounded-full bg-[#fffdf8] border border-[#d6d0c0] flex flex-col items-center justify-center">
                <span className="text-2xl font-black text-[#141923] tabular-nums">{kpis?.total_active_findings ?? 0}</span>
                <span className="text-[11px] font-bold uppercase text-[#475569]">Open Risks</span>
              </div>
            </div>

            <div className="flex-1 w-full space-y-2.5">
              {sevSlices.map((s) => {
                const st = SEVERITY_STYLES[s.key];
                return (
                  <div key={s.key} className={`p-2.5 rounded-xl border ${s.pastelBg}`}>
                    <div className="flex items-center justify-between text-xs font-extrabold mb-1">
                      <span className={st.text}>
                        {st.icon} {s.key}
                      </span>
                      <span className="text-[#141923] tabular-nums">
                        {s.val} findings ({s.pct}%)
                      </span>
                    </div>
                    <div className="h-2.5 w-full rounded-full bg-white/90 overflow-hidden border border-[#d6d0c0]">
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
              <h3 className="text-lg font-extrabold text-[#141923]">Asset Organizational Risk Posture</h3>
              <p className="text-xs font-semibold text-[#475569]">
                Weighted by Business Criticality (1-5), CIA Impact &amp; Exposure
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('assets')}
              className="text-xs font-extrabold px-3 py-1.5 rounded-lg bg-[#e0f2fe] text-[#0369a1] border border-[#7dd3fc] hover:bg-[#bae6fd]"
            >
              Manage Assets
            </button>
          </div>

          <div className="space-y-3">
            {assets.map((asset) => {
              const score = asset.risk_score;
              const barColor =
                score >= 80 ? '#e11d48' : score >= 58 ? '#ea580c' : score >= 32 ? '#d97706' : '#059669';
              const provInfo = provenanceBadge(asset.provenance);
              return (
                <div key={asset.id} className="p-3 rounded-xl bg-[#fbf8f1] border border-[#d8d1be] space-y-1.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-extrabold text-sm text-[#141923]">{asset.name}</span>
                      <span className="text-[11px] font-bold uppercase px-2 py-0.5 rounded-full bg-[#e2e8f0] text-[#1e293b]">
                        {asset.asset_type} • Crit {asset.criticality}/5
                      </span>
                      <span className={`text-[10px] font-extrabold px-2 py-0.5 rounded-full ${provInfo.cls}`}>
                        {provInfo.label}
                      </span>
                    </div>
                    <span className="text-lg font-black tabular-nums" style={{ color: barColor }}>
                      {score} / 100
                    </span>
                  </div>
                  <div className="h-3 w-full rounded-full bg-[#ece6d7] overflow-hidden">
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
            <h3 id="recent-findings-caption" className="text-lg font-extrabold text-[#141923]">
              Recent Integrated Security Findings &amp; ISO Control Mapping
            </h3>
            <p className="text-xs font-semibold text-[#475569]">
              Click any finding to inspect the full Asset -&gt; Business Risk -&gt; ISO 27001 -&gt; Remediation chain.
            </p>
          </div>
          <button
            type="button"
            onClick={() => onNavigate('scanner')}
            className="px-3.5 py-2 rounded-xl text-xs font-extrabold bg-[#7c3aed] text-white hover:bg-[#6d28d9]"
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
                    <th scope="row" className="font-bold text-sm text-[#141923]">
                      <div>{f.asset_name}</div>
                      <span className={`inline-block mt-1 px-2 py-0.5 rounded-full text-[10px] font-extrabold ${pv.cls}`}>
                        {pv.label}
                      </span>
                    </th>
                    <td className="text-sm">
                      <div className="font-bold text-[#141923]">{f.title}</div>
                      <div className="text-xs font-mono text-[#475569]">
                        {f.scanner_source} • {f.cve_or_cwe} • {f.port_or_endpoint}
                      </div>
                    </td>
                    <td>
                      <span className={`inline-flex items-center gap-1 px-2.5 py-1 rounded-full text-xs font-extrabold ${st.pill}`}>
                        {st.icon} {f.severity} ({f.cvss_score})
                      </span>
                    </td>
                    <td className="font-black text-base tabular-nums" style={{ color: st.bar }}>
                      {f.residual_risk_score}
                    </td>
                    <td>
                      <div className="flex flex-wrap gap-1">
                        {f.control_codes.map((code) => (
                          <span key={code} className="px-2 py-0.5 rounded-md text-xs font-extrabold bg-[#cffafe] text-[#0e7490] border border-[#67e8f9]">
                            {code}
                          </span>
                        ))}
                      </div>
                    </td>
                    <td>
                      <span
                        className={`px-2.5 py-1 rounded-full text-xs font-extrabold ${
                          f.status === 'Verified'
                            ? 'bg-[#059669] text-white'
                            : f.status === 'In Progress' || f.status === 'Remediated'
                            ? 'bg-[#2563eb] text-white'
                            : 'bg-[#fef3c7] text-[#92400e] border border-[#f59e0b]'
                        }`}
                      >
                        {f.status}
                      </span>
                    </td>
                    <td>
                      <button
                        type="button"
                        onClick={() => onInspectFinding(f)}
                        className="px-3 py-1.5 rounded-lg text-xs font-extrabold bg-[#ede9fe] text-[#5b21b6] hover:bg-[#ddd6fe]"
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
