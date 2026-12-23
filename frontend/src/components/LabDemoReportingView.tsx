import { useState } from 'react';
import { apiRequest, provenanceBadge } from '../api';
import type { LabTopology, NotifyTone } from '../types';

interface Props {
  topology: LabTopology | null;
  onRefresh: () => Promise<void>;
  notify: (message: string, tone?: NotifyTone) => void;
}

export default function LabDemoReportingView({ topology, onRefresh, notify }: Props) {
  const [busy, setBusy] = useState(false);

  async function triggerLiveDemoScan() {
    setBusy(true);
    try {
      const res = await apiRequest<{ imported_count: number }>('/scans/run-live', {
        method: 'POST',
        body: JSON.stringify({ target_url: 'http://127.0.0.1:8099', ports: [8099, 8000] }),
      });
      notify(`Actual Live Scan succeeded on SentinelPay Test Web App (${res.imported_count} real measured findings)!`, 'success');
      await onRefresh();
    } catch (err) {
      notify((err as Error).message, 'error');
    } finally {
      setBusy(false);
    }
  }

  async function resetLab() {
    setBusy(true);
    try {
      await apiRequest('/lab/reset', { method: 'POST' });
      notify('Reset Controlled Demo Environment back to clean baseline.', 'success');
      await onRefresh();
    } catch (err) {
      notify((err as Error).message, 'error');
    } finally {
      setBusy(false);
    }
  }

  const nodes = topology?.nodes || [];

  return (
    <div className="space-y-6">
      <section className="pastel-card pastel-sage p-6">
        <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
          <div className="space-y-1.5">
            <span className="px-2.5 py-0.5 rounded text-[10px] font-bold bg-emerald-500/15 text-emerald-300 border border-emerald-500/40 uppercase">
              Module 8 • Compliance Reports &amp; Grafana Telemetry
            </span>
            <h2 className="text-xl font-extrabold text-slate-50">
              PDF Compliance Dossier, CSV &amp; Grafana / Prometheus Observability
            </h2>
            <p className="text-sm text-slate-300">
              Export board-ready ReportLab PDFs, query PostgreSQL views in Grafana (<code className="font-mono text-sky-300">:3000</code>), or scrape telemetry at <code className="font-mono text-sky-300">/api/metrics</code>.
            </p>
          </div>
          <div className="flex flex-wrap gap-2.5">
            <a
              href="/api/reports/pdf"
              className="px-4 py-2.5 rounded-lg font-bold text-xs text-slate-950 bg-rose-400 hover:bg-rose-300 inline-flex items-center"
            >
              Download PDF Report
            </a>
            <a
              href="/api/reports/findings.csv"
              className="px-4 py-2.5 rounded-lg font-bold text-xs text-slate-100 bg-slate-800 border border-slate-700 hover:bg-slate-700"
            >
              Export Risk CSV
            </a>
            <a
              href="/api/metrics"
              target="_blank"
              rel="noreferrer"
              className="px-4 py-2.5 rounded-lg font-bold text-xs text-sky-300 bg-sky-500/15 border border-sky-500/40 hover:bg-sky-500/25"
            >
              Grafana / Prometheus Metrics
            </a>
          </div>
        </div>
      </section>

      <section className="pastel-card p-6 space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <span className="px-2.5 py-0.5 rounded text-[10px] font-bold bg-indigo-500/20 text-indigo-300 border border-indigo-500/40 uppercase">
              Controlled Demonstration Architecture
            </span>
            <h3 className="mt-2 text-lg font-extrabold text-slate-50">
              4-Node College &amp; Placement Demonstration Testbed
            </h3>
            <p className="text-xs text-slate-400">
              Actual scan evidence is strictly separated from labeled Multi-VM sample simulations.
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              disabled={busy}
              onClick={triggerLiveDemoScan}
              className="px-4 py-2 rounded-lg font-bold text-xs text-slate-950 bg-emerald-400 hover:bg-emerald-300"
            >
              1. Scan Live Vulnerable App (127.0.0.1:8099)
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={resetLab}
              className="px-4 py-2 rounded-lg font-bold text-xs text-slate-200 bg-slate-800 border border-slate-700 hover:bg-slate-700"
            >
              Reset Lab Baseline
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4">
          {nodes.map((node, idx) => {
            const pv = provenanceBadge(node.evidence_type);
            return (
              <div key={node.id} className="pastel-card p-4 space-y-2.5 bg-slate-900/90">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-mono font-bold text-slate-500">NODE 0{idx + 1}</span>
                  <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${pv.cls}`}>
                    {pv.label}
                  </span>
                </div>
                <h4 className="font-bold text-sm text-slate-100">{node.name}</h4>
                <div className="font-mono text-xs font-bold text-sky-400 bg-slate-950 px-2 py-1 rounded border border-slate-800">
                  {node.ip}
                </div>
                <p className="text-xs text-slate-400 leading-relaxed">{node.summary}</p>
                <div className="flex flex-wrap gap-1 pt-1">
                  {node.scanners.map((sc) => (
                    <span key={sc} className="px-2 py-0.5 rounded text-[11px] font-semibold bg-slate-800 text-slate-300 border border-slate-700">
                      {sc}
                    </span>
                  ))}
                </div>
              </div>
            );
          })}
        </div>

        <div className="p-4 rounded-xl bg-slate-950/90 border border-slate-800 space-y-2">
          <h4 className="font-bold text-sm text-sky-400">Live Defense / Placement Presentation Walkthrough</h4>
          <ol className="list-decimal list-inside text-xs text-slate-300 space-y-1">
            <li>Run <code className="font-mono text-emerald-300 bg-slate-900 px-1.5 py-0.5 rounded">.\start.ps1</code> to launch CyberSentinel GRC (<code className="font-mono">http://127.0.0.1:8000</code>) and the Intentionally Vulnerable Test App (<code className="font-mono">http://127.0.0.1:8099</code>), or run <code className="font-mono text-sky-300 bg-slate-900 px-1 rounded">docker compose up --build</code> for PostgreSQL + Keycloak + Grafana (<code className="font-mono">:3000</code>).</li>
            <li>Click <strong>Scan Live Vulnerable App</strong> above for authentic live HTTP + TCP inspection (<span className="font-bold text-emerald-300">ACTUAL SCAN EVIDENCE</span>).</li>
            <li>Open the <strong>Sarvam AI Copilot</strong> tab to query multilingual risk posture &amp; run Document AI policy mapping against ISO/IEC 27001:2022 Annex A controls.</li>
            <li>Verify a remediation task as Auditor/Admin to watch residual risk drop and compliance % rise live, then export the <strong>Executive PDF Report</strong>.</li>
          </ol>
        </div>
      </section>
    </div>
  );
}
