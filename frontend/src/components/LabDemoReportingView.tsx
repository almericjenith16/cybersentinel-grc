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
            <span className="px-2.5 py-1 rounded-full text-[11px] font-extrabold bg-[#059669] text-white uppercase">
              Module 8 • Compliance Reports &amp; Grafana Telemetry
            </span>
            <h2 className="text-2xl font-extrabold text-[#141923]">
              PDF Compliance Dossier, CSV &amp; Grafana / Prometheus Observability
            </h2>
            <p className="text-sm font-semibold text-[#334155]">
              Export board-ready ReportLab PDFs, query PostgreSQL views in provisioned Grafana (<code className="font-mono bg-white px-1 rounded">:3000</code>), or scrape live telemetry from <code className="font-mono bg-white px-1 rounded">/api/metrics</code>.
            </p>
          </div>
          <div className="flex flex-wrap gap-3">
            <a
              href="/api/reports/pdf"
              className="px-4 py-2.5 rounded-xl font-extrabold text-sm text-white bg-[#e11d48] hover:bg-[#be123c] shadow-sm inline-flex items-center"
            >
              Download PDF Report
            </a>
            <a
              href="/api/reports/findings.csv"
              className="px-4 py-2.5 rounded-xl font-extrabold text-sm text-[#1e293b] bg-white border-2 border-[#0891b2] hover:bg-[#ecfeff]"
            >
              Export Risk CSV
            </a>
            <a
              href="/api/metrics"
              target="_blank"
              rel="noreferrer"
              className="px-4 py-2.5 rounded-xl font-extrabold text-sm text-[#5b21b6] bg-white border-2 border-[#7c3aed] hover:bg-[#f5f3ff]"
            >
              Grafana / Prometheus Metrics
            </a>
          </div>
        </div>
      </section>

      <section className="pastel-card p-6 space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <span className="px-2.5 py-1 rounded-full text-[11px] font-extrabold bg-[#7c3aed] text-white uppercase">
              Controlled Demonstration Architecture
            </span>
            <h3 className="mt-2 text-xl font-extrabold text-[#141923]">
              4-Node College &amp; Placement Demonstration Testbed
            </h3>
            <p className="text-xs font-semibold text-[#475569]">
              Actual scan evidence is strictly separated from labeled Multi-VM sample simulations.
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              disabled={busy}
              onClick={triggerLiveDemoScan}
              className="px-4 py-2 rounded-xl font-extrabold text-xs text-white bg-[#059669] hover:bg-[#047857]"
            >
              1. Scan Live Vulnerable App (127.0.0.1:8099)
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={resetLab}
              className="px-4 py-2 rounded-xl font-extrabold text-xs text-[#5b21b6] bg-[#ede9fe] border border-[#c4b5fd]"
            >
              Reset Lab Baseline
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4">
          {nodes.map((node, idx) => {
            const pv = provenanceBadge(node.evidence_type);
            const cardTint = ['pastel-cream', 'pastel-lavender', 'pastel-sage', 'pastel-sky'][idx % 4];
            return (
              <div key={node.id} className={`pastel-card ${cardTint} p-4 space-y-2.5`}>
                <div className="flex items-center justify-between">
                  <span className="text-xs font-black text-[#475569]">NODE 0{idx + 1}</span>
                  <span className={`px-2 py-0.5 rounded-full text-[10px] font-extrabold ${pv.cls}`}>
                    {pv.label}
                  </span>
                </div>
                <h4 className="font-extrabold text-base text-[#141923]">{node.name}</h4>
                <div className="font-mono text-xs font-bold text-[#0891b2] bg-white/80 px-2 py-1 rounded-lg border border-[#c6bfa9]">
                  {node.ip}
                </div>
                <p className="text-xs font-semibold text-[#334155] leading-relaxed">{node.summary}</p>
                <div className="flex flex-wrap gap-1 pt-1">
                  {node.scanners.map((sc) => (
                    <span key={sc} className="px-2 py-0.5 rounded-md text-[11px] font-bold bg-white text-[#1e293b] border border-[#c6bfa9]">
                      {sc}
                    </span>
                  ))}
                </div>
              </div>
            );
          })}
        </div>

        <div className="pastel-card pastel-blush p-4 space-y-2">
          <h4 className="font-extrabold text-sm text-[#be123c]">Live Defense / Placement Presentation Walkthrough</h4>
          <ol className="list-decimal list-inside text-xs font-semibold text-[#1e293b] space-y-1">
            <li>Run <code className="font-mono bg-white px-1.5 py-0.5 rounded">.\start.ps1</code> to launch CyberSentinel GRC (<code className="font-mono">http://127.0.0.1:8000</code>) and the Intentionally Vulnerable Test App (<code className="font-mono">http://127.0.0.1:8099</code>), or run <code className="font-mono bg-white px-1 rounded">docker compose up --build</code> for PostgreSQL + Keycloak + Grafana (<code className="font-mono">:3000</code>).</li>
            <li>Click <strong>Scan Live Vulnerable App</strong> above for authentic live HTTP + TCP inspection (<span className="font-extrabold text-[#047857]">ACTUAL SCAN EVIDENCE</span>).</li>
            <li>Open the <strong>Sarvam AI Copilot</strong> tab to query multilingual risk posture &amp; run Document AI policy mapping against ISO/IEC 27001:2022 Annex A controls.</li>
            <li>Verify a remediation task as Auditor/Admin to watch residual risk drop and compliance % rise live, then export the <strong>Executive PDF Report</strong>.</li>
          </ol>
        </div>
      </section>
    </div>
  );
}
