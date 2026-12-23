import React, { useState } from 'react';
import { apiRequest, SEVERITY_STYLES, provenanceBadge } from '../api';
import type { AssetRecord, Finding, NotifyTone, RoleName, ScanJobRecord } from '../types';

interface Props {
  assets: AssetRecord[];
  scans: ScanJobRecord[];
  findings: Finding[];
  userRole: RoleName;
  onRefresh: () => Promise<void>;
  onInspectFinding: (finding: Finding) => void;
  notify: (message: string, tone?: NotifyTone) => void;
}

export default function ScannerVaptView({ assets, scans, findings, userRole, onRefresh, onInspectFinding, notify }: Props) {
  const [liveTarget, setLiveTarget] = useState('http://127.0.0.1:8099');
  const [liveAssetId, setLiveAssetId] = useState('');
  const [scannerType, setScannerType] = useState('nmap_xml');
  const [uploadAssetId, setUploadAssetId] = useState('');
  const [uploadFile, setUploadFile] = useState<File | null>(null);
  const [busy, setBusy] = useState(false);

  const [vaptForm, setVaptForm] = useState({
    asset_id: assets[0]?.id ? String(assets[0].id) : '',
    title: '',
    cve_or_cwe: 'CWE-79',
    severity: 'High',
    cvss_score: 7.8,
    port_or_endpoint: '/api/v1/profile',
    description: '',
    poc_steps: '',
    tester_name: 'RedTeam VAPT Lead',
  });

  const canModify = userRole === 'admin' || userRole === 'analyst';

  async function runLiveLocalScan() {
    setBusy(true);
    try {
      const res = await apiRequest<{ imported_count: number }>('/scans/run-live', {
        method: 'POST',
        body: JSON.stringify({
          asset_id: liveAssetId ? Number(liveAssetId) : null,
          target_url: liveTarget,
          ports: [8099, 8000, 5432, 8080],
        }),
      });
      notify(`Live authorized scan completed! Imported ${res.imported_count} MEASURED findings.`, 'success');
      await onRefresh();
    } catch (err) {
      notify((err as Error).message, 'error');
    } finally {
      setBusy(false);
    }
  }

  async function handleUploadReport(e: React.FormEvent) {
    e.preventDefault();
    if (!uploadFile) {
      notify('Select an Nmap XML, Greenbone XML, or OWASP ZAP JSON/XML file first.', 'error');
      return;
    }
    const targetAsset = uploadAssetId || (assets[0]?.id ? String(assets[0].id) : '');
    if (!targetAsset) return;
    setBusy(true);
    try {
      const fd = new FormData();
      fd.append('scanner_type', scannerType);
      fd.append('asset_id', targetAsset);
      fd.append('evidence_label', 'ACTUAL_SCAN_EVIDENCE');
      fd.append('file', uploadFile);
      const res = await apiRequest<{ scanner: string; imported_count: number }>('/scans/upload', { method: 'POST', body: fd });
      notify(`Parsed ${res.scanner} report: ${res.imported_count} findings mapped to ISO 27001 & Risk Engine.`, 'success');
      setUploadFile(null);
      await onRefresh();
    } catch (err) {
      notify((err as Error).message, 'error');
    } finally {
      setBusy(false);
    }
  }

  async function handleVaptSubmit(e: React.FormEvent) {
    e.preventDefault();
    const aid = vaptForm.asset_id || (assets[0]?.id ? String(assets[0].id) : '');
    if (!aid) return;
    setBusy(true);
    try {
      await apiRequest('/vapt', {
        method: 'POST',
        body: JSON.stringify({
          ...vaptForm,
          asset_id: Number(aid),
          cvss_score: Number(vaptForm.cvss_score),
        }),
      });
      notify('VAPT finding logged, scored against business risk, and assigned remediation SLA.', 'success');
      setVaptForm((p) => ({ ...p, title: '', description: '', poc_steps: '' }));
      await onRefresh();
    } catch (err) {
      notify((err as Error).message, 'error');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        <section className="pastel-card pastel-sage p-5 space-y-3">
          <span className="px-2.5 py-0.5 rounded text-[10px] font-bold bg-emerald-500/15 text-emerald-300 border border-emerald-500/40 uppercase">
            Live Actual Scan Evidence
          </span>
          <h2 className="text-lg font-extrabold text-slate-50">Run Live Local Authorized Probe</h2>
          <p className="text-xs text-slate-400">
            Runs real passive HTTP header, debug exposure &amp; localhost TCP socket inspection against{' '}
            <code className="font-mono text-emerald-300 bg-slate-950 px-1.5 py-0.5 rounded">lab/vuln_demo_app.py</code>.
          </p>
          <div>
            <label htmlFor="live-url" className="block text-xs font-semibold text-slate-300 mb-1">
              Authorized Localhost URL
            </label>
            <input
              id="live-url"
              value={liveTarget}
              onChange={(e) => setLiveTarget(e.target.value)}
              className="w-full px-3 py-2 rounded-lg border border-slate-700 bg-slate-950 text-slate-100 text-sm font-mono"
            />
          </div>
          <div>
            <label htmlFor="live-asset" className="block text-xs font-semibold text-slate-300 mb-1">
              Bind Evidence to Asset
            </label>
            <select
              id="live-asset"
              value={liveAssetId}
              onChange={(e) => setLiveAssetId(e.target.value)}
              className="w-full px-3 py-2 rounded-lg border border-slate-700 bg-slate-950 text-slate-100 text-sm"
            >
              <option value="">Auto-select SentinelPay Test Web App</option>
              {assets.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.name} ({a.ip_or_url})
                </option>
              ))}
            </select>
          </div>
          <button
            type="button"
            disabled={!canModify || busy}
            onClick={runLiveLocalScan}
            className="w-full py-2.5 rounded-lg font-bold text-sm text-slate-950 bg-emerald-400 hover:bg-emerald-300 disabled:opacity-50"
          >
            {busy ? 'Scanning Target...' : 'Execute Live HTTP + TCP Probe'}
          </button>
        </section>

        <section className="pastel-card pastel-cream p-5 space-y-3">
          <span className="px-2.5 py-0.5 rounded text-[10px] font-bold bg-amber-500/15 text-amber-300 border border-amber-500/40 uppercase">
            Real Scanner Feed Parsers
          </span>
          <h2 className="text-lg font-extrabold text-slate-50">Import Nmap / Greenbone / ZAP Output</h2>
          <p className="text-xs text-slate-400">
            Ingest exported <code className="font-mono text-amber-300 bg-slate-950 px-1 rounded">nmap -oX</code> XML, Greenbone GMP XML, or OWASP ZAP JSON/XML.
          </p>
          <form onSubmit={handleUploadReport} className="space-y-2.5">
            <div className="grid grid-cols-2 gap-2">
              <div>
                <label htmlFor="scanner-kind" className="block text-xs font-semibold text-slate-300 mb-1">
                  Scanner Format
                </label>
                <select
                  id="scanner-kind"
                  value={scannerType}
                  onChange={(e) => setScannerType(e.target.value)}
                  className="w-full px-2.5 py-2 rounded-lg border border-slate-700 bg-slate-950 text-slate-100 text-xs font-semibold"
                >
                  <option value="nmap_xml">Nmap XML (-oX)</option>
                  <option value="greenbone_xml">Greenbone GMP XML</option>
                  <option value="zap_json">OWASP ZAP JSON</option>
                  <option value="zap_xml">OWASP ZAP XML</option>
                </select>
              </div>
              <div>
                <label htmlFor="upload-asset" className="block text-xs font-semibold text-slate-300 mb-1">
                  Target Asset
                </label>
                <select
                  id="upload-asset"
                  value={uploadAssetId || (assets[0]?.id ? String(assets[0].id) : '')}
                  onChange={(e) => setUploadAssetId(e.target.value)}
                  className="w-full px-2.5 py-2 rounded-lg border border-slate-700 bg-slate-950 text-slate-100 text-xs font-semibold"
                >
                  {assets.map((a) => (
                    <option key={a.id} value={a.id}>
                      {a.name}
                    </option>
                  ))}
                </select>
              </div>
            </div>
            <div>
              <label htmlFor="scan-file" className="block text-xs font-semibold text-slate-300 mb-1">
                Report File (.xml / .json)
              </label>
              <input
                id="scan-file"
                type="file"
                accept=".xml,.json"
                onChange={(e) => setUploadFile(e.target.files?.[0] || null)}
                className="w-full text-xs text-slate-300 bg-slate-950 p-1.5 rounded-lg border border-slate-700"
              />
            </div>
            <button
              type="submit"
              disabled={!canModify || busy}
              className="w-full py-2.5 rounded-lg font-bold text-sm text-slate-950 bg-amber-400 hover:bg-amber-300 disabled:opacity-50"
            >
              Parse &amp; Correlate Scanner Report
            </button>
          </form>
        </section>

        <section className="pastel-card pastel-lavender p-5 space-y-3">
          <span className="px-2.5 py-0.5 rounded text-[10px] font-bold bg-indigo-500/20 text-indigo-300 border border-indigo-500/40 uppercase">
            Module 3 • VAPT Management
          </span>
          <h2 className="text-lg font-extrabold text-slate-50">Log Penetration Test Finding</h2>
          <form onSubmit={handleVaptSubmit} className="space-y-2">
            <div>
              <label htmlFor="vapt-title" className="block text-xs font-semibold text-slate-300 mb-1">
                VAPT Finding Title
              </label>
              <input
                id="vapt-title"
                required
                placeholder="e.g. Stored XSS in Admin Audit Notes"
                value={vaptForm.title}
                onChange={(e) => setVaptForm({ ...vaptForm, title: e.target.value })}
                className="w-full px-3 py-1.5 rounded-lg border border-slate-700 bg-slate-950 text-slate-100 text-xs"
              />
            </div>
            <div className="grid grid-cols-3 gap-2">
              <select
                aria-label="Target Asset for VAPT"
                value={vaptForm.asset_id || (assets[0]?.id ? String(assets[0].id) : '')}
                onChange={(e) => setVaptForm({ ...vaptForm, asset_id: e.target.value })}
                className="px-2 py-1.5 rounded-lg border border-slate-700 bg-slate-950 text-slate-100 text-xs font-semibold"
              >
                {assets.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.name}
                  </option>
                ))}
              </select>
              <select
                aria-label="VAPT Severity"
                value={vaptForm.severity}
                onChange={(e) => setVaptForm({ ...vaptForm, severity: e.target.value })}
                className="px-2 py-1.5 rounded-lg border border-slate-700 bg-slate-950 text-slate-100 text-xs font-semibold"
              >
                <option value="Critical">Critical</option>
                <option value="High">High</option>
                <option value="Medium">Medium</option>
                <option value="Low">Low</option>
              </select>
              <input
                aria-label="CVSS Score"
                type="number"
                step="0.1"
                min="1"
                max="10"
                value={vaptForm.cvss_score}
                onChange={(e) => setVaptForm({ ...vaptForm, cvss_score: Number(e.target.value) })}
                className="px-2 py-1.5 rounded-lg border border-slate-700 bg-slate-950 text-slate-100 text-xs font-mono font-bold"
              />
            </div>
            <textarea
              aria-label="Proof of Concept Steps"
              rows={2}
              required
              placeholder="Description & Proof-of-Concept reproduction steps..."
              value={vaptForm.description}
              onChange={(e) => setVaptForm({ ...vaptForm, description: e.target.value, poc_steps: e.target.value })}
              className="w-full px-3 py-1.5 rounded-lg border border-slate-700 bg-slate-950 text-slate-100 text-xs"
            />
            <button
              type="submit"
              disabled={!canModify || busy}
              className="w-full py-2 rounded-lg font-bold text-sm text-slate-950 bg-indigo-400 hover:bg-indigo-300 disabled:opacity-50"
            >
              Submit VAPT Finding
            </button>
          </form>
        </section>
      </div>

      <section className="pastel-card p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 id="vuln-ledger-caption" className="text-base font-bold text-slate-100">
            Unified Vulnerability &amp; VAPT Register ({findings.length})
          </h3>
          <span className="text-xs font-semibold text-slate-400">
            {scans.length} scan ingestion jobs executed
          </span>
        </div>

        <div tabIndex={0} role="region" aria-labelledby="vuln-ledger-caption" className="table-wrapper">
          <table>
            <caption className="sr-only">All vulnerabilities and VAPT penetration test findings</caption>
            <thead>
              <tr>
                <th scope="col">ID</th>
                <th scope="col">Asset &amp; Endpoint</th>
                <th scope="col">Vulnerability / PoC</th>
                <th scope="col">Severity &amp; CVSS</th>
                <th scope="col">Risk Score</th>
                <th scope="col">Provenance</th>
                <th scope="col">Status</th>
                <th scope="col">Inspect</th>
              </tr>
            </thead>
            <tbody>
              {findings.map((f) => {
                const st = SEVERITY_STYLES[f.severity] || SEVERITY_STYLES.Medium;
                const pv = provenanceBadge(f.evidence_type);
                return (
                  <tr key={f.id}>
                    <td className="font-mono text-xs font-bold text-slate-400">#{f.id}</td>
                    <th scope="row" className="text-xs font-bold text-slate-100">
                      <div>{f.asset_name}</div>
                      <div className="font-mono text-sky-400 mt-0.5">{f.port_or_endpoint}</div>
                    </th>
                    <td className="text-xs">
                      <div className="font-semibold text-sm text-slate-100">{f.title}</div>
                      <div className="text-slate-400 mt-0.5">
                        {f.finding_kind} • {f.scanner_source} • {f.cve_or_cwe}
                      </div>
                    </td>
                    <td>
                      <span className={`px-2 py-0.5 rounded text-xs font-bold ${st.pill}`}>
                        {st.icon} {f.severity} ({f.cvss_score})
                      </span>
                    </td>
                    <td className="font-extrabold font-mono text-sm tabular-nums" style={{ color: st.bar }}>
                      {f.residual_risk_score}
                    </td>
                    <td>
                      <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${pv.cls}`}>
                        {pv.label}
                      </span>
                    </td>
                    <td className="text-xs font-bold text-slate-200">{f.status}</td>
                    <td>
                      <button
                        type="button"
                        onClick={() => onInspectFinding(f)}
                        className="px-2.5 py-1 rounded text-xs font-bold bg-slate-800 text-sky-300 border border-slate-700 hover:bg-slate-700"
                      >
                        Details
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
