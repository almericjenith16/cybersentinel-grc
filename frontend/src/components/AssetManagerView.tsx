import React, { useState } from 'react';
import { apiRequest, provenanceBadge } from '../api';
import type { AssetRecord, NotifyTone, RoleName } from '../types';

interface Props {
  assets: AssetRecord[];
  userRole: RoleName;
  onRefresh: () => Promise<void>;
  notify: (message: string, tone?: NotifyTone) => void;
}

export default function AssetManagerView({ assets, userRole, onRefresh, notify }: Props) {
  const [form, setForm] = useState({
    name: '',
    asset_type: 'server',
    environment: 'Production',
    ip_or_url: '',
    os_or_stack: '',
    owner_team: 'Platform Security',
    business_criticality: 4,
    confidentiality_weight: 4,
    integrity_weight: 4,
    availability_weight: 4,
    exposure: 'Internet-Facing',
  });
  const [saving, setSaving] = useState(false);

  const canModify = userRole === 'admin' || userRole === 'analyst';

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setSaving(true);
    try {
      await apiRequest('/assets', {
        method: 'POST',
        body: JSON.stringify({
          ...form,
          business_criticality: Number(form.business_criticality),
          confidentiality_weight: Number(form.confidentiality_weight),
          integrity_weight: Number(form.integrity_weight),
          availability_weight: Number(form.availability_weight),
        }),
      });
      notify(`Registered asset '${form.name}' cleanly.`, 'success');
      setForm((p) => ({ ...p, name: '', ip_or_url: '', os_or_stack: '' }));
      await onRefresh();
    } catch (err) {
      notify((err as Error).message, 'error');
    } finally {
      setSaving(false);
    }
  }

  async function handleDelete(asset: AssetRecord) {
    try {
      await apiRequest(`/assets/${asset.id}`, { method: 'DELETE' });
      notify(`Removed asset '${asset.name}'.`, 'success');
      await onRefresh();
    } catch (err) {
      notify((err as Error).message, 'error');
    }
  }

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        <section className="xl:col-span-5 pastel-card pastel-sky p-5 space-y-4">
          <div>
            <span className="px-2.5 py-0.5 rounded text-[10px] font-bold bg-sky-500/15 text-sky-300 border border-sky-500/40 uppercase">
              Module 1 • Asset Registry
            </span>
            <h2 className="mt-2 text-lg font-extrabold text-slate-50">Register Enterprise Asset</h2>
            <p className="text-xs text-slate-400">
              Register servers, websites, APIs, and apps with business criticality and CIA weights.
            </p>
          </div>

          <form onSubmit={handleSubmit} className="space-y-3">
            <div>
              <label htmlFor="asset-name" className="block text-xs font-semibold text-slate-300 mb-1">
                Asset Name
              </label>
              <input
                id="asset-name"
                required
                placeholder="e.g. Core-Billing-API-02"
                value={form.name}
                onChange={(e) => setForm({ ...form, name: e.target.value })}
                className="w-full px-3 py-2 rounded-lg border border-slate-700 bg-slate-950 text-slate-100 text-sm"
              />
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div>
                <label htmlFor="asset-type" className="block text-xs font-semibold text-slate-300 mb-1">
                  Asset Type
                </label>
                <select
                  id="asset-type"
                  value={form.asset_type}
                  onChange={(e) => setForm({ ...form, asset_type: e.target.value })}
                  className="w-full px-3 py-2 rounded-lg border border-slate-700 bg-slate-950 text-slate-100 text-sm"
                >
                  <option value="server">Server</option>
                  <option value="website">Website</option>
                  <option value="api">API</option>
                  <option value="application">Application</option>
                </select>
              </div>
              <div>
                <label htmlFor="asset-exposure" className="block text-xs font-semibold text-slate-300 mb-1">
                  Network Exposure
                </label>
                <select
                  id="asset-exposure"
                  value={form.exposure}
                  onChange={(e) => setForm({ ...form, exposure: e.target.value })}
                  className="w-full px-3 py-2 rounded-lg border border-slate-700 bg-slate-950 text-slate-100 text-sm"
                >
                  <option value="Internet-Facing">Internet-Facing (1.25x)</option>
                  <option value="Internal-DMZ">Internal-DMZ (1.0x)</option>
                  <option value="Restricted-LAN">Restricted-LAN (0.80x)</option>
                </select>
              </div>
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div>
                <label htmlFor="asset-ip" className="block text-xs font-semibold text-slate-300 mb-1">
                  Authorized IP / URL
                </label>
                <input
                  id="asset-ip"
                  required
                  placeholder="https://api.corp.local or 10.20.1.5"
                  value={form.ip_or_url}
                  onChange={(e) => setForm({ ...form, ip_or_url: e.target.value })}
                  className="w-full px-3 py-2 rounded-lg border border-slate-700 bg-slate-950 text-slate-100 text-sm font-mono"
                />
              </div>
              <div>
                <label htmlFor="asset-stack" className="block text-xs font-semibold text-slate-300 mb-1">
                  OS / Tech Stack
                </label>
                <input
                  id="asset-stack"
                  required
                  placeholder="Ubuntu 24.04 / FastAPI"
                  value={form.os_or_stack}
                  onChange={(e) => setForm({ ...form, os_or_stack: e.target.value })}
                  className="w-full px-3 py-2 rounded-lg border border-slate-700 bg-slate-950 text-slate-100 text-sm"
                />
              </div>
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div>
                <label htmlFor="asset-owner" className="block text-xs font-semibold text-slate-300 mb-1">
                  Owner Team
                </label>
                <input
                  id="asset-owner"
                  value={form.owner_team}
                  onChange={(e) => setForm({ ...form, owner_team: e.target.value })}
                  className="w-full px-3 py-2 rounded-lg border border-slate-700 bg-slate-950 text-slate-100 text-sm"
                />
              </div>
              <div>
                <label htmlFor="asset-crit" className="block text-xs font-semibold text-slate-300 mb-1">
                  Business Criticality ({form.business_criticality}/5)
                </label>
                <input
                  id="asset-crit"
                  type="range"
                  min={1}
                  max={5}
                  value={form.business_criticality}
                  onChange={(e) => setForm({ ...form, business_criticality: Number(e.target.value) })}
                  className="w-full accent-sky-400"
                />
              </div>
            </div>

            <button
              type="submit"
              disabled={!canModify || saving}
              className="w-full py-2.5 rounded-lg font-bold text-sm text-slate-950 bg-sky-400 hover:bg-sky-300 disabled:opacity-50"
            >
              {canModify ? (saving ? 'Saving Asset...' : 'Register Asset in Inventory') : 'Switch role to Admin/Analyst to Register'}
            </button>
          </form>
        </section>

        <section className="xl:col-span-7 pastel-card p-5 space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h3 id="assets-table-caption" className="text-base font-bold text-slate-100">
                Authorized Enterprise Asset Inventory ({assets.length})
              </h3>
              <p className="text-xs text-slate-400">
                Criticality and Exposure directly drive organizational risk scores.
              </p>
            </div>
          </div>

          <div tabIndex={0} role="region" aria-labelledby="assets-table-caption" className="table-wrapper">
            <table>
              <caption className="sr-only">Authorized Enterprise Assets</caption>
              <thead>
                <tr>
                  <th scope="col">Asset Name</th>
                  <th scope="col">Target &amp; Stack</th>
                  <th scope="col">Criticality</th>
                  <th scope="col">Open Findings</th>
                  <th scope="col">Max Risk</th>
                  <th scope="col">Controls</th>
                </tr>
              </thead>
              <tbody>
                {assets.map((a) => {
                  const pv = provenanceBadge(a.data_provenance);
                  const riskColor =
                    a.highest_risk_score >= 80
                      ? '#f43f5e'
                      : a.highest_risk_score >= 58
                      ? '#fb923c'
                      : a.highest_risk_score >= 32
                      ? '#fbbf24'
                      : '#10b981';
                  return (
                    <tr key={a.id}>
                      <th scope="row" className="text-sm font-bold text-slate-100">
                        <div>{a.name}</div>
                        <div className="text-[11px] font-medium text-slate-400">
                          {a.asset_type.toUpperCase()} • {a.environment}
                        </div>
                        <span className={`inline-block mt-1 px-2 py-0.5 rounded text-[10px] font-bold ${pv.cls}`}>
                          {pv.label}
                        </span>
                      </th>
                      <td className="text-xs font-mono text-slate-300">
                        <div className="font-bold text-slate-100">{a.ip_or_url}</div>
                        <div className="text-slate-400">{a.os_or_stack}</div>
                        <div className="text-indigo-300 font-sans font-semibold mt-0.5">{a.exposure}</div>
                      </td>
                      <td>
                        <span className="px-2 py-0.5 rounded text-xs font-bold bg-indigo-500/15 text-indigo-300 border border-indigo-500/35">
                          Tier {a.business_criticality}/5
                        </span>
                      </td>
                      <td className="font-bold text-sm text-center tabular-nums">{a.open_vulnerabilities}</td>
                      <td className="font-extrabold font-mono text-sm tabular-nums" style={{ color: riskColor }}>
                        {a.highest_risk_score}
                      </td>
                      <td>
                        {userRole === 'admin' && (
                          <button
                            type="button"
                            onClick={() => handleDelete(a)}
                            className="px-2.5 py-1 rounded text-xs font-bold bg-rose-500/15 text-rose-300 border border-rose-500/35 hover:bg-rose-500/25"
                          >
                            Remove
                          </button>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </section>
      </div>
    </div>
  );
}
