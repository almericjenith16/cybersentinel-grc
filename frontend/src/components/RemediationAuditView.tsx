import React, { useState } from 'react';
import { apiRequest, SEVERITY_STYLES } from '../api';
import type {
  AuditEvidenceRecord,
  AuditLogRecord,
  NotifyTone,
  RemediationTaskRecord,
  RoleName,
} from '../types';

interface Props {
  remediations: RemediationTaskRecord[];
  evidence: AuditEvidenceRecord[];
  auditLogs: AuditLogRecord[];
  userRole: RoleName;
  onRefresh: () => Promise<void>;
  notify: (message: string, tone?: NotifyTone) => void;
}

export default function RemediationAuditView({ remediations, evidence, auditLogs, userRole, onRefresh, notify }: Props) {
  const [notesById, setNotesById] = useState<Record<number, string>>({});
  const [busyId, setBusyId] = useState<number | null>(null);

  const [manualEv, setManualEv] = useState({
    control_code: 'A.8.8',
    artifact_name: 'hardening-patch-verification.log',
    artifact_summary: 'Verified firewall rule restriction and TLS 1.3 cipher enforcement.',
  });

  async function transitionTask(task: RemediationTaskRecord, nextStatus: string) {
    setBusyId(task.id);
    try {
      const note =
        notesById[task.id] ||
        (nextStatus === 'Verified'
          ? `Verified closure by ${userRole} — residual risk minimized and ISO 27001 control updated.`
          : `Transitioned task to ${nextStatus}.`);
      const res = await apiRequest<{ status: string; compliance: number }>(`/remediations/${task.id}`, {
        method: 'PATCH',
        body: JSON.stringify({
          status: nextStatus,
          verification_notes: note,
          evidence_name: `task-${task.id}-${nextStatus.toLowerCase()}.txt`,
          evidence_summary: note,
        }),
      });
      notify(`Task #${task.id} -> ${res.status}. Live ISO 27001 Compliance is now ${res.compliance}%!`, 'success');
      await onRefresh();
    } catch (err) {
      notify((err as Error).message, 'error');
    } finally {
      setBusyId(null);
    }
  }

  async function addManualEvidence(e: React.FormEvent) {
    e.preventDefault();
    try {
      const res = await apiRequest<{ sha256_hash: string }>('/audit/evidence', {
        method: 'POST',
        body: JSON.stringify(manualEv),
      });
      notify(`Stored evidence artifact with SHA-256 ${res.sha256_hash.slice(0, 16)}...`, 'success');
      await onRefresh();
    } catch (err) {
      notify((err as Error).message, 'error');
    }
  }

  return (
    <div className="space-y-6">
      <section className="pastel-card pastel-cream p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <span className="px-2.5 py-0.5 rounded text-[10px] font-bold bg-amber-500/15 text-amber-300 border border-amber-500/40 uppercase">
              Module 6 • Remediation &amp; Fix Verification
            </span>
            <h2 className="mt-2 text-lg font-extrabold text-slate-50">
              Active Remediation Tasks ({remediations.length})
            </h2>
            <p className="text-xs text-slate-400">
              Verifying a fix cuts residual risk, records SHA-256 evidence, and raises live ISO 27001 compliance.
            </p>
          </div>
          <span className="text-xs font-semibold px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-slate-300">
            Role: <strong className="text-sky-400 uppercase">{userRole}</strong>{' '}
            {userRole === 'owner' ? '(Can mark Fixed; Auditor/Admin verifies)' : '(Can verify fixes)'}
          </span>
        </div>

        <div tabIndex={0} role="region" aria-label="Remediation Tasks Table" className="table-wrapper">
          <table>
            <thead>
              <tr>
                <th scope="col">Task &amp; Asset</th>
                <th scope="col">Owner &amp; SLA</th>
                <th scope="col">ISO Controls</th>
                <th scope="col">Status</th>
                <th scope="col">Verification Note &amp; Workflow Action</th>
              </tr>
            </thead>
            <tbody>
              {remediations.map((t) => {
                const st = SEVERITY_STYLES[t.severity] || SEVERITY_STYLES.Medium;
                return (
                  <tr key={t.id}>
                    <th scope="row" className="text-xs">
                      <div className="font-semibold text-sm text-slate-100">{t.title}</div>
                      <div className="text-slate-400 mt-0.5">{t.fix_action_plan}</div>
                    </th>
                    <td className="text-xs font-semibold">
                      <div className="text-slate-200">{t.assigned_to}</div>
                      <span className={`inline-block mt-1 px-2 py-0.5 rounded ${st.pill}`}>{t.priority}</span>
                      <div className="mt-1 font-mono text-amber-300">Due {t.due_date}</div>
                    </td>
                    <td>
                      <div className="flex flex-wrap gap-1">
                        {t.control_codes.map((c) => (
                          <span key={c} className="px-2 py-0.5 rounded text-xs font-bold bg-sky-500/15 text-sky-300 border border-sky-500/30 font-mono">
                            {c}
                          </span>
                        ))}
                      </div>
                    </td>
                    <td>
                      <span
                        className={`px-2 py-0.5 rounded text-xs font-bold ${
                          t.status === 'Verified'
                            ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/40'
                            : t.status === 'Fixed'
                            ? 'bg-sky-500/15 text-sky-300 border border-sky-500/40'
                            : 'bg-amber-500/15 text-amber-300 border border-amber-500/40'
                        }`}
                      >
                        {t.status}
                      </span>
                    </td>
                    <td className="min-w-[260px] space-y-2">
                      {t.status === 'Verified' ? (
                        <div className="text-xs font-medium text-emerald-300">
                          ✓ Verified by <strong>{t.verified_by}</strong>: {t.verification_notes}
                        </div>
                      ) : (
                        <>
                          <input
                            aria-label={`Verification note for task ${t.id}`}
                            placeholder="Fix / patch verification notes..."
                            value={notesById[t.id] || ''}
                            onChange={(e) => setNotesById({ ...notesById, [t.id]: e.target.value })}
                            className="w-full px-2.5 py-1 rounded border border-slate-700 bg-slate-950 text-slate-100 text-xs"
                          />
                          <div className="flex flex-wrap gap-1.5">
                            <button
                              type="button"
                              disabled={busyId === t.id}
                              onClick={() => transitionTask(t, 'In Progress')}
                              className="px-2 py-1 rounded text-[11px] font-bold bg-slate-800 text-sky-300 border border-slate-700"
                            >
                              In Progress
                            </button>
                            <button
                              type="button"
                              disabled={busyId === t.id}
                              onClick={() => transitionTask(t, 'Fixed')}
                              className="px-2 py-1 rounded text-[11px] font-bold bg-sky-500/20 text-sky-200 border border-sky-500/40"
                            >
                              Mark Fixed
                            </button>
                            <button
                              type="button"
                              disabled={busyId === t.id || userRole === 'owner'}
                              onClick={() => transitionTask(t, 'Verified')}
                              className="px-2.5 py-1 rounded text-[11px] font-bold bg-emerald-400 text-slate-950 disabled:opacity-40"
                            >
                              Verify &amp; Close Risk
                            </button>
                          </div>
                        </>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        <section className="xl:col-span-6 pastel-card pastel-sky p-5 space-y-4">
          <div>
            <span className="px-2.5 py-0.5 rounded text-[10px] font-bold bg-sky-500/15 text-sky-300 border border-sky-500/40 uppercase">
              Module 7 • Audit Evidence Vault (SHA-256)
            </span>
            <h3 className="mt-2 text-base font-bold text-slate-100">Cryptographic Audit Artifacts ({evidence.length})</h3>
          </div>

          <form onSubmit={addManualEvidence} className="grid grid-cols-1 sm:grid-cols-3 gap-2 bg-slate-950/70 p-3 rounded-lg border border-slate-800">
            <input
              aria-label="ISO Control Code"
              value={manualEv.control_code}
              onChange={(e) => setManualEv({ ...manualEv, control_code: e.target.value })}
              className="px-2.5 py-1.5 rounded border border-slate-700 bg-slate-900 text-slate-100 text-xs font-mono font-bold"
              placeholder="A.8.8"
            />
            <input
              aria-label="Artifact Name"
              value={manualEv.artifact_name}
              onChange={(e) => setManualEv({ ...manualEv, artifact_name: e.target.value })}
              className="px-2.5 py-1.5 rounded border border-slate-700 bg-slate-900 text-slate-100 text-xs font-semibold"
              placeholder="Artifact filename"
            />
            <button
              type="submit"
              className="px-3 py-1.5 rounded text-xs font-bold bg-sky-400 text-slate-950 hover:bg-sky-300"
            >
              + Store SHA-256
            </button>
            <input
              aria-label="Evidence Summary"
              value={manualEv.artifact_summary}
              onChange={(e) => setManualEv({ ...manualEv, artifact_summary: e.target.value })}
              className="sm:col-span-3 px-2.5 py-1.5 rounded border border-slate-700 bg-slate-900 text-slate-200 text-xs"
              placeholder="Evidence notes / command output"
            />
          </form>

          <div tabIndex={0} role="region" aria-label="Audit Evidence Table" className="table-wrapper max-h-[300px]">
            <table>
              <thead>
                <tr>
                  <th scope="col">Artifact &amp; Control</th>
                  <th scope="col">SHA-256 Digest</th>
                  <th scope="col">Origin</th>
                </tr>
              </thead>
              <tbody>
                {evidence.map((ev) => (
                  <tr key={ev.id}>
                    <th scope="row" className="text-xs">
                      <div className="font-bold text-slate-100">{ev.artifact_name}</div>
                      <span className="text-sky-400 font-mono">{ev.control_code}</span> • {ev.uploaded_by}
                      <div className="text-slate-400 mt-0.5">{ev.artifact_summary}</div>
                    </th>
                    <td className="font-mono text-[11px] font-bold text-indigo-300">{ev.sha256_hash.slice(0, 22)}...</td>
                    <td className="text-[11px] font-bold text-emerald-300">{ev.evidence_origin}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        <section className="xl:col-span-6 pastel-card p-5 space-y-4">
          <div>
            <span className="px-2.5 py-0.5 rounded text-[10px] font-bold bg-indigo-500/20 text-indigo-300 border border-indigo-500/40 uppercase">
              Tamper-Evident Chained Audit Log
            </span>
            <h3 className="mt-2 text-base font-bold text-slate-100">Immutable Governance History ({auditLogs.length})</h3>
          </div>
          <div tabIndex={0} role="region" aria-label="Audit Trail Table" className="table-wrapper max-h-[380px]">
            <table>
              <thead>
                <tr>
                  <th scope="col">Action &amp; Actor</th>
                  <th scope="col">Details</th>
                  <th scope="col">Chain Hash</th>
                </tr>
              </thead>
              <tbody>
                {auditLogs.map((l) => (
                  <tr key={l.id}>
                    <th scope="row" className="text-xs">
                      <div className="font-bold text-sky-400">{l.action}</div>
                      <div className="text-slate-400">
                        {l.actor} ({l.actor_role})
                      </div>
                    </th>
                    <td className="text-xs text-slate-300">{l.details}</td>
                    <td className="font-mono text-[11px] text-slate-400">{l.entry_hash.slice(0, 14)}...</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      </div>
    </div>
  );
}
