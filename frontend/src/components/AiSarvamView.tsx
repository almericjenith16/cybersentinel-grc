import React, { useEffect, useState } from 'react';
import { apiRequest, getSessionSarvamKey, setSessionSarvamKey } from '../api';
import type { AiChatResponse, AiDocumentResponse, AiStatus, NotifyTone } from '../types';

interface Props {
  onRefresh: () => Promise<void>;
  notify: (message: string, tone?: NotifyTone) => void;
}

interface ChatTurn {
  role: 'user' | 'assistant';
  text: string;
  meta?: string;
  citations?: string[];
}

export default function AiSarvamView({ onRefresh, notify }: Props) {
  const [aiStatus, setAiStatus] = useState<AiStatus | null>(null);
  const [language, setLanguage] = useState<'en-IN' | 'ta-IN' | 'hi-IN'>('en-IN');
  const [runtimeKey, setRuntimeKey] = useState(getSessionSarvamKey());
  const [prompt, setPrompt] = useState('');
  const [chatBusy, setChatBusy] = useState(false);
  const [messages, setMessages] = useState<ChatTurn[]>([
    {
      role: 'assistant',
      text:
        'Hello! I am the CyberSentinel GRC AI Copilot (Sarvam AI /v2/chat/completions • sarvam-105b + Offline Grounded Fallback). Ask about critical organizational risks, ISO 27001 control gaps, or live measured scan evidence in English, Tamil, or Hindi.',
      meta: 'GROUNDED_READY',
    },
  ]);

  const [docFile, setDocFile] = useState<File | null>(null);
  const [saveEvidence, setSaveEvidence] = useState(true);
  const [docBusy, setDocBusy] = useState(false);
  const [docResult, setDocResult] = useState<AiDocumentResponse | null>(null);

  async function refreshStatus() {
    try {
      const s = await apiRequest<AiStatus>('/ai/status');
      setAiStatus(s);
    } catch (err) {
      notify((err as Error).message, 'error');
    }
  }

  useEffect(() => {
    refreshStatus();
  }, []);

  function applySessionKey() {
    setSessionSarvamKey(runtimeKey);
    notify(
      runtimeKey.trim()
        ? 'Configured session-only Sarvam API key for cloud inference.'
        : 'Cleared session Sarvam API key; switched cleanly to Offline Grounded Mode.',
      'info'
    );
    refreshStatus();
  }

  async function sendQuestion(customPrompt?: string) {
    const q = (customPrompt ?? prompt).trim();
    if (!q) return;
    setChatBusy(true);
    setMessages((prev) => [...prev, { role: 'user', text: q }]);
    if (!customPrompt) setPrompt('');

    try {
      const res = await apiRequest<AiChatResponse>('/ai/chat', {
        method: 'POST',
        body: JSON.stringify({ message: q, language }),
      });
      setMessages((prev) => [
        ...prev,
        {
          role: 'assistant',
          text: res.answer,
          meta: `${res.inference_mode} • ${res.model} • ${res.language}`,
          citations: res.citations,
        },
      ]);
      await onRefresh();
    } catch (err) {
      notify((err as Error).message, 'error');
    } finally {
      setChatBusy(false);
    }
  }

  async function handleAnalyzeDoc(e: React.FormEvent) {
    e.preventDefault();
    if (!docFile) {
      notify('Select a PDF, TXT, Markdown, or JSON security/policy document first.', 'error');
      return;
    }
    setDocBusy(true);
    try {
      const fd = new FormData();
      fd.append('language', language);
      fd.append('save_evidence', String(saveEvidence));
      fd.append('file', docFile);
      const res = await apiRequest<AiDocumentResponse>('/ai/document', {
        method: 'POST',
        body: fd,
      });
      setDocResult(res);
      notify(`Analyzed '${res.filename}' (${res.extraction_mode}) and mapped ISO 27001 controls!`, 'success');
      await onRefresh();
    } catch (err) {
      notify((err as Error).message, 'error');
    } finally {
      setDocBusy(false);
    }
  }

  const presetQuestions = [
    'Summarize top business-critical risks and remediation priorities',
    'Which ISO 27001 Annex A controls are currently non-compliant?',
    'Show ONLY verified ACTUAL_SCAN_EVIDENCE from live probes',
    'Explain current risks in Tamil',
  ];

  return (
    <div className="space-y-6">
      {/* Header Status & Credentials Strip */}
      <section className="pastel-card pastel-lavender p-5">
        <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
          <div className="space-y-1.5">
            <div className="flex flex-wrap items-center gap-2">
              <span className="px-2.5 py-1 rounded-full text-[11px] font-extrabold bg-[#7c3aed] text-white uppercase">
                AI Engine • Sarvam AI
              </span>
              <span
                className={`px-2.5 py-1 rounded-full text-[11px] font-extrabold ${
                  aiStatus?.api_key_configured ? 'bg-[#059669] text-white' : 'bg-[#d97706] text-white'
                }`}
              >
                {aiStatus?.mode || 'OFFLINE_DETERMINISTIC_GROUNDED'}
              </span>
            </div>
            <h2 className="text-xl font-black text-[#141923]">
              Sarvam AI Security Copilot &amp; Document Intelligence
            </h2>
            <p className="text-xs font-semibold text-[#334155]">
              Wired to Sarvam AI <code className="font-mono bg-white px-1 rounded">/v2/chat/completions</code> ({aiStatus?.default_model || 'sarvam-105b'}) &amp;{' '}
              <code className="font-mono bg-white px-1 rounded">/doc-ai/v1/job/parse</code> with strict database grounding &amp; multilingual support.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 bg-white/80 p-2.5 rounded-xl border border-[#b7a2f1]">
            <label htmlFor="sarvam-session-key" className="text-xs font-extrabold text-[#334155]">
              Session Sarvam Key:
            </label>
            <input
              id="sarvam-session-key"
              type="password"
              placeholder="sk_... (optional env SARVAM_API_KEY)"
              value={runtimeKey}
              onChange={(e) => setRuntimeKey(e.target.value)}
              className="px-2.5 py-1.5 rounded-lg border border-[#c4b5fd] text-xs w-56"
            />
            <button
              type="button"
              onClick={applySessionKey}
              className="px-3 py-1.5 rounded-lg text-xs font-extrabold bg-[#7c3aed] text-white hover:bg-[#6d28d9]"
            >
              Apply
            </button>
          </div>
        </div>
      </section>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        {/* Sarvam AI Grounded Chat API */}
        <section className="xl:col-span-7 pastel-card p-5 flex flex-col space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 className="text-lg font-extrabold text-[#141923]">Sarvam AI GRC &amp; VAPT Copilot Chat</h3>
              <p className="text-xs font-semibold text-[#475569]">
                Every response cites live asset/finding IDs and distinguishes live scans vs simulations.
              </p>
            </div>
            <div className="flex items-center gap-2">
              <label htmlFor="ai-lang" className="text-xs font-extrabold text-[#334155]">
                Language:
              </label>
              <select
                id="ai-lang"
                value={language}
                onChange={(e) => setLanguage(e.target.value as 'en-IN' | 'ta-IN' | 'hi-IN')}
                className="px-2.5 py-1.5 rounded-xl border-2 border-[#c6bfa9] bg-white text-xs font-extrabold"
              >
                <option value="en-IN">English (en-IN)</option>
                <option value="ta-IN">Tamil (ta-IN)</option>
                <option value="hi-IN">Hindi (hi-IN)</option>
              </select>
            </div>
          </div>

          <div className="flex flex-wrap gap-2">
            {presetQuestions.map((pq) => (
              <button
                key={pq}
                type="button"
                onClick={() => sendQuestion(pq)}
                className="px-3 py-1.5 rounded-full text-xs font-bold bg-[#f3effd] text-[#5b21b6] border border-[#c4b5fd] hover:bg-[#e5dcfb]"
              >
                {pq}
              </button>
            ))}
          </div>

          <div className="flex-1 max-h-[380px] overflow-y-auto space-y-3 p-3 rounded-xl bg-[#faf6ec] border border-[#d8d1be]">
            {messages.map((m, idx) => (
              <div
                key={idx}
                className={`p-3.5 rounded-xl border text-xs leading-relaxed ${
                  m.role === 'user'
                    ? 'bg-[#ebf3fe] border-[#98bdf0] ml-8 font-bold text-[#1e3a8a]'
                    : 'bg-white border-[#c6bfa9] mr-4 text-[#141923]'
                }`}
              >
                {m.meta && (
                  <div className="text-[10px] font-black uppercase text-[#7c3aed] mb-1">
                    {m.meta}
                  </div>
                )}
                <pre className="whitespace-pre-wrap font-sans m-0">{m.text}</pre>
                {m.citations && m.citations.length > 0 && (
                  <div className="flex flex-wrap gap-1 mt-2">
                    {m.citations.map((c) => (
                      <span key={c} className="px-2 py-0.5 rounded bg-[#cffafe] text-[#0e7490] font-mono text-[10px] font-extrabold">
                        [{c}]
                      </span>
                    ))}
                  </div>
                )}
              </div>
            ))}
          </div>

          <form
            onSubmit={(e) => {
              e.preventDefault();
              sendQuestion();
            }}
            className="flex gap-2"
          >
            <input
              aria-label="Ask CyberSentinel GRC AI Copilot"
              placeholder="Ask about high-risk servers, SLA priorities, ISO 27001 gaps..."
              value={prompt}
              onChange={(e) => setPrompt(e.target.value)}
              className="flex-1 px-3.5 py-2.5 rounded-xl border-2 border-[#b7a2f1] bg-white text-sm font-semibold"
            />
            <button
              type="submit"
              disabled={chatBusy}
              className="px-5 py-2.5 rounded-xl font-extrabold text-sm text-white bg-[#7c3aed] hover:bg-[#6d28d9] disabled:opacity-50"
            >
              {chatBusy ? 'Thinking...' : 'Ask AI'}
            </button>
          </form>
        </section>

        {/* Sarvam Document Intelligence Analyzer */}
        <section className="xl:col-span-5 pastel-card pastel-sage p-5 space-y-4">
          <div>
            <span className="px-2.5 py-1 rounded-full text-[11px] font-extrabold bg-[#059669] text-white uppercase">
              Sarvam Document Intelligence
            </span>
            <h3 className="mt-2 text-lg font-extrabold text-[#141923]">
              Policy &amp; Evidence Document AI Parser
            </h3>
            <p className="text-xs font-semibold text-[#334155]">
              Upload security policies, firewall exports, or penetration test PDF/TXT files to extract clauses, compute SHA-256 checksums, and auto-map ISO 27001 controls.
            </p>
          </div>

          <form onSubmit={handleAnalyzeDoc} className="space-y-3 bg-white/80 p-4 rounded-xl border border-[#93c5a6]">
            <div>
              <label htmlFor="doc-ai-file" className="block text-xs font-extrabold text-[#1e293b] mb-1">
                Audit / Policy Document (.pdf, .txt, .md, .json)
              </label>
              <input
                id="doc-ai-file"
                type="file"
                accept=".pdf,.txt,.md,.json,.xml,.png,.jpg"
                onChange={(e) => setDocFile(e.target.files?.[0] || null)}
                className="w-full text-xs bg-white p-2 rounded-xl border border-[#93c5a6]"
              />
            </div>

            <label className="flex items-center gap-2 text-xs font-bold text-[#141923]">
              <input
                type="checkbox"
                checked={saveEvidence}
                onChange={(e) => setSaveEvidence(e.target.checked)}
                className="accent-[#059669]"
              />
              Store parsed document SHA-256 hash directly into Audit Evidence Vault
            </label>

            <button
              type="submit"
              disabled={docBusy}
              className="w-full py-2.5 rounded-xl font-extrabold text-sm text-white bg-[#059669] hover:bg-[#047857] disabled:opacity-50"
            >
              {docBusy ? 'Analyzing Document...' : 'Run Document AI & ISO Mapping'}
            </button>
          </form>

          {docResult && (
            <div className="p-4 rounded-xl bg-white border-2 border-[#059669] space-y-2.5 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-extrabold text-[#047857]">{docResult.filename}</span>
                <span className="px-2 py-0.5 rounded-full bg-[#e0f2fe] text-[#0369a1] font-extrabold text-[10px]">
                  {docResult.extraction_mode}
                </span>
              </div>
              <div className="font-mono text-[11px] text-[#5b21b6]">
                SHA-256: {docResult.sha256_hash.slice(0, 32)}...
              </div>
              <div className="space-y-1">
                <div className="font-extrabold text-[#141923]">Mapped ISO 27001 Controls:</div>
                {docResult.mapped_iso_controls.map((m) => (
                  <div key={m.control_code} className="p-2 rounded-lg bg-[#f0f9f2] border border-[#bbf7d0]">
                    <strong className="text-[#0891b2] font-mono">{m.control_code}</strong>: {m.rationale}
                  </div>
                ))}
              </div>
              <pre className="p-2.5 rounded-lg bg-[#1e293b] text-[#e2e8f0] font-mono text-[11px] whitespace-pre-wrap max-h-36 overflow-y-auto m-0">
                {docResult.extracted_preview}
              </pre>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
