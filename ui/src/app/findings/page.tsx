"use client";
import { useEffect, useState, useCallback } from "react";
import {
  AlertTriangle, Download, Share2, MessageSquare, Send,
  ExternalLink, Copy, Check, Webhook, Loader2, BookOpen
} from "lucide-react";

const API_URL = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8080/api/v1";

const TABS = [
  { key: "all", label: "All" },
  { key: "open", label: "Open" },
  { key: "in_progress", label: "In progress" },
  { key: "confirmed", label: "Confirmed" },
  { key: "false_positive", label: "False pos." },
  { key: "wont_fix", label: "Won't fix" },
] as const;

const SEVERITY_COLORS: Record<string, string> = {
  CRITICAL: "bg-red-100 text-red-700 border-red-200 dark:bg-red-500/10 dark:text-red-400 dark:border-red-800/30",
  HIGH: "bg-orange-100 text-orange-700 border-orange-200 dark:bg-orange-500/10 dark:text-orange-400 dark:border-orange-800/30",
  MEDIUM: "bg-amber-100 text-amber-700 border-amber-200 dark:bg-yellow-500/10 dark:text-yellow-400 dark:border-yellow-800/30",
  LOW: "bg-emerald-100 text-emerald-700 border-emerald-200 dark:bg-emerald-500/10 dark:text-emerald-400 dark:border-emerald-800/30",
};

const STATUS_COLORS: Record<string, string> = {
  open: "bg-blue-100 text-blue-700 border-blue-200 dark:bg-blue-500/10 dark:text-blue-400 dark:border-blue-800/30",
  in_progress: "bg-amber-100 text-amber-700 border-amber-200 dark:bg-yellow-500/10 dark:text-yellow-400 dark:border-yellow-800/30",
  confirmed: "bg-emerald-100 text-emerald-700 border-emerald-200 dark:bg-emerald-500/10 dark:text-emerald-400 dark:border-emerald-800/30",
  false_positive: "bg-zinc-100 text-zinc-600 border-zinc-200 dark:bg-zinc-500/10 dark:text-zinc-400 dark:border-zinc-700/30",
  wont_fix: "bg-zinc-100 text-zinc-500 border-zinc-200 dark:bg-zinc-500/10 dark:text-zinc-500 dark:border-zinc-700/30",
};

const AGENT_LABELS: Record<string, string> = {
  triage: "Triage", re: "Reverse Engineer", behavioral: "Behavioral",
  intel: "Threat Intel", detection: "Detection", remediation: "Remediation", director: "Director",
};

interface Finding {
  _id: string; case_id: string; agent_id: string; title: string;
  description: string; category: string; severity_score: number;
  severity_label: string; confidence: number; status: string;
  mitre_ids: string[]; evidence: Array<{ tool: string; preview: string }>;
  analyst_notes: Array<{ author: string; text: string; ts: string }>;
  created_at: string; updated_at: string;
}

interface Stats {
  total_findings: number;
  by_status: Record<string, number>;
  fp_rate: number;
  agent_fp_rates: Record<string, { total: number; fp_count: number; fp_rate: number }>;
}

export default function FindingsPage() {
  const [findings, setFindings] = useState<Finding[]>([]);
  const [stats, setStats] = useState<Stats | null>(null);
  const [activeTab, setActiveTab] = useState("all");
  const [expanded, setExpanded] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [noteInput, setNoteInput] = useState<Record<string, string>>({});
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [showIntegrations, setShowIntegrations] = useState(false);

  const fetchFindings = useCallback(async () => {
    try {
      const params = new URLSearchParams();
      if (activeTab !== "all") params.set("status", activeTab);
      params.set("per_page", "100");
      const res = await fetch(`${API_URL}/findings?${params}`);
      if (res.ok) { const data = await res.json(); setFindings(data.findings || []); }
    } catch {} finally { setLoading(false); }
  }, [activeTab]);

  const fetchStats = useCallback(async () => {
    try { const res = await fetch(`${API_URL}/findings/stats`); if (res.ok) setStats(await res.json()); } catch {}
  }, []);

  useEffect(() => { fetchFindings(); fetchStats(); }, [fetchFindings, fetchStats]);

  const updateStatus = async (findingId: string, newStatus: string) => {
    try {
      await fetch(`${API_URL}/findings/${findingId}`, {
        method: "PATCH", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ status: newStatus }),
      });
      fetchFindings(); fetchStats();
    } catch {}
  };

  const addNote = async (findingId: string) => {
    const text = noteInput[findingId]?.trim();
    if (!text) return;
    try {
      await fetch(`${API_URL}/findings/${findingId}/notes`, {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text, author: "Analyst" }),
      });
      setNoteInput((p) => ({ ...p, [findingId]: "" }));
      fetchFindings();
    } catch {}
  };

  const copyFindingLink = (findingId: string) => {
    const url = `${window.location.origin}/findings?id=${findingId}`;
    navigator.clipboard.writeText(url);
    setCopiedId(findingId);
    setTimeout(() => setCopiedId(null), 2000);
  };

  const exportFindings = (format: "json" | "csv") => {
    if (format === "json") {
      const blob = new Blob([JSON.stringify(findings, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a"); a.href = url; a.download = `findings-${activeTab}.json`; a.click();
      URL.revokeObjectURL(url);
    } else {
      const headers = ["ID", "Title", "Severity", "Confidence", "Agent", "Case", "Status", "MITRE", "Created"];
      const rows = findings.map((f) => [
        f._id, `"${f.title.replace(/"/g, '""')}"`, f.severity_label,
        (f.confidence * 100).toFixed(0) + "%", f.agent_id, f.case_id,
        f.status, f.mitre_ids.join(";"), f.created_at,
      ]);
      const csv = [headers.join(","), ...rows.map((r) => r.join(","))].join("\n");
      const blob = new Blob([csv], { type: "text/csv" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a"); a.href = url; a.download = `findings-${activeTab}.csv`; a.click();
      URL.revokeObjectURL(url);
    }
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h1 className="text-[20px] font-semibold tracking-[-0.02em]">Findings</h1>
          <p className="text-[13px] text-[var(--text-muted)] mt-0.5">
            Security findings across all cases &mdash; triage, share, and export
          </p>
        </div>
        <div className="flex items-center gap-2 flex-wrap">
          {stats && (
            <div className="flex gap-2 text-[11px] sm:mr-2">
              <span className="rounded bg-[var(--bg-card)] border border-[var(--border-subtle)] px-2 py-1 font-mono">
                {stats.total_findings} findings
              </span>
              <span className="rounded bg-[var(--bg-card)] border border-[var(--border-subtle)] px-2 py-1 font-mono">
                {(stats.fp_rate * 100).toFixed(1)}% FP
              </span>
            </div>
          )}
          <button onClick={() => exportFindings("json")} className="btn-ghost px-2.5 py-1.5 text-[11px]">
            <Download size={11} /> JSON
          </button>
          <button onClick={() => exportFindings("csv")} className="btn-ghost px-2.5 py-1.5 text-[11px]">
            <Download size={11} /> CSV
          </button>
          <button onClick={() => setShowIntegrations(!showIntegrations)}
            className={`btn-ghost px-2.5 py-1.5 text-[11px] ${showIntegrations ? "border-[var(--accent)] text-[var(--accent)]" : ""}`}>
            <Webhook size={11} /> Integrations
          </button>
        </div>
      </div>

      {/* Integrations panel */}
      {showIntegrations && (
        <div className="card-static p-4 space-y-3">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Webhook size={14} className="text-[var(--accent)]" />
              <span className="text-[13px] font-medium">Integrations & Sharing</span>
            </div>
            <span className="text-[10px] text-[var(--text-muted)]">Configure external connections</span>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-px bg-[var(--border-subtle)] rounded-lg overflow-hidden">
            {[
              { name: "Slack", desc: "Post findings to a channel", status: "Not configured", ready: false },
              { name: "Jira", desc: "Auto-create tickets for confirmed findings", status: "Not configured", ready: false },
              { name: "Splunk / SIEM", desc: "Forward via webhook or syslog", status: "Not configured", ready: false },
            ].map((int) => (
              <div key={int.name} className="bg-[var(--bg-card)] p-3">
                <p className="text-[13px] font-medium">{int.name}</p>
                <p className="text-[11px] text-[var(--text-muted)] mt-0.5">{int.desc}</p>
                <p className={`text-[10px] mt-2 ${int.ready ? "text-emerald-500" : "text-[var(--text-muted)]"}`}>
                  {int.status}
                </p>
              </div>
            ))}
          </div>
          <p className="text-[11px] text-[var(--text-muted)]">
            Webhook URL: <code className="text-[var(--text-secondary)]">{API_URL}/webhooks/findings</code> &mdash; POST confirmed findings as JSON payloads to any HTTP endpoint.
          </p>
        </div>
      )}

      {/* Tabs */}
      <div className="tab-bar overflow-x-auto">
        {TABS.map(({ key, label }) => {
          const count = key === "all" ? stats?.total_findings : stats?.by_status?.[key];
          return (
            <button key={key} onClick={() => setActiveTab(key)}
              className={`tab-item flex items-center gap-1.5 text-[12px] sm:text-[13px] ${activeTab === key ? "tab-item-active" : ""}`}>
              {label}
              {count !== undefined && count > 0 && (
                <span className="rounded bg-[var(--bg-elevated)] px-1 py-0.5 text-[9px] sm:text-[10px] font-mono">{count}</span>
              )}
            </button>
          );
        })}
      </div>

      {/* Findings list */}
      {loading ? (
        <div className="py-12 text-center text-[var(--text-muted)]">
          <Loader2 size={16} className="mx-auto mb-2 animate-spin" /> Loading...
        </div>
      ) : findings.length === 0 ? (
        <div className="py-16 text-center text-[var(--text-muted)]">
          <BookOpen size={18} className="mx-auto mb-2 opacity-40" />
          <p className="text-[13px]">No findings yet</p>
          <p className="text-[11px] mt-1">Upload a file to start analysis.</p>
        </div>
      ) : (
        <div className="space-y-px rounded-lg overflow-hidden border border-[var(--border-subtle)]">
          {/* Header row -- desktop only */}
          <div className="hidden sm:grid grid-cols-[auto_1fr_140px_90px_100px] gap-3 px-4 py-2 text-[10px] font-medium text-[var(--text-muted)] uppercase tracking-wider bg-[var(--bg-card)]">
            <div className="w-14">Score</div>
            <div>Finding</div>
            <div>Agent</div>
            <div>Status</div>
            <div>Detected</div>
          </div>

          {findings.map((f) => (
            <div key={f._id}>
              <button
                onClick={() => setExpanded(expanded === f._id ? null : f._id)}
                className="w-full sm:grid sm:grid-cols-[auto_1fr_140px_90px_100px] sm:gap-3 sm:items-center flex flex-col items-start gap-1.5 px-4 py-3 sm:py-2.5 bg-[var(--bg-card)] hover:bg-[var(--bg-card-hover)] transition-colors text-left border-t border-[var(--border-subtle)] first:border-t-0"
              >
                <div className="sm:w-14 flex sm:block items-center gap-2">
                  <span className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[11px] font-medium ${SEVERITY_COLORS[f.severity_label] || SEVERITY_COLORS.MEDIUM}`}>
                    {f.severity_score.toFixed(1)}
                  </span>
                  <span className={`sm:hidden inline-block rounded border px-1.5 py-0.5 text-[10px] ${STATUS_COLORS[f.status] || STATUS_COLORS.open}`}>
                    {f.status.replace("_", " ")}
                  </span>
                </div>
                <div className="min-w-0 w-full">
                  <div className="text-[13px] font-medium truncate">{f.title}</div>
                  <div className="text-[11px] text-[var(--text-muted)] truncate mt-0.5">
                    {f.description || f.category}
                    {f.mitre_ids.length > 0 && (
                      <span className="ml-1.5 text-[var(--accent)] font-mono">{f.mitre_ids.slice(0, 3).join(", ")}</span>
                    )}
                  </div>
                </div>
                <div className="hidden sm:block text-[11px] text-[var(--text-secondary)]">
                  {AGENT_LABELS[f.agent_id] || f.agent_id}
                  <div className="text-[var(--text-muted)] font-mono text-[10px] mt-0.5">{f.case_id}</div>
                </div>
                <div className="hidden sm:block">
                  <span className={`inline-block rounded border px-1.5 py-0.5 text-[10px] ${STATUS_COLORS[f.status] || STATUS_COLORS.open}`}>
                    {f.status.replace("_", " ")}
                  </span>
                </div>
                <div className="hidden sm:block text-[11px] text-[var(--text-muted)]">
                  {new Date(f.created_at).toLocaleDateString()}
                </div>
                <div className="sm:hidden flex items-center gap-3 text-[10px] text-[var(--text-muted)]">
                  <span>{AGENT_LABELS[f.agent_id] || f.agent_id}</span>
                  <span className="font-mono">{f.case_id}</span>
                  <span>{new Date(f.created_at).toLocaleDateString()}</span>
                </div>
              </button>

              {/* Expanded detail */}
              {expanded === f._id && (
                <div className="bg-[var(--bg-base)] border-t border-[var(--border-subtle)] p-4 space-y-4">
                  {/* Actions bar */}
                  <div className="flex items-center gap-2 flex-wrap">
                    <span className="text-[11px] text-[var(--text-muted)]">Status:</span>
                    {["open", "in_progress", "confirmed", "false_positive", "wont_fix"].map((s) => (
                      <button key={s} onClick={() => updateStatus(f._id, s)} disabled={f.status === s}
                        className={`rounded px-2 py-0.5 text-[11px] border transition-colors ${
                          f.status === s
                            ? "border-[var(--accent)] text-[var(--accent)] bg-[var(--accent)]/10"
                            : "border-[var(--border-subtle)] text-[var(--text-muted)] hover:text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)]"
                        }`}>
                        {s.replace("_", " ")}
                      </button>
                    ))}
                    <div className="ml-auto flex items-center gap-1.5">
                      <button onClick={() => copyFindingLink(f._id)} className="btn-ghost px-2 py-1 text-[10px]">
                        {copiedId === f._id ? <Check size={10} className="text-emerald-500" /> : <Copy size={10} />}
                        {copiedId === f._id ? "Copied" : "Share"}
                      </button>
                      <a href={`/cases/${f.case_id}`} className="btn-ghost px-2 py-1 text-[10px]">
                        <ExternalLink size={10} /> Case
                      </a>
                    </div>
                  </div>

                  {/* Evidence */}
                  {f.evidence && f.evidence.length > 0 && (
                    <div>
                      <h4 className="text-[11px] font-medium text-[var(--text-muted)] uppercase tracking-wider mb-2">Evidence</h4>
                      <div className="space-y-1.5">
                        {f.evidence.map((e, i) => (
                          <div key={i} className="rounded border border-[var(--border-subtle)] bg-[var(--bg-card)] p-2.5">
                            <div className="text-[10px] font-mono text-[var(--accent)] mb-1">{e.tool}</div>
                            <pre className="text-[11px] text-[var(--text-muted)] whitespace-pre-wrap break-all">{e.preview || "(no output)"}</pre>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* MITRE */}
                  {f.mitre_ids.length > 0 && (
                    <div>
                      <h4 className="text-[11px] font-medium text-[var(--text-muted)] uppercase tracking-wider mb-2">MITRE ATT&CK</h4>
                      <div className="flex flex-wrap gap-1">
                        {f.mitre_ids.map((id) => (
                          <a key={id} href={`https://attack.mitre.org/techniques/${id.replace(".", "/")}`}
                            target="_blank" rel="noopener noreferrer"
                            className="rounded bg-[var(--bg-elevated)] px-2 py-0.5 text-[11px] font-mono text-[var(--accent)] hover:underline">
                            {id}
                          </a>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* Analyst Notes */}
                  <div>
                    <h4 className="text-[11px] font-medium text-[var(--text-muted)] uppercase tracking-wider mb-2">
                      <MessageSquare size={10} className="inline mr-1" />
                      Notes ({f.analyst_notes.length})
                    </h4>
                    {f.analyst_notes.length > 0 && (
                      <div className="space-y-1.5 mb-2">
                        {f.analyst_notes.map((n, i) => (
                          <div key={i} className="text-[11px] text-[var(--text-secondary)] rounded bg-[var(--bg-card)] p-2">
                            <span className="font-medium text-[var(--text-primary)]">{n.author}</span>
                            <span className="text-[var(--text-muted)] ml-2 text-[10px]">{new Date(n.ts).toLocaleString()}</span>
                            <p className="mt-0.5">{n.text}</p>
                          </div>
                        ))}
                      </div>
                    )}
                    <div className="flex gap-1.5">
                      <input
                        type="text"
                        value={noteInput[f._id] || ""}
                        onChange={(e) => setNoteInput((p) => ({ ...p, [f._id]: e.target.value }))}
                        onKeyDown={(e) => { if (e.key === "Enter") addNote(f._id); }}
                        placeholder="Add a note..."
                        className="input flex-1 px-2.5 py-1.5 text-[11px]"
                      />
                      <button onClick={() => addNote(f._id)} className="btn-primary px-2.5 py-1.5 text-[11px]">
                        <Send size={10} />
                      </button>
                    </div>
                  </div>

                  {/* Metadata */}
                  <div className="flex gap-4 text-[10px] text-[var(--text-muted)] pt-1 border-t border-[var(--border-subtle)]">
                    <span>Confidence: <span className="font-mono text-[var(--text-secondary)]">{(f.confidence * 100).toFixed(0)}%</span></span>
                    <span>ID: <span className="font-mono text-[var(--text-secondary)]">{f._id}</span></span>
                  </div>
                </div>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
