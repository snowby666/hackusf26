"use client";

import { useState, useEffect, useCallback } from "react";
import {
  Brain, Search, ArrowRight,
  AlertTriangle, ChevronDown, Loader2, X, ExternalLink
} from "lucide-react";
import { API_URL, SEVERITY_STYLES } from "@/lib/utils";

interface KBStats { status: string; count: number }
interface SearchResult { case_id: string; severity: string; family: string; sha256: string; document: string; distance: number; chunk_type?: string; rrf_score?: number }
interface RecentReport { id: string; case_id: string; severity: string; family: string; sha256: string; preview: string }

function SeverityBadge({ severity }: { severity: string }) {
  const s = severity?.toUpperCase() || "UNKNOWN";
  const style = SEVERITY_STYLES[s] || "bg-zinc-800 text-zinc-400 border-zinc-700";
  return <span className={`inline-flex items-center rounded border px-1.5 py-0.5 text-[10px] font-medium ${style}`}>{s}</span>;
}

function ResultCard({ result, index }: { result: SearchResult; index: number }) {
  const [expanded, setExpanded] = useState(false);
  const similarity = Math.round((1 - result.distance) * 100);
  const docLines = result.document.split("\n").filter((l) => l.trim());

  return (
    <div className="card-static overflow-hidden animate-fade-up" style={{ animationDelay: `${index * 50}ms`, animationFillMode: "both" }}>
      <div className="p-3">
        <div className="flex items-start justify-between gap-3">
          <div className="flex-1 min-w-0">
            <div className="flex items-center gap-2 mb-1">
              <a href={`/cases/${result.case_id}`} className="text-[13px] font-medium text-[var(--accent)] hover:underline truncate">{result.case_id}</a>
              <SeverityBadge severity={result.severity} />
              {result.family && result.family !== "unknown" && (
                <span className="text-[10px] text-[var(--text-muted)] font-mono">{result.family}</span>
              )}
            </div>
            <div className="flex items-center gap-3 text-[11px] text-[var(--text-muted)]">
              {result.sha256 && <span className="font-mono">{result.sha256.slice(0, 12)}...</span>}
              <span className={similarity >= 80 ? "text-emerald-500" : similarity >= 50 ? "text-yellow-500" : "text-[var(--text-muted)]"}>
                {similarity}% match
              </span>
              {result.chunk_type && result.chunk_type !== "full" && (
                <span className="rounded bg-[var(--bg-elevated)] px-1.5 py-0.5 text-[9px] font-mono">{result.chunk_type}</span>
              )}
            </div>
          </div>
          <button onClick={() => setExpanded(!expanded)} className="btn-ghost h-6 w-6 p-0 justify-center rounded">
            <ChevronDown size={14} className={`transition-transform ${expanded ? "rotate-180" : ""}`} />
          </button>
        </div>
        {!expanded && docLines.length > 0 && (
          <p className="mt-2 text-[11px] text-[var(--text-muted)] line-clamp-2">{docLines[0]}</p>
        )}
      </div>
      {expanded && (
        <div className="border-t border-[var(--border-subtle)] bg-[var(--bg-base)] p-3 space-y-1">
          {docLines.map((line, i) => (
            <p key={i} className={`text-[11px] leading-relaxed ${line.includes(":") && line.indexOf(":") < 30 ? "text-[var(--text-primary)] font-medium mt-1.5" : "text-[var(--text-muted)]"}`}>{line}</p>
          ))}
          <a href={`/cases/${result.case_id}`} className="inline-flex items-center gap-1 mt-2 text-[11px] text-[var(--accent)] hover:underline">
            View report <ArrowRight size={10} />
          </a>
        </div>
      )}
    </div>
  );
}

export default function KnowledgeBasePage() {
  const [stats, setStats] = useState<KBStats | null>(null);
  const [query, setQuery] = useState("");
  const [severityFilter, setSeverityFilter] = useState("");
  const [familyFilter, setFamilyFilter] = useState("");
  const [results, setResults] = useState<SearchResult[]>([]);
  const [searching, setSearching] = useState(false);
  const [hasSearched, setHasSearched] = useState(false);
  const [error, setError] = useState("");
  const [recentReports, setRecentReports] = useState<RecentReport[]>([]);

  useEffect(() => {
    fetch(`${API_URL}/knowledge-base/stats`).then((r) => r.json()).then(setStats).catch(() => setStats({ status: "error", count: 0 }));
    fetch(`${API_URL}/knowledge-base/recent?limit=10`).then((r) => r.json()).then((d) => setRecentReports(d.reports || [])).catch(() => {});
  }, []);

  const doSearch = useCallback(async () => {
    if (!query.trim() || query.trim().length < 2) return;
    setSearching(true); setError(""); setHasSearched(true);
    try {
      const body: Record<string, unknown> = { query: query.trim(), n_results: 10 };
      if (severityFilter) body.severity = severityFilter;
      if (familyFilter) body.family = familyFilter;
      const res = await fetch(`${API_URL}/knowledge-base/search`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
      if (!res.ok) { const e = await res.json().catch(() => ({ detail: "Search failed" })); throw new Error(e.detail || "Search failed"); }
      const data = await res.json();
      setResults(data.results || []);
    } catch (e: unknown) { setError(e instanceof Error ? e.message : "Search failed"); setResults([]); }
    finally { setSearching(false); }
  }, [query, severityFilter, familyFilter]);

  const isConnected = stats?.status === "connected";

  return (
    <div className="space-y-8">
      {/* Header */}
      <div>
        <h1 className="text-[20px] font-semibold tracking-[-0.02em]">Knowledge Base</h1>
        <p className="text-[13px] text-[var(--text-muted)] mt-0.5">
          Hybrid retrieval across past analyses &mdash; semantic + BM25 keyword search, RRF fusion
        </p>
      </div>

      {/* Stats */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-px bg-[var(--border-subtle)] rounded-lg overflow-hidden">
        {[
          { label: "Status", value: isConnected ? "Connected" : stats?.status || "...", sub: "ChromaDB", ok: isConnected },
          { label: "Chunks", value: stats?.count ?? "\u2014", sub: "Multi-chunk ingestion", ok: true },
          { label: "Embeddings", value: "MiniLM-L6", sub: "384-dim cosine", ok: true },
          { label: "Retrieval", value: "Hybrid", sub: "BM25 + semantic + RRF", ok: true },
        ].map((s) => (
          <div key={s.label} className="bg-[var(--bg-card)] p-3 sm:p-4">
            <p className="text-[11px] text-[var(--text-muted)] uppercase tracking-wider mb-1">{s.label}</p>
            <p className={`text-[14px] sm:text-[16px] font-semibold ${s.ok ? "" : "text-red-400"}`}>{s.value}</p>
            <p className="text-[10px] sm:text-[11px] text-[var(--text-muted)] mt-0.5">{s.sub}</p>
          </div>
        ))}
      </div>

      {/* Search */}
      <div className="card-static p-4 space-y-3">
        <p className="text-[13px] font-medium">Hybrid Search</p>
        <div className="flex gap-2">
          <input
            type="text" value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => { if (e.key === "Enter") doSearch(); }}
            placeholder="e.g. dropper downloads payload via XMLHTTP, registry persistence..."
            className="input flex-1 px-3 py-2 text-[13px]"
          />
          <button onClick={doSearch} disabled={searching || !query.trim() || query.trim().length < 2}
            className="btn-primary px-4 py-2 disabled:opacity-40 disabled:cursor-not-allowed">
            {searching ? <Loader2 size={13} className="animate-spin" /> : <Search size={13} />}
            Search
          </button>
        </div>
        <div className="flex items-center gap-2 text-[11px]">
          <span className="text-[var(--text-muted)]">Filter:</span>
          <select value={severityFilter} onChange={(e) => setSeverityFilter(e.target.value)} className="input rounded px-2 py-1 text-[11px]">
            <option value="">Any severity</option>
            <option value="CRITICAL">Critical</option>
            <option value="HIGH">High</option>
            <option value="MEDIUM">Medium</option>
            <option value="LOW">Low</option>
          </select>
          <input type="text" value={familyFilter} onChange={(e) => setFamilyFilter(e.target.value)} placeholder="Family..." className="input rounded px-2 py-1 text-[11px] w-[120px]" />
          {(severityFilter || familyFilter) && (
            <button onClick={() => { setSeverityFilter(""); setFamilyFilter(""); }} className="text-[var(--text-muted)] hover:text-[var(--text-primary)]"><X size={11} /></button>
          )}
        </div>
      </div>

      {error && (
        <div className="flex items-center gap-2 rounded-md border border-red-200 bg-red-50 text-red-700 dark:border-red-900/40 dark:bg-red-950/20 dark:text-red-400 px-3 py-2 text-[12px]">
          <AlertTriangle size={13} /> {error}
        </div>
      )}

      {/* Search Results */}
      {hasSearched && !searching && results.length === 0 && !error && (
        <div className="text-center py-12 text-[var(--text-muted)]">
          <p className="text-[13px]">No similar analyses found</p>
          <p className="text-[11px] mt-1">Try a broader query or remove filters.</p>
        </div>
      )}

      {results.length > 0 && (
        <div className="space-y-2">
          <p className="text-[13px] font-medium">{results.length} result{results.length !== 1 ? "s" : ""}</p>
          {results.map((r, i) => <ResultCard key={r.case_id + i} result={r} index={i} />)}
        </div>
      )}

      {searching && (
        <div className="text-center py-12">
          <Loader2 size={18} className="mx-auto mb-2 animate-spin text-[var(--accent)]" />
          <p className="text-[12px] text-[var(--text-muted)]">Running hybrid retrieval...</p>
        </div>
      )}

      {/* Recent Reports */}
      {!hasSearched && (
        <div className="space-y-3">
          <p className="text-[13px] font-medium">
            {recentReports.length > 0 ? "Stored reports" : "No reports yet"}
          </p>

          {recentReports.length > 0 ? (
            <div className="grid gap-px bg-[var(--border-subtle)] rounded-lg overflow-hidden">
              {recentReports.map((r) => (
                <div key={r.id} className="bg-[var(--bg-card)] px-4 py-3 flex items-center gap-3">
                  <div className="flex-1 min-w-0">
                    <div className="flex items-center gap-2 mb-0.5">
                      <a href={`/cases/${r.case_id}`} className="text-[12px] font-mono text-[var(--accent)] hover:underline truncate">{r.case_id}</a>
                      <SeverityBadge severity={r.severity} />
                      {r.family && r.family !== "unknown" && (
                        <span className="text-[10px] text-[var(--text-muted)]">{r.family}</span>
                      )}
                    </div>
                    {r.sha256 && <p className="text-[10px] font-mono text-[var(--text-muted)] truncate">{r.sha256}</p>}
                    {r.preview && <p className="text-[11px] text-[var(--text-muted)] mt-1 line-clamp-1">{r.preview}</p>}
                  </div>
                  <a href={`/cases/${r.case_id}`} className="shrink-0 text-[var(--text-muted)] hover:text-[var(--text-secondary)]">
                    <ExternalLink size={12} />
                  </a>
                </div>
              ))}
            </div>
          ) : (
            <div className="text-center py-12 text-[var(--text-muted)]">
              <Brain size={20} className="mx-auto mb-2 opacity-40" />
              <p className="text-[12px]">Reports will appear here as analyses complete.</p>
              <div className="mt-4 flex flex-wrap justify-center gap-1.5">
                {["Emotet dropper", "PowerShell encoded command", "Registry persistence", "Process injection T1055"].map((ex) => (
                  <button key={ex} onClick={() => setQuery(ex)} className="btn-ghost px-2.5 py-1 text-[11px]">{ex}</button>
                ))}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
