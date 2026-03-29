"use client";

import { useEffect, useState, useCallback } from "react";
import { CaseCard } from "@/components/case-card";
import { FileSearch, Trash2, CheckSquare, Square, X } from "lucide-react";

interface CaseData {
  _id: string;
  file?: { original_name?: string };
  verdict?: { severity?: string; family?: string };
  status?: string;
  created_at?: string;
  duration_seconds?: number;
}

const FILTERS = ["", "CRITICAL", "HIGH", "MEDIUM", "LOW"];

export default function CasesPage() {
  const [cases, setCases] = useState<CaseData[]>([]);
  const [filter, setFilter] = useState("");
  const [loading, setLoading] = useState(true);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [selectMode, setSelectMode] = useState(false);
  const [deleting, setDeleting] = useState(false);

  const apiUrl = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8080/api/v1";

  const fetchCases = useCallback(() => {
    setLoading(true);
    fetch(`${apiUrl}/cases?per_page=50`)
      .then((r) => r.json())
      .then((d) => { setCases(d.cases || []); setLoading(false); })
      .catch(() => setLoading(false));
  }, [apiUrl]);

  useEffect(() => { fetchCases(); }, [fetchCases]);

  const filtered = filter ? cases.filter((c) => c.verdict?.severity === filter) : cases;

  const toggleSelect = (id: string) => {
    setSelected((prev) => { const n = new Set(prev); if (n.has(id)) n.delete(id); else n.add(id); return n; });
  };
  const selectAll = () => {
    setSelected(selected.size === filtered.length ? new Set() : new Set(filtered.map((c) => c._id)));
  };
  const exitSelectMode = () => { setSelectMode(false); setSelected(new Set()); };

  const handleDelete = async () => {
    if (selected.size === 0) return;
    if (!window.confirm(`Delete ${selected.size} case(s)?`)) return;
    setDeleting(true);
    try {
      if (selected.size === 1) {
        await fetch(`${apiUrl}/cases/${Array.from(selected)[0]}`, { method: "DELETE" });
      } else {
        await fetch(`${apiUrl}/cases/bulk-delete`, {
          method: "POST", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ case_ids: Array.from(selected) }),
        });
      }
      exitSelectMode();
      fetchCases();
    } catch {} finally { setDeleting(false); }
  };

  const stats = { total: cases.length, critical: cases.filter((c) => c.verdict?.severity === "CRITICAL").length };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-[20px] font-semibold tracking-[-0.02em]">Cases</h1>
        <p className="text-[13px] text-[var(--text-muted)] mt-0.5">
          {stats.total} total{stats.critical > 0 ? ` · ${stats.critical} critical` : ""}
        </p>
      </div>

      {/* Toolbar */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          {selectMode ? (
            <>
              <button onClick={selectAll} className="btn-ghost px-2.5 py-1.5 text-[12px]">
                {selected.size === filtered.length ? <CheckSquare size={13} /> : <Square size={13} />}
                {selected.size === filtered.length ? "Deselect" : "Select all"}
              </button>
              {selected.size > 0 && (
                <button onClick={handleDelete} disabled={deleting}
                  className="flex items-center gap-1.5 rounded-md bg-red-100 text-red-700 dark:bg-red-500/10 dark:text-red-400 px-2.5 py-1.5 text-[12px] hover:bg-red-200 dark:hover:bg-red-500/15 transition-colors disabled:opacity-50">
                  <Trash2 size={12} /> {deleting ? "..." : `Delete ${selected.size}`}
                </button>
              )}
              <button onClick={exitSelectMode} className="btn-ghost px-2 py-1.5 text-[12px]"><X size={12} /></button>
            </>
          ) : (
            <button onClick={() => setSelectMode(true)} className="btn-ghost px-2.5 py-1.5 text-[12px]">
              <CheckSquare size={12} /> Select
            </button>
          )}
        </div>

        {!selectMode && (
          <div className="tab-bar border-b-0 border-0 gap-0 overflow-x-auto">
            {FILTERS.map((f) => (
              <button key={f || "all"} onClick={() => setFilter(f)}
                className={`tab-item ${filter === f ? "tab-item-active" : ""}`}>
                {f || "All"}
              </button>
            ))}
          </div>
        )}
      </div>

      {/* Grid */}
      {loading ? (
        <div className="grid gap-px bg-[var(--border-subtle)] rounded-lg overflow-hidden sm:grid-cols-2 lg:grid-cols-3">
          {Array.from({ length: 6 }).map((_, i) => <div key={i} className="shimmer h-24 bg-[var(--bg-card)]" />)}
        </div>
      ) : filtered.length === 0 ? (
        <div className="flex flex-col items-center py-24 text-[var(--text-muted)]">
          <FileSearch size={20} className="mb-2" />
          <p className="text-[13px]">No cases found</p>
        </div>
      ) : (
        <div className="grid gap-px bg-[var(--border-subtle)] rounded-lg overflow-hidden sm:grid-cols-2 lg:grid-cols-3">
          {filtered.map((c) => (
            <div key={c._id} className="relative">
              {selectMode && (
                <button onClick={() => toggleSelect(c._id)}
                  className="absolute left-2 top-2 z-10 flex h-5 w-5 items-center justify-center rounded bg-[var(--bg-base)]/80 border border-[var(--border-subtle)]">
                  {selected.has(c._id)
                    ? <CheckSquare size={12} className="text-[var(--accent)]" />
                    : <Square size={12} className="text-[var(--text-muted)]" />}
                </button>
              )}
              <CaseCard case_data={c} />
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
