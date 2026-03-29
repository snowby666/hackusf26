"use client";

import { useEffect, useState, useRef, useCallback } from "react";
import { useParams } from "next/navigation";
import { AgentFeed } from "@/components/agent-feed";
import { PhaseProgress } from "@/components/phase-progress";
import { SeverityBadge } from "@/components/severity-badge";
import { AgentAvatar } from "@/components/agent-avatar";
import { ArrowLeft, Wifi, WifiOff, Pause, Play, X, Send, Shield, Box, ExternalLink, RotateCcw } from "lucide-react";

interface Finding {
  agent: string;
  category: string;
  summary: string;
  severity: string;
  confidence: number;
  _rewind?: boolean;
  _rewindName?: string;
}

import { API_URL, WS_URL } from "@/lib/utils";

function tryParseObj(raw: string): Record<string, unknown> | unknown[] | null {
  const trimmed = raw.trim();
  if (!trimmed.startsWith("{") && !trimmed.startsWith("[")) return null;
  try { return JSON.parse(trimmed); } catch {}
  // Handle Python dict syntax (single quotes, True/False/None)
  try {
    const jsonified = trimmed
      .replace(/'/g, '"')
      .replace(/\bTrue\b/g, "true")
      .replace(/\bFalse\b/g, "false")
      .replace(/\bNone\b/g, "null");
    return JSON.parse(jsonified);
  } catch {}
  return null;
}

function prettifySummary(raw: string): string {
  if (!raw) return "";
  const parsed = tryParseObj(raw);
  if (parsed === null) return raw;
  if (typeof parsed === "string") return parsed;
  if (Array.isArray(parsed)) {
    return parsed.map((item: any) =>
      typeof item === "string" ? item : (item.claim || item.summary || item.title || item.description || JSON.stringify(item))
    ).join("\n");
  }
  if (typeof parsed === "object" && parsed !== null) {
    const obj = parsed as Record<string, unknown>;
    if (obj.claim) return String(obj.claim);
    if (obj.summary) return String(obj.summary);
    if (obj.title) return String(obj.title);
    if (obj.description) return String(obj.description);
    const parts: string[] = [];
    for (const [k, v] of Object.entries(obj)) {
      if (k.startsWith("_") || k === "action" || v === null || v === undefined) continue;
      const val = typeof v === "object" ? JSON.stringify(v) : String(v);
      if (val.length > 0 && val !== "{}") {
        parts.push(`${k.replace(/_/g, " ")}: ${val}`);
      }
    }
    return parts.join("\n") || raw;
  }
  return raw;
}

function isOperationalMsg(msg: string): boolean {
  if (!msg) return true;
  if (msg.startsWith("[tool")) return true;
  if (msg.startsWith("[review]")) return true;
  const obj = tryParseObj(msg);
  if (obj && !Array.isArray(obj)) {
    const action = (obj as Record<string, unknown>).action;
    if (action === "peer_review" || action === "tool_call" || action === "tool_result") return true;
  }
  return false;
}

export default function LiveAnalysisPage() {
  const params = useParams();
  const caseId = params.id as string;
  const [caseData, setCaseData] = useState<Record<string, any> | null>(null);
  const [currentPhase, setCurrentPhase] = useState(0);
  const [completedPhases, setCompletedPhases] = useState<number[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [messages, setMessages] = useState<any[]>([]);
  const [isComplete, setIsComplete] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [wsStatus, setWsStatus] = useState<"connecting" | "connected" | "disconnected">("connecting");
  const [isPaused, setIsPaused] = useState(false);
  const [guidanceInput, setGuidanceInput] = useState("");
  const [sandboxed, setSandboxed] = useState<boolean | null>(null);
  const [showCheckpoint, setShowCheckpoint] = useState(false);
  const [checkpointTarget, setCheckpointTarget] = useState<number | null>(null);
  const [checkpointGuidance, setCheckpointGuidance] = useState("");
  const [isRewinding, setIsRewinding] = useState(false);
  const wsRef = useRef<WebSocket | null>(null);
  const reconnectTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const pollTimer = useRef<ReturnType<typeof setInterval> | null>(null);
  const hydratedRef = useRef(false);
  const isCompleteRef = useRef(false);
  const handleMessageRef = useRef<(msg: any) => void>(() => {});

  const fetchCase = useCallback(async () => {
    try {
      const res = await fetch(`${API_URL}/cases/${caseId}`);
      if (!res.ok) return;
      const data = await res.json();
      setCaseData(data);
      if (data.current_phase != null) setCurrentPhase(Math.min(data.current_phase - 1, 7));
      if (Array.isArray(data.completed_phases) && data.completed_phases.length > 0)
        setCompletedPhases(data.completed_phases.map((n: number) => n - 1));
      if (data.status === "complete") {
        setIsComplete(true); setCompletedPhases([0,1,2,3,4,5,6,7]); setCurrentPhase(7);
      } else if (data.status === "failed") setError("Analysis failed");
      if (data.sandbox_info?.sandboxed != null) setSandboxed(data.sandbox_info.sandboxed);
      else if (data.sandboxed != null) setSandboxed(data.sandboxed);
      if (!hydratedRef.current && Array.isArray(data.agent_log) && data.agent_log.length > 0) {
        hydratedRef.current = true;
        const restored = data.agent_log.map((e: any) => ({ type: "agent_message", agent: e.agent || "system", content: e.msg || "", payload: { summary: e.msg || "" } }));
        setMessages((prev) => prev.length === 0 ? restored : prev);
        setFindings((prev) => {
          if (prev.length > 0) return prev;
          return data.agent_log
            .filter((e: any) => e.msg && e.agent && e.agent !== "system" && e.agent !== "director")
            .filter((e: any) => !isOperationalMsg(e.msg))
            .filter((e: any) => {
              const s = prettifySummary(e.msg);
              return s && s.trim().length > 0;
            })
            .map((e: any) => ({ agent: e.agent, category: "", summary: e.msg, severity: "MEDIUM", confidence: 0 }));
        });
      }
    } catch {}
  }, [caseId]);

  useEffect(() => { fetchCase(); }, [fetchCase]);
  useEffect(() => { pollTimer.current = setInterval(fetchCase, 5000); return () => { if (pollTimer.current) clearInterval(pollTimer.current); }; }, [fetchCase]);

  const sendWs = useCallback((data: Record<string, unknown>): boolean => {
    const ws = wsRef.current;
    if (!ws || ws.readyState !== WebSocket.OPEN) return false;
    try { ws.send(JSON.stringify(data)); return true; } catch { return false; }
  }, []);

  const wsReady = wsStatus === "connected";

  const handleMessage = useCallback((msg: any) => {
    setMessages((prev) => [...prev, msg]);
    switch (msg.type) {
      case "phase_start": if (msg.phase_number != null) setCurrentPhase(Math.min(msg.phase_number - 1, 7)); break;
      case "phase_complete": if (msg.phase_number != null) { setCompletedPhases((prev) => [...new Set([...prev, msg.phase_number - 1])]); setCurrentPhase(Math.min(msg.phase_number, 7)); } break;
      case "finding": { const s = msg.payload?.title || msg.payload?.summary || msg.content; if (s) setFindings((prev) => [...prev, { agent: msg.agent || "unknown", category: msg.payload?.category || "", summary: s, severity: msg.payload?.severity || "MEDIUM", confidence: msg.payload?.confidence || 0 }]); break; }
      case "case_complete": setIsComplete(true); setCompletedPhases([0,1,2,3,4,5,6,7]); setCurrentPhase(7); if (msg.verdict) setCaseData((prev) => prev ? { ...prev, verdict: msg.verdict, status: "complete" } : prev); fetchCase(); break;
      case "error": setError(msg.message || "An error occurred"); break;
      case "case_info": if (msg.case) setCaseData(msg.case); break;
      case "sandbox_status": setSandboxed(msg.sandboxed ?? null); break;
      case "analysis_paused": setIsPaused(true); break;
      case "analysis_resumed": setIsPaused(false); break;
      case "analysis_aborted": setError("Analysis aborted"); break;
      case "checkpoint_rewind": {
        setIsRewinding(true);
        setShowCheckpoint(false);
        setCheckpointTarget(null);
        setCheckpointGuidance("");
        if (msg.target_phase != null) {
          setCurrentPhase(Math.max(msg.target_phase - 1, 0));
          setCompletedPhases(Array.from({ length: msg.target_phase - 1 }, (_, i) => i));
        }
        const phaseName = msg.target_name || `Phase ${msg.target_phase}`;
        setFindings((prev) => [...prev, { agent: "", category: "", summary: "", severity: "", confidence: 0, _rewind: true, _rewindName: phaseName }]);
        setTimeout(() => setIsRewinding(false), 3000);
        break;
      }
    }
  }, [fetchCase]);

  useEffect(() => { handleMessageRef.current = handleMessage; }, [handleMessage]);
  useEffect(() => { isCompleteRef.current = isComplete; }, [isComplete]);

  const connectWs = useCallback(() => {
    if (isCompleteRef.current) return;
    const existing = wsRef.current;
    if (existing && (existing.readyState === WebSocket.OPEN || existing.readyState === WebSocket.CONNECTING)) return;
    setWsStatus("connecting");
    try {
      const ws = new WebSocket(`${WS_URL}/cases/${caseId}/live`);
      wsRef.current = ws;
      ws.onopen = () => setWsStatus("connected");
      ws.onmessage = (e) => { try { const msg = JSON.parse(e.data); if (msg.type !== "heartbeat" && msg.type !== "pong") handleMessageRef.current(msg); } catch {} };
      ws.onclose = () => {
        setWsStatus("disconnected");
        if (wsRef.current === ws) wsRef.current = null;
        if (!isCompleteRef.current) reconnectTimer.current = setTimeout(connectWs, 3000);
      };
      ws.onerror = () => ws.close();
    } catch { setWsStatus("disconnected"); reconnectTimer.current = setTimeout(connectWs, 3000); }
  }, [caseId]);

  useEffect(() => {
    connectWs();
    return () => {
      if (reconnectTimer.current) clearTimeout(reconnectTimer.current);
      reconnectTimer.current = null;
      const ws = wsRef.current;
      if (ws) { ws.onclose = null; ws.close(); wsRef.current = null; }
    };
  }, [connectWs]);
  useEffect(() => { if (isComplete) { if (reconnectTimer.current) clearTimeout(reconnectTimer.current); if (pollTimer.current) clearInterval(pollTimer.current); const ws = wsRef.current; if (ws) { ws.onclose = null; ws.close(); wsRef.current = null; } setWsStatus("disconnected"); } }, [isComplete]);

  const fileName = caseData?.file?.original_name || "Loading...";
  const status = isComplete ? "COMPLETE" : caseData?.status === "failed" ? "FAILED" : "ANALYZING";

  return (
    <div className="space-y-4">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-3">
          <a href="/cases" className="btn-ghost h-7 w-7 justify-center p-0 rounded-md"><ArrowLeft size={13} /></a>
          <div>
            <h1 className="font-mono text-[13px] font-medium">{fileName}</h1>
            <div className="flex items-center gap-2 mt-0.5">
              {caseData?.verdict?.severity && <SeverityBadge level={caseData.verdict.severity} />}
              {sandboxed !== null && (
                <span className={`flex items-center gap-1 text-[10px] ${sandboxed ? "text-emerald-500" : "text-yellow-500"}`}>
                  <Box size={10} />
                  {sandboxed ? "sandboxed" : "no sandbox"}
                </span>
              )}
            </div>
          </div>
        </div>
        <div className="flex items-center gap-2">
          <span className={`flex items-center gap-1 text-[11px] ${wsStatus === "connected" ? "text-emerald-500" : wsStatus === "connecting" ? "text-yellow-500" : "text-red-400"}`}>
            {wsStatus === "connected" ? <Wifi size={11} /> : wsStatus === "connecting" ? <Wifi size={11} className="animate-pulse" /> : <WifiOff size={11} />}
            {wsStatus}
          </span>
          <span className={`rounded px-2 py-0.5 text-[11px] font-medium ${
            isComplete
              ? "bg-emerald-100 text-emerald-700 dark:bg-emerald-500/10 dark:text-emerald-500"
              : status === "FAILED"
              ? "bg-red-100 text-red-700 dark:bg-red-500/10 dark:text-red-400"
              : "bg-[var(--accent-dim)] text-[var(--accent)]"
          }`}>
            {status}
          </span>
        </div>
      </div>

      <PhaseProgress currentPhase={currentPhase} completedPhases={completedPhases} isFailed={!!error || status === "FAILED"} />

      {error && (
        <div className="flex items-center gap-2 rounded-md border border-red-200 bg-red-50 text-red-700 dark:border-red-900/40 dark:bg-red-950/20 dark:text-red-400 px-3 py-2 text-[12px]">
          <Shield size={13} /> {error}
        </div>
      )}

      {/* Main Grid */}
      <div className="grid gap-3 lg:grid-cols-5" style={{ minHeight: "300px", height: "calc(100vh - 280px)" }}>
        <div className="lg:col-span-3 flex flex-col min-h-0 card-static overflow-hidden max-h-[50vh] lg:max-h-none">
          <div className="flex items-center justify-between px-3 py-2 border-b border-[var(--border-subtle)] shrink-0">
            <span className="text-[11px] font-medium text-[var(--text-muted)] uppercase tracking-wider">Activity</span>
            <span className="text-[10px] text-[var(--text-muted)] font-mono">{messages.filter(m => m.type !== "heartbeat" && m.type !== "pong").length}</span>
          </div>
          <div className="flex-1 min-h-0">
            <AgentFeed messages={messages} />
          </div>
        </div>

        <div className="lg:col-span-2 flex flex-col min-h-0 card-static overflow-hidden max-h-[40vh] lg:max-h-none">
          <div className="flex items-center justify-between px-3 py-2 border-b border-[var(--border-subtle)] shrink-0">
            <span className="text-[11px] font-medium text-[var(--text-muted)] uppercase tracking-wider">Findings</span>
            {findings.length > 0 && <span className="text-[10px] text-[var(--text-muted)] font-mono">{findings.length}</span>}
          </div>
          {findings.length === 0 ? (
            <div className="flex-1 flex items-center justify-center text-[12px] text-[var(--text-muted)]">Waiting for findings...</div>
          ) : (
            <div className="flex-1 min-h-0 overflow-y-auto">
              {findings.map((f, i) =>
                f._rewind ? (
                  <div key={i} className="flex items-center gap-2 px-3 py-2.5">
                    <div className="flex-1 h-px bg-[var(--accent)]/30" />
                    <div className="flex items-center gap-1.5 rounded-full border border-[var(--accent)]/30 bg-[var(--accent-dim)] px-2.5 py-0.5">
                      <RotateCcw size={9} className="text-[var(--accent)]" />
                      <span className="text-[9px] font-medium text-[var(--accent)]">Rewound to {f._rewindName}</span>
                    </div>
                    <div className="flex-1 h-px bg-[var(--accent)]/30" />
                  </div>
                ) : (
                  <div key={i} className="flex items-start gap-2 px-3 py-2 border-b border-[var(--border-subtle)] last:border-0">
                    <AgentAvatar agent={f.agent} />
                    <div className="flex-1 min-w-0">
                      <div className="flex items-center gap-1.5">
                        <SeverityBadge level={f.severity} />
                        {f.confidence > 0 && <span className="text-[10px] text-[var(--text-muted)] font-mono">{Math.round(f.confidence * 100)}%</span>}
                      </div>
                      <p className="mt-0.5 text-[11px] text-[var(--text-secondary)] leading-relaxed whitespace-pre-wrap">{prettifySummary(f.summary)}</p>
                    </div>
                  </div>
                )
              )}
            </div>
          )}
          {isComplete && (
            <div className="border-t border-[var(--border-subtle)] p-2 shrink-0">
              <a href={`/cases/${caseId}`} className="btn-primary w-full justify-center py-2 text-[12px]">
                View Full Report <ExternalLink size={11} />
              </a>
            </div>
          )}
        </div>
      </div>

      {/* HITL */}
      {!isComplete && (
        <div className="card-static p-3 space-y-2">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <span className="text-[11px] text-[var(--text-muted)] uppercase tracking-wider font-medium">Human in the Loop</span>
              {!wsReady && (
                <span className="text-[9px] text-red-400 font-mono">disconnected</span>
              )}
            </div>
            <div className="flex items-center gap-1 flex-wrap">
              <button type="button" onClick={() => setShowCheckpoint(!showCheckpoint)}
                className={`btn-ghost px-2 py-1 text-[11px] ${showCheckpoint ? "text-[var(--accent)]" : "text-[var(--text-muted)]"}`}>
                <RotateCcw size={10} /> Checkpoint
              </button>
              {isPaused ? (
                <button type="button" disabled={!wsReady}
                  onClick={() => sendWs({ type: "analyst_resume" })}
                  className="btn-ghost px-2 py-1 text-[11px] text-emerald-500 disabled:opacity-40 disabled:cursor-not-allowed"><Play size={10} /> Resume</button>
              ) : (
                <button type="button" disabled={!wsReady}
                  onClick={() => sendWs({ type: "analyst_pause" })}
                  className="btn-ghost px-2 py-1 text-[11px] text-yellow-500 disabled:opacity-40 disabled:cursor-not-allowed"><Pause size={10} /> Pause</button>
              )}
              <button type="button" disabled={!wsReady}
                onClick={() => { if (confirm("Abort?")) sendWs({ type: "analyst_abort" }); }}
                className="btn-ghost px-2 py-1 text-[11px] text-red-400 disabled:opacity-40 disabled:cursor-not-allowed"><X size={10} /> Abort</button>
            </div>
          </div>

          {isRewinding && (
            <div className="flex items-center gap-2 rounded-md border border-[var(--accent)]/30 bg-[var(--accent-dim)] px-3 py-2 text-[11px] text-[var(--accent)]">
              <RotateCcw size={11} className="animate-spin" /> Rewinding to checkpoint — agents are re-analyzing with your guidance...
            </div>
          )}

          {showCheckpoint && !isRewinding && (
            <div className="space-y-2 border border-[var(--border-default)] rounded-md p-2.5 bg-[var(--bg-base)]">
              <p className="text-[11px] text-[var(--text-muted)]">Re-run from a phase. The selected phase and all subsequent phases will re-run with your guidance.</p>
              <div className="flex flex-wrap gap-1">
                {[
                  { phase: 1, label: "Triage" },
                  { phase: 2, label: "RE" },
                  { phase: 3, label: "Behavioral" },
                  { phase: 4, label: "Intel" },
                  { phase: 5, label: "Detection" },
                  { phase: 6, label: "Remediation" },
                ].map(({ phase, label }) => {
                  const isAvailable = completedPhases.includes(phase - 1);
                  return (
                    <button
                      type="button"
                      key={phase}
                      disabled={!isAvailable}
                      onClick={() => setCheckpointTarget(checkpointTarget === phase ? null : phase)}
                      className={`rounded px-2 py-1 text-[10px] font-medium transition-colors ${
                        checkpointTarget === phase
                          ? "bg-[var(--accent)] text-[var(--bg-base)]"
                          : isAvailable
                            ? "bg-[var(--bg-elevated)] text-[var(--text-secondary)] hover:bg-[var(--bg-card-hover)]"
                            : "bg-[var(--bg-elevated)] text-[var(--text-muted)] opacity-40 cursor-not-allowed"
                      }`}
                    >
                      {label}
                    </button>
                  );
                })}
              </div>
              {checkpointTarget !== null && (
                <div className="space-y-1.5">
                  <p className="text-[10px] text-[var(--text-muted)]">
                    <span className="text-[var(--text-secondary)]">{["","Triage","RE","Behavioral","Intel","Detection","Remediation"][checkpointTarget]}</span> and all following phases will re-run. Provide new guidance:
                  </p>
                  <input
                    type="text"
                    value={checkpointGuidance}
                    onChange={(e) => setCheckpointGuidance(e.target.value)}
                    placeholder="e.g. Focus on registry persistence, ignore network IOCs..."
                    className="input w-full px-2.5 py-1.5 text-[11px]"
                    onKeyDown={(e) => {
                      if (e.key === "Enter" && checkpointGuidance.trim()) {
                        sendWs({ type: "analyst_checkpoint", target_phase: checkpointTarget, guidance: checkpointGuidance.trim() });
                      }
                    }}
                  />
                  <button
                    type="button"
                    onClick={() => sendWs({ type: "analyst_checkpoint", target_phase: checkpointTarget, guidance: checkpointGuidance.trim() })}
                    disabled={!checkpointGuidance.trim() || !wsReady}
                    className="btn-primary w-full justify-center py-1.5 text-[11px] disabled:opacity-40 disabled:cursor-not-allowed"
                  >
                    <RotateCcw size={10} /> Rewind to {["","Triage","RE","Behavioral","Intel","Detection","Remediation"][checkpointTarget]}
                  </button>
                </div>
              )}
            </div>
          )}

          <form onSubmit={(e) => {
            e.preventDefault();
            if (guidanceInput.trim() && sendWs({ type: "analyst_guidance", message: guidanceInput.trim() })) {
              setGuidanceInput("");
            }
          }} className="flex gap-2">
            <input type="text" value={guidanceInput} onChange={(e) => setGuidanceInput(e.target.value)}
              placeholder={wsReady ? "Guide agents..." : "Reconnecting..."}
              disabled={!wsReady}
              className="input flex-1 px-3 py-2 text-[12px] disabled:opacity-50" />
            <button type="submit" disabled={!wsReady} className="btn-primary px-3 py-2 text-[12px] disabled:opacity-40"><Send size={11} /></button>
          </form>
        </div>
      )}
    </div>
  );
}
