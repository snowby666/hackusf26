"use client";

import { useEffect, useRef } from "react";
import { RotateCcw } from "lucide-react";
import { AgentAvatar } from "./agent-avatar";
import { AGENT_LABELS } from "@/lib/utils";

interface FeedMessage {
  type: string;
  agent?: string;
  content?: string;
  payload?: Record<string, unknown>;
  phase?: string;
  phase_number?: number;
  message?: string;
  target_phase?: number;
  target_name?: string;
  guidance?: string;
  rewind_count?: number;
}

function isEmptyPayload(p: Record<string, any>): boolean {
  return !p || Object.keys(p).length === 0;
}

function humanizePayload(p: Record<string, any>): string | null {
  const parts: string[] = [];
  for (const [k, v] of Object.entries(p)) {
    if (k === "action" || k.startsWith("_") || v === null || v === undefined) continue;
    const val = typeof v === "object" ? JSON.stringify(v) : String(v);
    if (val && val !== "{}" && val !== "[]") {
      parts.push(`${k.replace(/_/g, " ")}: ${val.slice(0, 120)}`);
    }
  }
  return parts.length > 0 ? parts.join(" · ") : null;
}

function formatBody(msg: FeedMessage): string | null {
  const p = (msg.payload || {}) as Record<string, any>;
  const action = p.action as string | undefined;
  switch (msg.type) {
    case "phase_start": return `Starting phase: ${msg.phase || ""}`;
    case "phase_complete": return `Phase complete: ${msg.phase || ""}`;
    case "status": return `Status: ${(msg as any).status || "unknown"}`;
    case "case_complete": return "Analysis complete";
    case "error": return msg.message || "An error occurred";
    case "checkpoint_rewind": return "__checkpoint__";
    case "finding": return p.title || p.summary || msg.content || "Finding reported";
    case "agent_message":
      if (action === "tool_call") return `[tool] ${p.tool || "?"} (${p.iteration}/${p.max_iterations})`;
      if (action === "tool_result") return `[result] ${p.tool} exit=${p.exit_code ?? "?"} (${p.runtime_ms}ms)\n${(p.preview as string || "").slice(0, 160)}`;
      if (action === "peer_review") return `[review] ${p.reviews_count} reviews, ${p.disagreements} disagreements`;
      if (msg.content) {
        const c = msg.content;
        if ((c.startsWith("{") || c.startsWith("{'")) && c.includes("'action'")) {
          try {
            const obj = JSON.parse(c.replace(/'/g, '"').replace(/\bTrue\b/g, "true").replace(/\bFalse\b/g, "false").replace(/\bNone\b/g, "null"));
            if (obj.action === "peer_review") return `[review] ${obj.reviews_count ?? 0} reviews, ${obj.disagreements ?? 0} disagreements`;
            if (obj.action === "tool_call") return `[tool] ${obj.tool || "?"} (${obj.iteration}/${obj.max_iterations})`;
            if (obj.action === "tool_result") return `[result] ${obj.tool} exit=${obj.exit_code ?? "?"}`;
          } catch {}
        }
        return c;
      }
      if (p.summary) return p.summary as string;
      if (isEmptyPayload(p)) return null;
      return humanizePayload(p);
    default:
      if (msg.content) return msg.content;
      if (isEmptyPayload(p)) return null;
      return humanizePayload(msg.payload as Record<string, any> || {});
  }
}

function getAccent(msg: FeedMessage): string {
  const action = (msg.payload as Record<string, any>)?.action;
  if (action === "tool_call") return "border-l-yellow-600/40";
  if (action === "tool_result") return "border-l-cyan-600/40";
  if (msg.type === "finding") return "border-l-orange-600/40";
  if (msg.type === "error") return "border-l-red-600/40";
  if (msg.type === "phase_complete" || msg.type === "case_complete") return "border-l-emerald-600/40";
  if (msg.type === "checkpoint_rewind") return "";
  return "border-l-transparent";
}

export function AgentFeed({ messages }: { messages: FeedMessage[] }) {
  const feedRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (feedRef.current) feedRef.current.scrollTop = feedRef.current.scrollHeight;
  }, [messages]);

  const filtered = messages
    .filter((m) => m.type !== "heartbeat" && m.type !== "pong")
    .filter((m) => formatBody(m) !== null);

  return (
    <div ref={feedRef} className="flex flex-col gap-px overflow-y-auto h-full">
      {filtered.length === 0 && (
        <div className="flex items-center justify-center py-16 text-[var(--text-muted)] text-[12px]">
          Waiting for agent activity...
        </div>
      )}
      {filtered.map((msg, i) => {
        if (msg.type === "checkpoint_rewind") {
          const phaseName = msg.target_name || `Phase ${msg.target_phase}`;
          return (
            <div key={i} className="animate-slide-in flex items-center gap-2 px-3 py-2.5 my-1">
              <div className="flex-1 h-px bg-[var(--accent)]/30" />
              <div className="flex items-center gap-1.5 rounded-full border border-[var(--accent)]/30 bg-[var(--accent-dim)] px-3 py-1">
                <RotateCcw size={10} className="text-[var(--accent)]" />
                <span className="text-[10px] font-medium text-[var(--accent)]">
                  Rewound to {phaseName}
                </span>
              </div>
              <div className="flex-1 h-px bg-[var(--accent)]/30" />
            </div>
          );
        }
        return (
          <div key={i} className={`animate-slide-in flex items-start gap-2 border-l-2 bg-[var(--bg-card)] px-3 py-2 ${getAccent(msg)}`}>
            {msg.agent && <AgentAvatar agent={msg.agent} />}
            <div className="min-w-0 flex-1">
              <span className="text-[11px] font-medium text-[var(--text-secondary)]">
                {msg.agent ? (AGENT_LABELS[msg.agent] || msg.agent) : "System"}
              </span>
              <p className="text-[11px] text-[var(--text-muted)] whitespace-pre-wrap break-words leading-relaxed mt-0.5">
                {formatBody(msg)}
              </p>
            </div>
          </div>
        );
      })}
    </div>
  );
}
