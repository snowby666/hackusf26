"use client";

import Link from "next/link";
import { SeverityBadge } from "./severity-badge";
import { Clock } from "lucide-react";
import { timeAgo } from "@/lib/utils";

interface CaseData {
  _id: string;
  file?: { original_name?: string };
  verdict?: { severity?: string; family?: string; risk_score?: number };
  status?: string;
  created_at?: string;
  duration_seconds?: number;
}

const STATUS_MAP: Record<string, { label: string; color: string }> = {
  running: { label: "Analyzing", color: "text-[var(--accent)]" },
  queued: { label: "Queued", color: "text-[var(--text-muted)]" },
  complete: { label: "Complete", color: "text-emerald-600 dark:text-emerald-500" },
  failed: { label: "Failed", color: "text-red-600 dark:text-red-400" },
};

export function CaseCard({ case_data }: { case_data: CaseData }) {
  const fileName = case_data.file?.original_name || "Unknown file";
  const severity = case_data.verdict?.severity || "MEDIUM";
  const family = case_data.verdict?.family || "";
  const status = case_data.status || "queued";
  const isLive = status === "running" || status === "queued";
  const statusInfo = STATUS_MAP[status] || STATUS_MAP.queued;

  return (
    <Link href={isLive ? `/cases/${case_data._id}/live` : `/cases/${case_data._id}`}
      className="flex flex-col justify-between bg-[var(--bg-card)] p-4 hover:bg-[var(--bg-card-hover)] transition-colors min-h-[100px]">
      <div>
        <div className="flex items-start justify-between gap-2 mb-1.5">
          <p className="font-mono text-[13px] truncate">{fileName}</p>
          <SeverityBadge level={severity} />
        </div>
        <p className="text-[11px] text-[var(--text-muted)] font-mono h-4 truncate">{family || "\u00A0"}</p>
      </div>
      <div className="flex items-center gap-3 text-[11px] text-[var(--text-muted)] mt-2">
        <span className={statusInfo.color}>{statusInfo.label}</span>
        {case_data.duration_seconds != null && status === "complete" && (
          <span>{Math.floor(case_data.duration_seconds / 60)}m {case_data.duration_seconds % 60}s</span>
        )}
        {case_data.created_at && <span className="ml-auto">{timeAgo(case_data.created_at)}</span>}
      </div>
    </Link>
  );
}
