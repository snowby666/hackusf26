"use client";

import { CheckCircle2, Loader2, XCircle } from "lucide-react";

const PHASES = [
  { name: "Triage", group: 1 },
  { name: "RE", group: 2 },
  { name: "Behavioral", group: 2 },
  { name: "Intel", group: 2 },
  { name: "Gauntlet", group: 3 },
  { name: "Detection", group: 4 },
  { name: "Remediation", group: 4 },
  { name: "Synthesis", group: 5 },
];

const GROUP_LABELS: Record<number, string> = {
  1: "Triage",
  2: "RE + Behavioral + Intel",
  3: "Adversarial Verification",
  4: "Detection + Remediation",
  5: "Synthesis",
};

interface PhaseProgressProps {
  currentPhase: number;
  completedPhases: number[];
  isFailed?: boolean;
}

export function PhaseProgress({ currentPhase, completedPhases, isFailed }: PhaseProgressProps) {
  const allComplete = completedPhases.length >= PHASES.length;
  const stopped = isFailed || allComplete;
  const safePhase = Math.min(currentPhase, PHASES.length - 1);
  const currentGroup = stopped ? 0 : PHASES[safePhase]?.group ?? 0;
  const completedCount = completedPhases.length;
  const pct = allComplete ? 100 : Math.round(((completedCount + 0.5) / PHASES.length) * 100);

  const statusLabel = allComplete
    ? "Analysis Complete"
    : isFailed
    ? "Analysis Stopped"
    : GROUP_LABELS[currentGroup] || `Phase ${safePhase + 1}/${PHASES.length}`;

  return (
    <div className="card-static p-4 space-y-3">
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-2">
          {allComplete
            ? <CheckCircle2 size={14} className="text-emerald-500" />
            : isFailed
            ? <XCircle size={14} className="text-red-500 dark:text-red-400" />
            : <Loader2 size={14} className="animate-spin text-[var(--accent)]" />
          }
          <span className="text-[13px] font-medium">{statusLabel}</span>
        </div>
        <span className="font-mono text-[12px] text-[var(--text-muted)]">{pct}%</span>
      </div>

      <div className="h-1 w-full overflow-hidden rounded-full bg-[var(--bg-elevated)]">
        <div
          className={`h-full rounded-full transition-all duration-700 ease-out ${isFailed ? "bg-red-500 dark:bg-red-400" : "bg-[var(--accent)]"}`}
          style={{ width: `${pct}%` }}
        />
      </div>

      <div className="flex gap-1">
        {PHASES.map((p, i) => {
          const isCompleted = completedPhases.includes(i);
          const isActive = !stopped && p.group === currentGroup && !isCompleted;
          return (
            <div key={p.name} className="flex flex-1 flex-col items-center gap-1">
              <div className={`h-0.5 w-full rounded-full transition-all duration-500 ${
                isCompleted ? "bg-[var(--accent)]" : isActive ? "bg-[var(--accent)]/30 animate-pulse" : "bg-[var(--bg-elevated)]"
              }`} />
              <span className={`text-[9px] font-medium ${
                isCompleted ? "text-[var(--accent)]" : isActive ? "text-[var(--text-secondary)]" : "text-[var(--text-muted)]"
              }`}>
                {p.name}
              </span>
            </div>
          );
        })}
      </div>
    </div>
  );
}
