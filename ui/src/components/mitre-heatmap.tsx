"use client";

const TACTICS = [
  "Reconnaissance", "Resource Development", "Initial Access", "Execution",
  "Persistence", "Privilege Escalation", "Defense Evasion", "Credential Access",
  "Discovery", "Lateral Movement", "Collection", "Command and Control",
  "Exfiltration", "Impact",
];

interface MitreTechnique { id: string; name: string; tactic: string; confidence: number }

export function MitreHeatmap({ techniques }: { techniques: MitreTechnique[] }) {
  const tacticMap = new Map<string, MitreTechnique[]>();
  for (const t of techniques) {
    const list = tacticMap.get(t.tactic) || [];
    list.push(t);
    tacticMap.set(t.tactic, list);
  }

  return (
    <div className="overflow-x-auto rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-card)] p-2">
      <div className="grid grid-cols-7 gap-1 min-w-[800px]">
        {TACTICS.map((tactic) => {
          const techs = tacticMap.get(tactic) || [];
          const hasHit = techs.length > 0;
          return (
            <div key={tactic} className="flex flex-col gap-0.5">
              <div className={`rounded px-2 py-1.5 text-center text-[9px] font-medium uppercase tracking-wider ${
                hasHit ? "bg-red-100 text-red-700 dark:bg-red-500/10 dark:text-red-400" : "bg-[var(--bg-elevated)] text-[var(--text-muted)]"
              }`}>
                {tactic}
              </div>
              {techs.map((t) => (
                <div key={t.id}
                  className="rounded bg-red-50 text-red-700 dark:bg-red-950/20 dark:text-red-300 px-2 py-1 text-[10px] cursor-default"
                  title={`${t.id}: ${t.name} (${Math.round(t.confidence * 100)}%)`}>
                  <div className="flex items-center justify-between">
                    <span className="font-mono font-medium">{t.id}</span>
                    <span className="text-[8px] text-red-500/50 dark:text-red-400/50">{Math.round(t.confidence * 100)}%</span>
                  </div>
                  <p className="text-[9px] text-red-500/50 dark:text-red-400/50 truncate">{t.name}</p>
                </div>
              ))}
            </div>
          );
        })}
      </div>
    </div>
  );
}
