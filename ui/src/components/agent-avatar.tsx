"use client";

const AGENT_CONFIG: Record<string, { bg: string; short: string; name: string }> = {
  director: { bg: "bg-violet-500/15 text-violet-400", short: "D", name: "Hive Director" },
  triage: { bg: "bg-cyan-500/15 text-cyan-400", short: "T", name: "Triage Agent" },
  re: { bg: "bg-orange-500/15 text-orange-400", short: "RE", name: "Reverse Engineer" },
  behavioral: { bg: "bg-purple-500/15 text-purple-400", short: "BA", name: "Behavioral Analyst" },
  intel: { bg: "bg-blue-500/15 text-blue-400", short: "TI", name: "Threat Intel" },
  detection: { bg: "bg-emerald-500/15 text-emerald-400", short: "DE", name: "Detection Engineer" },
  remediation: { bg: "bg-red-500/15 text-red-400", short: "R", name: "Remediation" },
  system: { bg: "bg-zinc-500/15 text-zinc-400", short: "S", name: "System" },
};

export function AgentAvatar({ agent, size = "sm" }: { agent: string; size?: "sm" | "md" }) {
  const config = AGENT_CONFIG[agent] || { bg: "bg-zinc-500/15 text-zinc-400", short: agent.charAt(0).toUpperCase(), name: agent };
  const s = size === "md" ? "h-7 w-7 text-[10px]" : "h-5 w-5 text-[9px]";
  return (
    <div className={`${config.bg} ${s} inline-flex items-center justify-center rounded font-mono font-medium shrink-0`} title={config.name}>
      {config.short}
    </div>
  );
}
