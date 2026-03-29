"use client";

const SEVERITY_CLASSES: Record<string, string> = {
  CRITICAL: "bg-red-100 text-red-700 dark:bg-red-500/10 dark:text-red-400",
  HIGH: "bg-orange-100 text-orange-700 dark:bg-orange-500/10 dark:text-orange-400",
  MEDIUM: "bg-amber-100 text-amber-700 dark:bg-yellow-500/10 dark:text-yellow-400",
  LOW: "bg-emerald-100 text-emerald-700 dark:bg-emerald-500/10 dark:text-emerald-400",
  CLEAN: "bg-zinc-100 text-zinc-600 dark:bg-zinc-500/10 dark:text-zinc-400",
};

export function SeverityBadge({ level }: { level: string }) {
  const classes = SEVERITY_CLASSES[level] || SEVERITY_CLASSES.CLEAN;
  return (
    <span className={`inline-flex items-center rounded px-1.5 py-0.5 text-[10px] font-medium tracking-wide uppercase ${classes}`}>
      {level}
    </span>
  );
}
