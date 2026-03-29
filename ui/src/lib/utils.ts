import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export const API_URL = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8080/api/v1";
export const WS_URL = process.env.NEXT_PUBLIC_WS_URL || "ws://localhost:8080/api/v1";

export const SEVERITY_STYLES: Record<string, string> = {
  CRITICAL: "bg-red-50 text-red-700 border-red-200 dark:bg-red-950 dark:text-red-400 dark:border-red-900",
  HIGH: "bg-orange-50 text-orange-700 border-orange-200 dark:bg-orange-950 dark:text-orange-400 dark:border-orange-900",
  MEDIUM: "bg-amber-50 text-amber-700 border-amber-200 dark:bg-yellow-950 dark:text-yellow-400 dark:border-yellow-900",
  LOW: "bg-emerald-50 text-emerald-700 border-emerald-200 dark:bg-green-950 dark:text-green-400 dark:border-green-900",
  CLEAN: "bg-zinc-100 text-zinc-600 border-zinc-200 dark:bg-zinc-800 dark:text-zinc-400 dark:border-zinc-700",
};

export const AGENT_COLORS: Record<string, string> = {
  director: "bg-violet-500",
  triage: "bg-cyan-500",
  re: "bg-orange-500",
  behavioral: "bg-purple-500",
  intel: "bg-blue-500",
  detection: "bg-green-500",
  remediation: "bg-red-500",
};

export const AGENT_LABELS: Record<string, string> = {
  director: "Hive Director",
  triage: "Triage Agent",
  re: "Reverse Engineer",
  behavioral: "Behavioral Analyst",
  intel: "Threat Intel",
  detection: "Detection Engineer",
  remediation: "Remediation Strategist",
};

export function formatDuration(seconds: number): string {
  if (seconds < 60) return `${seconds}s`;
  const m = Math.floor(seconds / 60);
  const s = seconds % 60;
  return `${m}m ${s}s`;
}

export function timeAgo(dateStr: string): string {
  const diff = Date.now() - new Date(dateStr).getTime();
  const minutes = Math.floor(diff / 60000);
  if (minutes < 1) return "just now";
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  return `${Math.floor(hours / 24)}d ago`;
}
