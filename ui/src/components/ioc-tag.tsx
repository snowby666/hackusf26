"use client";

import { useState } from "react";
import { Copy, Check } from "lucide-react";

const TYPE_STYLES: Record<string, string> = {
  file_path: "border-orange-200 text-orange-700 bg-orange-50 dark:border-orange-900/30 dark:text-orange-300 dark:bg-orange-950/15",
  registry_key: "border-purple-200 text-purple-700 bg-purple-50 dark:border-purple-900/30 dark:text-purple-300 dark:bg-purple-950/15",
  hash: "border-blue-200 text-blue-700 bg-blue-50 dark:border-blue-900/30 dark:text-blue-300 dark:bg-blue-950/15",
  domain: "border-red-200 text-red-700 bg-red-50 dark:border-red-900/30 dark:text-red-300 dark:bg-red-950/15",
  ip: "border-amber-200 text-amber-700 bg-amber-50 dark:border-yellow-900/30 dark:text-yellow-300 dark:bg-yellow-950/15",
  url: "border-pink-200 text-pink-700 bg-pink-50 dark:border-pink-900/30 dark:text-pink-300 dark:bg-pink-950/15",
};

export function IOCTag({ type, value }: { type: string; value: string }) {
  const [copied, setCopied] = useState(false);
  const style = TYPE_STYLES[type] || "border-zinc-200 text-zinc-600 bg-zinc-50 dark:border-zinc-800/30 dark:text-zinc-300 dark:bg-zinc-900/15";

  const copy = () => {
    navigator.clipboard.writeText(value);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };

  return (
    <button onClick={copy}
      className={`group inline-flex items-center gap-1.5 rounded border px-2 py-0.5 font-mono text-[11px] transition-colors cursor-pointer ${style}`}>
      <span className="truncate max-w-[260px]">{value}</span>
      {copied
        ? <Check size={10} className="shrink-0 text-emerald-400" />
        : <Copy size={10} className="shrink-0 opacity-0 group-hover:opacity-50 transition-opacity" />
      }
    </button>
  );
}
