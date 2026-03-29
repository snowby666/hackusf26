"use client";

import { useState } from "react";
import { Menu, X, ExternalLink } from "lucide-react";

interface MobileNavProps {
  links: { href: string; label: string }[];
}

export function MobileNav({ links }: MobileNavProps) {
  const [open, setOpen] = useState(false);

  return (
    <>
      <button
        type="button"
        onClick={() => setOpen(!open)}
        className="flex items-center justify-center h-8 w-8 rounded-md border border-[var(--border-subtle)] text-[var(--text-secondary)] hover:text-[var(--text-primary)] transition-colors"
      >
        {open ? <X size={16} /> : <Menu size={16} />}
      </button>

      {open && (
        <div className="absolute top-12 left-0 right-0 z-50 border-b border-[var(--border-subtle)] bg-[var(--bg-base)] p-4 space-y-1 animate-slide-in">
          {links.map(({ href, label }) => (
            <a
              key={href}
              href={href}
              onClick={() => setOpen(false)}
              className="block rounded-md px-3 py-2.5 text-[14px] text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-elevated)] transition-colors"
            >
              {label}
            </a>
          ))}
          <div className="pt-1 border-t border-[var(--border-subtle)] mt-1">
            <a href={(process.env.NEXT_PUBLIC_API_URL || "http://localhost:8080/api/v1").replace("/api/v1", "/docs")} target="_blank" rel="noopener noreferrer"
              onClick={() => setOpen(false)}
              className="flex items-center gap-1 rounded-md px-3 py-2.5 text-[13px] text-[var(--text-muted)] hover:text-[var(--text-secondary)] transition-colors">
              API Docs <ExternalLink size={10} />
            </a>
          </div>
        </div>
      )}
    </>
  );
}
