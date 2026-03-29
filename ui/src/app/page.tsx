"use client";

import { useEffect, useState } from "react";
import { FileUpload } from "@/components/file-upload";
import { CaseCard } from "@/components/case-card";
import { ArrowRight, Upload, Search, ShieldCheck, FileText } from "lucide-react";


const STEPS = [
  { num: "01", icon: Upload, title: "Upload", desc: "Drop any suspicious file — JS, EXE, DLL, PS1, VBS, PDF, or password-protected archives." },
  { num: "02", icon: Search, title: "Analyze", desc: "Six AI agents tear it apart in parallel inside a sandboxed Docker container." },
  { num: "03", icon: ShieldCheck, title: "Verify", desc: "The Gauntlet: agents cross-verify each other's claims adversarially." },
  { num: "04", icon: FileText, title: "Report", desc: "Evidence-grounded report with MITRE mapping, IOCs, and remediation steps." },
];

export default function Home() {
  const [cases, setCases] = useState<any[]>([]);

  useEffect(() => {
    const apiUrl = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8080/api/v1";
    fetch(`${apiUrl}/cases?per_page=6`)
      .then((r) => r.json())
      .then((d) => setCases(d.cases || []))
      .catch(() => {});
  }, []);

  return (
    <div className="space-y-16">
      {/* Hero */}
      <section className="pt-8 sm:pt-16 pb-4">
        <div className="max-w-lg mx-auto text-center px-2">
          <p className="text-[12px] font-medium tracking-widest uppercase text-[var(--text-muted)] mb-4">
            Autonomous malware analysis
          </p>
          <h1 className="text-[28px] sm:text-[40px] font-semibold tracking-[-0.04em] leading-[1.1]">
            Leave nothing<br />to chance.
          </h1>
          <p className="mt-4 text-[15px] leading-relaxed text-[var(--text-secondary)]">
            Upload a suspicious file. A swarm of AI agents analyzes, deobfuscates,
            and cross-verifies it inside an isolated sandbox.
          </p>
        </div>

        <div className="max-w-lg mx-auto mt-8">
          <FileUpload />
        </div>
      </section>

      {/* How it works */}
      <section>
        <p className="text-[12px] font-medium tracking-widest uppercase text-[var(--text-muted)] mb-6">
          How it works
        </p>
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-px bg-[var(--border-subtle)] rounded-lg overflow-hidden">
          {STEPS.map((step) => (
            <div key={step.num} className="bg-[var(--bg-card)] p-4 sm:p-5">
              <div className="flex items-center gap-2 mb-2">
                <step.icon size={14} className="text-[var(--accent)]" />
                <span className="text-[11px] font-mono text-[var(--text-muted)]">{step.num}</span>
              </div>
              <h3 className="text-[14px] font-medium mb-1.5">{step.title}</h3>
              <p className="text-[12px] sm:text-[13px] text-[var(--text-muted)] leading-relaxed">{step.desc}</p>
            </div>
          ))}
        </div>
      </section>

      {/* Recent Cases */}
      {cases.length > 0 && (
        <section>
          <div className="flex items-center justify-between mb-4">
            <p className="text-[14px] font-medium">Recent cases</p>
            <a href="/cases"
              className="flex items-center gap-1 text-[13px] text-[var(--text-muted)] hover:text-[var(--text-secondary)] transition-colors">
              View all <ArrowRight size={12} />
            </a>
          </div>
          <div className="grid gap-px bg-[var(--border-subtle)] rounded-lg overflow-hidden sm:grid-cols-2 lg:grid-cols-3">
            {cases.map((c: any) => (
              <CaseCard key={c._id} case_data={c} />
            ))}
          </div>
        </section>
      )}
    </div>
  );
}
