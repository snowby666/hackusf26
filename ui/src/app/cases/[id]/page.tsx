"use client";

import { useEffect, useState } from "react";
import { useParams } from "next/navigation";
import { SeverityBadge } from "@/components/severity-badge";
import { IOCTag } from "@/components/ioc-tag";
import { MitreHeatmap } from "@/components/mitre-heatmap";
import { AgentAvatar } from "@/components/agent-avatar";
import {
  ArrowLeft, Download, Shield, AlertTriangle, CheckCircle2, XCircle,
  Clock, Activity, Globe, Hash, Wifi, Search, ChevronDown, ChevronRight
} from "lucide-react";

function renderText(raw: any): string {
  if (!raw) return "";
  if (typeof raw !== "string") {
    if (typeof raw === "object") {
      return raw.claim || raw.summary || raw.title || raw.description || raw.msg || "";
    }
    return String(raw);
  }
  const trimmed = raw.trim();
  if (!trimmed.startsWith("{") && !trimmed.startsWith("[")) return raw;
  try {
    const parsed = JSON.parse(trimmed);
    if (typeof parsed === "string") return parsed;
    if (typeof parsed === "object" && parsed !== null) {
      return parsed.claim || parsed.summary || parsed.title || parsed.description || raw;
    }
    return raw;
  } catch { return raw; }
}

export default function CaseReportPage() {
  const params = useParams();
  const caseId = params.id as string;
  const [caseData, setCaseData] = useState<Record<string, any> | null>(null);
  const [activeTab, setActiveTab] = useState("summary");

  useEffect(() => {
    const apiUrl = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8080/api/v1";
    fetch(`${apiUrl}/cases/${caseId}`).then((r) => r.json()).then(setCaseData).catch(() => {});
  }, [caseId]);

  if (!caseData) {
    return (
      <div className="flex items-center justify-center py-32">
        <div className="h-8 w-8 animate-spin rounded-full border-2 border-[var(--border-subtle)] border-t-[var(--accent)]" />
      </div>
    );
  }

  const v = caseData.verdict || {};
  const tabs = [
    { id: "summary", label: "Summary" },
    { id: "technical", label: "Technical" },
    { id: "intel", label: "Threat Intel" },
    { id: "iocs", label: "IOCs" },
    { id: "rules", label: "Rules" },
    { id: "remediation", label: "Remediation" },
    { id: "verification", label: "Verification" },
    { id: "timeline", label: "Timeline" },
  ];

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3">
        <div className="flex items-start gap-3">
          <a href="/cases" className="btn-ghost mt-0.5 h-7 w-7 justify-center p-0 rounded-md shrink-0"><ArrowLeft size={13} /></a>
          <div className="min-w-0">
            <div className="flex items-center gap-2 flex-wrap">
              <h1 className="font-mono text-[13px] sm:text-[14px] font-medium truncate">{caseData.file?.original_name || caseId}</h1>
              <SeverityBadge level={v.severity || "MEDIUM"} />
            </div>
            <div className="mt-1 flex items-center gap-3 text-[11px] text-[var(--text-muted)]">
              {v.family && <span className="text-[var(--text-secondary)]">{v.family}</span>}
              {caseData.duration_seconds != null && (
                <span>{Math.floor(caseData.duration_seconds / 60)}m {caseData.duration_seconds % 60}s</span>
              )}
              {caseData.agent_log && <span>{caseData.agent_log.length} events</span>}
            </div>
          </div>
        </div>
        <div className="flex gap-1">
          {["STIX", "IOCs", "YARA", "Sigma", "MITRE"].map((label) => (
            <button key={label}
              onClick={() => {
                const apiUrl = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8080/api/v1";
                window.open(`${apiUrl}/cases/${caseId}/export/${label.toLowerCase().replace(" ", "_")}`, "_blank");
              }}
              className="btn-ghost px-2 py-1 text-[10px]">
              <Download size={9} /> {label}
            </button>
          ))}
        </div>
      </div>

      {/* Tabs */}
      <div className="tab-bar overflow-x-auto">
        {tabs.map((tab) => (
          <button key={tab.id} onClick={() => setActiveTab(tab.id)}
            className={`tab-item ${activeTab === tab.id ? "tab-item-active" : ""}`}>
            {tab.label}
          </button>
        ))}
      </div>

      {/* ═══ Summary ═══ */}
      {activeTab === "summary" && (
        <div className="space-y-5">
          {v.severity === "CRITICAL" && (
            <div className="flex items-start gap-3 rounded-md border border-red-200 bg-red-50 dark:border-red-900/40 dark:bg-red-950/20 p-4">
              <AlertTriangle size={16} className="mt-0.5 text-red-600 dark:text-red-400 shrink-0" />
              <div>
                <p className="text-[13px] font-medium text-red-700 dark:text-red-400">Critical Threat — Immediate Action Required</p>
                <p className="mt-1 text-[12px] text-red-600/70 dark:text-red-300/60 leading-relaxed">
                  {v.family || "Malicious"} {v.category || "sample"} detected with risk score {v.risk_score || "high"}/100.
                </p>
              </div>
            </div>
          )}

          {(v.executive_summary || caseData.executive_summary) && (
            <div className="card-static p-4">
              <h3 className="mb-2 text-[11px] font-medium uppercase tracking-wider text-[var(--text-muted)]">Executive Summary</h3>
              <p className="text-[13px] leading-[1.7] text-[var(--text-secondary)]">{v.executive_summary || caseData.executive_summary}</p>
            </div>
          )}

          {caseData.infection_chain && caseData.infection_chain.length > 0 && (
            <div>
              <h3 className="mb-3 text-[11px] font-medium uppercase tracking-wider text-[var(--text-muted)]">Infection Chain</h3>
              <div className="space-y-0">
                {caseData.infection_chain.map((step: any, i: number) => {
                  const stepType = typeof step === "string" ? "step" : (step.type || "step");
                  const stepDetail = typeof step === "string" ? step : (step.detail || step.description || JSON.stringify(step));
                  return (
                    <div key={i} className="flex gap-3">
                      <div className="flex flex-col items-center">
                        <div className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-[var(--bg-elevated)] text-[10px] font-mono font-medium text-[var(--text-muted)]">{i + 1}</div>
                        {i < caseData.infection_chain.length - 1 && <div className="w-px flex-1 bg-[var(--border-subtle)]" />}
                      </div>
                      <div className="card-static mb-1.5 flex-1 p-3">
                        <span className="text-[10px] font-medium uppercase tracking-wider text-[var(--accent)]">{stepType}</span>
                        <p className="mt-0.5 text-[12px] leading-relaxed text-[var(--text-secondary)]">{stepDetail}</p>
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          )}

          {caseData.mitre_techniques && caseData.mitre_techniques.length > 0 && (
            <div>
              <h3 className="mb-4 text-[11px] font-semibold uppercase tracking-[0.15em] text-[var(--text-muted)]">MITRE ATT&amp;CK Coverage</h3>
              <MitreHeatmap techniques={caseData.mitre_techniques.map((t: any) => ({
                id: t.id || t.technique_id || "",
                name: t.name || t.technique_name || "",
                tactic: t.tactic || "Execution",
                confidence: typeof t.confidence === "number" ? t.confidence : 0.8,
              }))} />
            </div>
          )}
        </div>
      )}

      {/* ═══ Threat Intel ═══ */}
      {activeTab === "intel" && (
        <ThreatIntelPanel intel={caseData.intel_results || {}} />
      )}

      {/* ═══ IOCs ═══ */}
      {activeTab === "iocs" && (
        <div className="space-y-5">
          {(() => {
            const iocs = caseData.iocs || {};
            const hasAny = Object.values(iocs).some((v: any) =>
              Array.isArray(v) && v.filter((x: any) => x && !String(x).toLowerCase().startsWith("pending")).length > 0
            );
            if (!hasAny) return (
              <div className="card-static flex flex-col items-center justify-center py-16 text-xs text-[var(--text-muted)]">
                <Search size={20} className="mb-3" />
                No IOCs extracted for this case.
              </div>
            );
            return Object.entries(iocs).map(([type, values]) => {
              if (!Array.isArray(values)) return null;
              const filtered = values
                .map((v: any) => typeof v === "string" ? v : JSON.stringify(v))
                .filter((v: string) => v && !v.toLowerCase().startsWith("pending") && v !== "[]" && v !== "{}");
              if (filtered.length === 0) return null;
              return (
                <div key={type}>
                  <h3 className="mb-3 flex items-center gap-2 text-[11px] font-semibold uppercase tracking-[0.15em] text-[var(--text-muted)]">
                    {type.replace(/_/g, " ")}
                    <span className="rounded-full bg-[var(--bg-elevated)] px-2 py-0.5 text-[9px] tabular-nums">{filtered.length}</span>
                  </h3>
                  <div className="flex flex-wrap gap-1.5">
                    {filtered.map((v: string, i: number) => <IOCTag key={i} type={type} value={v} />)}
                  </div>
                </div>
              );
            });
          })()}
        </div>
      )}

      {/* ═══ Rules ═══ */}
      {activeTab === "rules" && (
        <div className="space-y-5">
          {Object.entries(caseData.generated_rules || {}).map(([type, rule]) => {
            if (!rule) return null;
            return (
              <div key={type}>
                <h3 className="mb-3 text-[11px] font-semibold uppercase tracking-[0.15em] text-[var(--text-muted)]">{type}</h3>
                <pre className="overflow-x-auto rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-base)] p-5 font-mono text-[11px] leading-relaxed text-[var(--text-secondary)]">
                  {String(rule)}
                </pre>
              </div>
            );
          })}
        </div>
      )}

      {/* ═══ Remediation ═══ */}
      {activeTab === "remediation" && (
        <div className="space-y-6">
          {[
            { key: "immediate", label: "Immediate Containment", iconCls: "text-red-400", borderCls: "border-l-red-500/30", bgCls: "bg-red-500/5", icon: AlertTriangle },
            { key: "eradication", label: "Eradication", iconCls: "text-orange-400", borderCls: "border-l-orange-500/30", bgCls: "bg-orange-500/5", icon: XCircle },
            { key: "recovery", label: "Recovery", iconCls: "text-yellow-400", borderCls: "border-l-yellow-500/30", bgCls: "bg-yellow-500/5", icon: Activity },
            { key: "hardening", label: "Hardening", iconCls: "text-green-400", borderCls: "border-l-green-500/30", bgCls: "bg-green-500/5", icon: Shield },
          ].map(({ key, label, iconCls, borderCls, bgCls, icon: Icon }) => {
            const items = caseData.remediation?.[key];
            if (!items || !Array.isArray(items) || items.length === 0) return null;
            return (
              <div key={key}>
                <div className="flex items-center gap-2 mb-3">
                  <div className={`flex h-6 w-6 items-center justify-center rounded-md ${bgCls}`}>
                    <Icon size={13} className={iconCls} />
                  </div>
                  <h3 className="text-xs font-semibold">{label}</h3>
                  <span className="text-[10px] text-[var(--text-muted)] tabular-nums">{items.length} action{items.length > 1 ? "s" : ""}</span>
                </div>
                <div className="space-y-1.5">
                  {items.map((item: any, i: number) => (
                    <div key={i} className={`card-static border-l-2 ${borderCls} p-4 text-xs leading-relaxed text-[var(--text-secondary)]`}>
                      {typeof item === "string" ? item : (item.detail || item.action || item.description || renderText(item))}
                    </div>
                  ))}
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* ═══ Verification ═══ */}
      {activeTab === "verification" && (
        <div className="space-y-5">
          {(() => {
            const re = caseData.phase_results?.re || {};
            const gauntlet = caseData.phase_results?.gauntlet || {};
            const verified = re._gauntlet_verified || [];
            const rejected = re._gauntlet_rejected || [];
            const verifiedCount = gauntlet.verified_count ?? verified.length;
            const rejectedCount = gauntlet.rejected_count ?? rejected.length;
            if (verified.length === 0 && rejected.length === 0 && !gauntlet.verified_count) {
              return (
                <div className="card-static flex flex-col items-center justify-center py-16 text-xs text-[var(--text-muted)]">
                  <Shield size={20} className="mb-3" />
                  Gauntlet verification data not available.
                </div>
              );
            }
            return (
              <>
                <div className="grid grid-cols-2 gap-3">
                  <div className="card-static flex items-center gap-3 p-4">
                    <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-green-500/8">
                      <CheckCircle2 size={18} className="text-green-400" />
                    </div>
                    <div>
                      <p className="text-xl font-bold tabular-nums">{verifiedCount}</p>
                      <p className="text-[11px] text-[var(--text-muted)]">Verified Claims</p>
                    </div>
                  </div>
                  <div className="card-static flex items-center gap-3 p-4">
                    <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-red-500/8">
                      <XCircle size={18} className="text-red-400" />
                    </div>
                    <div>
                      <p className="text-xl font-bold tabular-nums">{rejectedCount}</p>
                      <p className="text-[11px] text-[var(--text-muted)]">Rejected Claims</p>
                    </div>
                  </div>
                </div>

                {rejected.length > 0 && (
                  <div>
                    <h3 className="mb-3 text-[11px] font-semibold uppercase tracking-[0.15em] text-red-600 dark:text-red-400">Rejected Claims</h3>
                    <div className="space-y-1.5">
                      {rejected.map((r: any, i: number) => (
                        <div key={i} className="card-static border-l-2 border-l-red-400/40 dark:border-l-red-500/40 p-4">
                          <div className="flex items-center justify-between mb-1.5">
                            <span className="text-[10px] font-bold text-red-600 dark:text-red-400 uppercase">{r.agent}</span>
                            <span className="rounded-md bg-red-100 border border-red-200 text-red-700 dark:bg-red-950/50 dark:border-red-900/30 dark:text-red-400 px-2 py-0.5 text-[9px] font-bold">REJECTED</span>
                          </div>
                          <p className="text-xs text-[var(--text-secondary)] leading-relaxed">{renderText(r.claim)}</p>
                          <p className="mt-1.5 text-[10px] text-red-500/60 dark:text-red-300/50">Reason: {renderText(r.reason) || r.rejection_reasons?.[0] || "Insufficient evidence"}</p>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
                {verified.length > 0 && (
                  <div>
                    <h3 className="mb-3 text-[11px] font-semibold uppercase tracking-[0.15em] text-green-400">Verified Claims</h3>
                    <div className="space-y-1.5">
                      {verified.slice(0, 20).map((c: any, i: number) => (
                        <div key={i} className="card-static border-l-2 border-l-green-500/30 p-4">
                          <div className="flex items-center justify-between mb-1.5">
                            <span className="text-[10px] font-bold text-green-400 uppercase">{c.agent}</span>
                            <span className="text-[10px] font-mono tabular-nums text-green-500">
                              {typeof c.adjusted_confidence === "number" ? `${Math.round(c.adjusted_confidence * 100)}%` : `${Math.round((c.confidence || 0.7) * 100)}%`}
                            </span>
                          </div>
                          <p className="text-xs text-[var(--text-secondary)] leading-relaxed">{renderText(c.claim)}</p>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </>
            );
          })()}
        </div>
      )}

      {/* ═══ Timeline ═══ */}
      {activeTab === "timeline" && (
        <div className="space-y-px">
          {(caseData.agent_log || []).map((entry: any, i: number) => (
            <div key={i} className="flex items-start gap-2 bg-[var(--bg-card)] p-3 hover:bg-[var(--bg-card-hover)] transition-colors">
              <AgentAvatar agent={entry.agent} />
              <div className="min-w-0 flex-1">
                <span className="text-[10px] text-[var(--text-muted)] font-mono tabular-nums">{entry.ts}</span>
                <p className="mt-0.5 text-[11px] text-[var(--text-secondary)] leading-relaxed">{renderText(entry.msg)}</p>
              </div>
            </div>
          ))}
        </div>
      )}

      {/* ═══ Technical ═══ */}
      {activeTab === "technical" && (
        <div className="space-y-5">
          {caseData.obfuscation && (
            <div className="card-static p-6">
              <h3 className="mb-4 text-[11px] font-semibold uppercase tracking-[0.15em] text-[var(--text-muted)]">Obfuscation Analysis</h3>
              <div className="flex gap-5 text-xs text-[var(--text-secondary)]">
                <div className="card-static flex flex-col items-center justify-center p-4 min-w-[80px]">
                  <div className="text-2xl font-semibold text-[var(--accent)]">{caseData.obfuscation.layers}</div>
                  <div className="text-[10px] text-[var(--text-muted)] mt-1">Layers</div>
                </div>
                <div className="flex-1 space-y-3">
                  <p>Techniques: {caseData.obfuscation.techniques?.map((t: any) => typeof t === "string" ? t : (t.name || t.technique || t.type || JSON.stringify(t))).join(", ") || "N/A"}</p>
                  {caseData.obfuscation.decoded_strings && (
                    <div className="space-y-1">
                      {caseData.obfuscation.decoded_strings.map((s: any, i: number) => (
                        <div key={i} className="flex gap-2 font-mono text-[10px] bg-[var(--bg-base)] rounded-md px-2 py-1">
                          <span className="text-[var(--accent)]">{s.variable}</span>
                          <span className="text-[var(--text-muted)]">=</span>
                          <span className="text-orange-300 break-all">{s.value}</span>
                          <span className="text-[var(--text-muted)]">({s.method})</span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            </div>
          )}
          <ThreatIntelPanel intel={caseData.intel_results || {}} />
        </div>
      )}
    </div>
  );
}


/* ═══════════════════════════════════════════════════════════
   Threat Intel Panel — detailed, insightful view
   ═══════════════════════════════════════════════════════════ */

const SOURCE_META: Record<string, { icon: typeof Globe; color: string; description: string }> = {
  virustotal:    { icon: Shield,  color: "text-blue-400",    description: "Multi-AV aggregator (70+ engines)" },
  malwarebazaar: { icon: Hash,    color: "text-purple-400",  description: "Abuse.ch malware sample exchange" },
  urlhaus:       { icon: Globe,   color: "text-orange-400",  description: "Abuse.ch malicious URL tracker" },
  threatfox:     { icon: Search,  color: "text-red-400",     description: "Abuse.ch IOC sharing platform" },
  abuseipdb:     { icon: Wifi,    color: "text-cyan-400",    description: "IP abuse reports (community-driven)" },
  shodan:        { icon: Globe,   color: "text-yellow-400",  description: "Internet-wide device search engine" },
  polyswarm:     { icon: Shield,  color: "text-green-400",   description: "Decentralized threat detection marketplace" },
  filescan:      { icon: Search,  color: "text-indigo-400",  description: "Filescan.io dynamic analysis" },
  checkthesum:   { icon: Hash,    color: "text-pink-400",    description: "Honeypot CTI feed aggregator" },
  circl:         { icon: Hash,    color: "text-teal-400",    description: "CIRCL hash lookup (NSRL + known-good)" },
};

function ThreatIntelPanel({ intel }: { intel: Record<string, any> }) {
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});

  const entries = Object.entries(intel);
  const hits = entries.filter(([, d]) => d.queried && d.found).length;
  const clean = entries.filter(([, d]) => d.queried && d.found === false).length;
  const skipped = entries.filter(([, d]) => !d.queried).length;

  const toggle = (src: string) => setExpanded((p) => ({ ...p, [src]: !p[src] }));

  return (
    <div>
      <h3 className="mb-4 text-[11px] font-semibold uppercase tracking-[0.15em] text-[var(--text-muted)]">Threat Intelligence</h3>

      {/* Summary */}
      <div className="grid grid-cols-4 gap-px bg-[var(--border-subtle)] rounded-lg overflow-hidden mb-4">
        {[
          { label: "Sources", value: entries.length },
          { label: "Detected", value: hits, color: hits > 0 ? "text-red-400" : "" },
          { label: "Clean", value: clean, color: clean > 0 ? "text-emerald-500" : "" },
          { label: "N/A", value: skipped },
        ].map((s) => (
          <div key={s.label} className="bg-[var(--bg-card)] p-3">
            <p className={`text-[16px] font-semibold tabular-nums ${s.color || ""}`}>{s.value}</p>
            <p className="text-[10px] text-[var(--text-muted)] mt-0.5">{s.label}</p>
          </div>
        ))}
      </div>

      {/* Hit bar */}
      {entries.length > 0 && (
        <div className="mb-5 flex h-1.5 overflow-hidden rounded-full bg-[var(--bg-elevated)]">
          {hits > 0 && <div className="bg-red-500 transition-all duration-500" style={{ width: `${(hits / entries.length) * 100}%` }} />}
          {clean > 0 && <div className="bg-green-500/60 transition-all duration-500" style={{ width: `${(clean / entries.length) * 100}%` }} />}
          {skipped > 0 && <div className="bg-[var(--border-subtle)] transition-all duration-500" style={{ width: `${(skipped / entries.length) * 100}%` }} />}
        </div>
      )}

      {/* Source cards */}
      <div className="space-y-2">
        {entries.map(([source, data]) => {
          const meta = SOURCE_META[source] || { icon: Globe, color: "text-[var(--text-muted)]", description: source };
          const Icon = meta.icon;
          const isExpanded = expanded[source];
          const sourceType = data.source_type || "hash";
          const isHit = data.queried && data.found;
          const isClean = data.queried && data.found === false;
          const isNA = !data.queried;
          const dataEntries = Object.entries(data.data || {}).filter(
            ([, v]) => v !== null && v !== undefined && v !== "" && !(Array.isArray(v) && v.length === 0)
          );

          return (
            <div key={source} className={`card-static overflow-hidden ${isHit ? "border-red-200 dark:border-red-900/30" : ""}`}>
              <button
                onClick={() => toggle(source)}
                className="flex w-full items-center gap-3 p-3 text-left hover:bg-[var(--bg-card-hover)] transition-colors"
              >
                <div className={`flex h-7 w-7 items-center justify-center rounded bg-[var(--bg-elevated)] ${meta.color}`}>
                  <Icon size={13} />
                </div>
                <div className="flex-1 min-w-0">
                  <div className="flex items-center gap-2">
                    <span className="text-xs font-semibold uppercase tracking-wide">{source}</span>
                    <span className="text-[9px] px-1.5 py-0.5 rounded bg-[var(--bg-elevated)] text-[var(--text-muted)]">
                      {sourceType === "ip" ? "IP/Domain" : sourceType === "hash" ? "Hash" : "Multi"}
                    </span>
                  </div>
                  <p className="text-[10px] text-[var(--text-muted)] mt-0.5 truncate">{meta.description}</p>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  {isHit && (
                    <span className="rounded bg-red-100 text-red-700 dark:bg-red-500/10 dark:text-red-400 px-2 py-0.5 text-[10px] font-medium">DETECTED</span>
                  )}
                  {isClean && (
                    <span className="rounded bg-emerald-100 text-emerald-700 dark:bg-emerald-500/10 dark:text-emerald-500 px-2 py-0.5 text-[10px] font-medium">CLEAN</span>
                  )}
                  {isNA && (
                    <span className="rounded bg-[var(--bg-elevated)] px-2 py-0.5 text-[10px] text-[var(--text-muted)]">
                      {sourceType === "ip" ? "No IPs to query" : data.error === "hash_not_supported" ? "IP-only source" : "N/A"}
                    </span>
                  )}
                  {isExpanded ? <ChevronDown size={13} className="text-[var(--text-muted)]" /> : <ChevronRight size={13} className="text-[var(--text-muted)]" />}
                </div>
              </button>

              {isExpanded && (
                <div className="border-t border-[var(--border-subtle)] bg-[var(--bg-base)]/40 px-4 py-3">
                  {data.error && data.error !== "hash_not_supported" && data.error !== "not_supported" && data.error !== "no_applicable_query" && (
                    <div className="mb-2.5 flex items-center gap-1.5 text-[10px] text-orange-400">
                      <AlertTriangle size={10} /> {data.error}
                    </div>
                  )}

                  {dataEntries.length > 0 ? (
                    <div className="space-y-2">
                      {dataEntries.map(([key, val]) => (
                        <div key={key} className="flex items-start gap-3 text-[11px]">
                          <span className="shrink-0 min-w-[110px] text-[var(--text-muted)] font-mono text-[10px]">{key.replace(/_/g, " ")}</span>
                          <span className="text-[var(--text-secondary)] break-all">
                            {_formatIntelValue(key, val)}
                          </span>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <p className="text-[10px] text-[var(--text-muted)]">
                      {isNA ? `This source only supports ${sourceType === "ip" ? "IP/domain" : "hash"} lookups. No matching indicators were extracted from this sample.` : "No additional data returned."}
                    </p>
                  )}
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}

function _formatIntelValue(key: string, val: any): string {
  if (Array.isArray(val)) {
    if (val.length === 0) return "\u2014";
    return val.slice(0, 10).map((v) => (typeof v === "object" ? JSON.stringify(v) : String(v))).join(", ") + (val.length > 10 ? ` (+${val.length - 10} more)` : "");
  }
  if (typeof val === "object" && val !== null) {
    return JSON.stringify(val, null, 0);
  }
  if (key.includes("score") && typeof val === "number") {
    return `${val}/100`;
  }
  return String(val);
}
