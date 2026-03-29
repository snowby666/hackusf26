# 🧠 SentinelHive — Self-Teaching & Self-Evolving Agent System

## Overview

SentinelHive doesn't just analyze malware — it **learns from every analysis**. The self-improvement system has three feedback loops operating at different timescales:

```
Immediate (per-analysis)  ← Agent memory within a single run
Short-term (daily)        ← Pattern learning from completed cases
Long-term (weekly)        ← System-wide prompt and heuristic updates
```

---

## Loop 1 — Intra-Run Agent Memory

Within a single analysis, agents **share knowledge in real time** and **update their working context** as findings accumulate.

When the Triage Agent identifies heavy obfuscation, it doesn't just log it — it broadcasts it to all agents so they can **adjust their approach**:

```json
{
  "type": "context_update",
  "from": "triage",
  "to": "broadcast",
  "update": {
    "obfuscation_confirmed": true,
    "obfuscation_layers": 3,
    "re_priority": "Decode %-padded strings before anything else",
    "behavioral_note": "Skip dynamic execution — too obfuscated to run safely"
  }
}
```

The Reverse Engineer agent receives this and **adjusts its tool selection order** — it won't waste time on import analysis before decoding the strings. This is the agent swarm acting as a team, not a collection of isolated workers.

### Agent Working Memory Schema

Each agent maintains a `WorkingMemory` object that accumulates throughout the run:

```python
@dataclass
class WorkingMemory:
    case_id: str
    agent_id: str
    
    # Things I've learned
    confirmed_findings: list[Finding]
    hypotheses: list[Hypothesis]         # things I believe but haven't proven
    rejected_hypotheses: list[Hypothesis]  # things I ruled out
    
    # Context from other agents
    peer_findings: dict[str, list[Finding]]  # agent_id → findings
    
    # Tool history
    tools_run: list[ToolInvocation]
    tools_pending: list[str]
    
    # Current focus
    current_task: str
    blockers: list[str]  # things I need from other agents
```

---

## Loop 2 — Daily Pattern Learning

Every night, a background job analyzes the previous day's completed cases and extracts learnable patterns:

```
00:00 UTC — Nightly Learning Job
     │
     ▼
1. Query all cases completed today with status="complete"
     │
     ▼
2. Filter for high-confidence cases (overall confidence > 0.85)
   AND human-reviewed cases (any feedback submitted)
     │
     ▼
3. For each malware family found today:
   → Extract common string patterns
   → Extract common IOC structures
   → Extract which tool sequences led to fastest resolution
   → Identify any new obfuscation techniques
     │
     ▼
4. Update the Knowledge Base:
   → Add new IOCs to threat_intel.db
   → Add new YARA rule candidates to review queue
   → Update tool_selection_heuristics.json
   → Update family_signature_db.json
     │
     ▼
5. Generate daily digest for human review (optional)
```

### Tool Selection Heuristics

The system tracks which tool sequences are most productive for each file type and malware category:

```json
{
  "JScript_dropper": {
    "recommended_sequence": [
      "yara_scan",          // fast — catches known patterns immediately
      "strings",            // baseline string extraction
      "entropy_calc",       // detect obfuscation type
      "js_deobfuscator",    // multi-layer decode
      "regex_extractor",    // pull IOCs from decoded output
      "virustotal_lookup"   // match against known samples
    ],
    "skip_unless_escalated": [
      "ghidra_headless",    // not useful for scripts
      "pe_sieve"            // PE only
    ],
    "learned_from_cases": 47,
    "avg_resolution_time_seconds": 187
  }
}
```

This heuristic is fed to the Hive Director's context, which uses it to assign initial tool priorities to the RE Agent.

---

## Loop 3 — Weekly System Evolution

Once per week, a more comprehensive learning cycle runs that can update the agents' **system prompts** and **detection rules**:

### Prompt Addenda System

Rather than rewriting core system prompts (which are carefully crafted), we append **learned addenda** — short, specific additions derived from real-world findings:

```python
# agents/re/prompt_addenda.txt
# This file is auto-updated by the learning system.
# Format: [date] [source cases] [addendum]

[2026-03-21] [SH-2026-0801..0834] 
When analyzing JScript files, always check for:
- %-padded strings (remove all % chars to decode)
- 99-delimiter strings (remove all '99' sequences to decode)  
- IMLRHNEGAR-style token injection (.Replace() strips tokens at runtime)
These three patterns co-occur in ~60% of recent Qbot loaders.

[2026-03-14] [SH-2026-0711..0756]
The 'nodeTypedValue' property of XMLDOM elements is used for DOM-based
base64 decode — a living-off-the-land technique that avoids calling
any obvious b64 decode function. Flag any DOM createElement calls.
```

The director's prompt includes these addenda at runtime. They're short, specific, and evidence-backed — not vague instructions.

### YARA Rule Evolution

The Detection Engineer agent generates candidate YARA rules during analysis. These go into a review queue:

```
┌──────────────────────────────────────────────────────┐
│           YARA RULE REVIEW PIPELINE                  │
│                                                      │
│  Case complete                                       │
│       │                                              │
│       ▼                                              │
│  DE Agent generates rule                             │
│       │                                              │
│       ▼                                              │
│  Auto-validation: compile + FP check vs clean corpus │
│       │                                              │
│  ┌────┴────┐                                         │
│  ▼         ▼                                         │
│ PASS      FAIL → discard or flag for human review    │
│  │                                                   │
│  ▼                                                   │
│  Add to "candidate" pool                             │
│       │                                              │
│  Weekly: batch test candidates against all           │
│  historical cases — measure detection rate           │
│       │                                              │
│  ┌────┴──────────────────┐                           │
│  ▼                       ▼                           │
│ > 80% detection rate     < 80% → discard             │
│  AND < 0.1% FP rate                                  │
│  │                                                   │
│  ▼                                                   │
│  Promote to production rule library ✓                │
└──────────────────────────────────────────────────────┘
```

### Agent Debate History

When agents disagree, those disagreements are logged and analyzed:

```python
# Example logged disagreement
{
  "case_id": "SH-2026-0847",
  "disagreement_id": "DIS-0023",
  "agents": ["re", "intel"],
  "topic": "malware_family",
  "re_position": { "family": "Emotet", "confidence": 0.72 },
  "intel_position": { "family": "Qakbot", "confidence": 0.88 },
  "director_resolution": "Qakbot",
  "actual_family": "Qakbot",  # from human feedback
  "winner": "intel",
  "re_error_reason": "RE Agent over-weighted ADODB.Stream pattern (also used by Emotet)"
}
```

Over time, patterns in these disagreements reveal which agents are systematically wrong about which patterns. The system generates targeted prompt addenda to correct those biases.

---

## Human Feedback Integration

The self-improvement loop is most powerful when human analysts provide feedback. The UI makes this frictionless:

```
After each completed report:

┌────────────────────────────────────────────┐
│  Quick Review (takes 30 seconds)           │
│                                            │
│  Was the verdict correct?                  │
│  ● Yes    ○ No                             │
│                                            │
│  Was the family correct? (Qakbot)          │
│  ● Yes    ○ No → [what family?____]        │
│                                            │
│  Any missed IOCs?                          │
│  [________________] + Add                  │
│                                            │
│  Any false positive IOCs to remove?        │
│  ☐ C:\Users\Public\Libraries\Vile.png      │
│  ☐ HKCU\...\Run\...                        │
│                                            │
│  [Submit Feedback]                         │
└────────────────────────────────────────────┘
```

Each feedback submission is a training signal that gets incorporated in the next nightly learning cycle.

---

## Agent Self-Assessment

After each analysis, agents score their own performance:

```python
async def self_assess(self, case_result: CaseResult) -> AgentPerformance:
    """Each agent reflects on what it did well and poorly."""
    prompt = f"""
    You just completed analysis on case {case_result.case_id}.
    
    Your findings: {self.memory.confirmed_findings}
    Final verified verdict: {case_result.final_verdict}
    
    Reflect on:
    1. Were your findings accurate? Which ones missed the mark?
    2. Did you use the right tools in the right order?
    3. Did you waste time on dead ends?
    4. Did you miss anything important that another agent caught?
    5. What would you do differently next time?
    
    Be specific. These reflections improve future performance.
    """
    reflection = await self.llm_call(prompt)
    return AgentPerformance(
        agent_id=self.id,
        case_id=case_result.case_id,
        reflection=reflection,
        accuracy_score=self._compute_accuracy(case_result)
    )
```

These self-assessments are aggregated weekly to identify systematic weaknesses per agent.

---

## Privacy & Data Handling

All samples and analysis results are:
- Stored encrypted at rest (AES-256)
- Never shared externally without explicit user consent
- Optionally submitted to community threat intel (opt-in, hash-only by default)
- Purged after configurable retention period (default: 90 days)

The learning system only extracts **patterns** (string signatures, IOC structures, technique mappings) — never the raw sample files — for improvement purposes.
