# 💡 SentinelHive — Innovation Brief

## How We Go Beyond Existing Tools

### vs. VirusTotal
| VirusTotal | SentinelHive |
|---|---|
| 70+ AV engines run signatures | 6 AI agents reason about behavior |
| Pass/fail detection result | Full infection chain reconstruction |
| Static hashes & basic strings | Deep deobfuscation across all layers |
| No explanation of findings | Every finding has evidence + reasoning |
| No remediation guidance | Step-by-step containment runbook |
| No rule generation | YARA + Sigma + KQL generated per sample |
| No learning from cases | Self-teaching feedback loop |

### vs. mrphrazer/agentic-malware-analysis
That project is excellent foundational work — a single Claude Code session with MCP-connected disassemblers. SentinelHive extends it into a full platform:

| mrphrazer | SentinelHive |
|---|---|
| Single agent (Claude Code) | 6 specialized agents + orchestrator |
| Binary focus (PE/ELF/Mach-O) | Multi-format (scripts, docs, archives, PE) |
| Local tool invocation | Distributed sandboxed execution |
| No web interface | Full web UI with live agent feed |
| No persistence | Persistent case database + IOC store |
| No self-improvement | Nightly learning cycle |
| No API | Full REST + WebSocket API |
| Single session | Multi-instance parallel analysis |

---

## Key Technical Innovations

### 1. Agent Specialization + Debate Protocol
Most multi-agent systems have agents work in parallel and aggregate results. SentinelHive adds an **adversarial debate layer** — agents actively challenge each other's findings before they reach the report. This mirrors how real SOC teams work (analyst → peer review → lead sign-off) and dramatically reduces false positives.

```
Finding enters debate queue
        │
        ▼
Is this finding contested by any agent?
   Yes ──→ Agents present their evidence
           Director weighs confidence scores
           Contested finding gets lower weight
           OR director requests additional tool run to settle
   No  ──→ Finding accepted at stated confidence
```

### 2. Structured Uncertainty
Every finding has a confidence score AND an evidence list. The UI shows both. Low-confidence findings aren't suppressed — they're shown with appropriate visual weight. This gives analysts full situational awareness, not just the system's "best guess."

```json
{
  "finding": "C2 communication via HTTP",
  "confidence": 0.61,
  "evidence": [
    "urlnameoooooooooos variable construction pattern (weight: 0.4)",
    "WScript.ScriptName used as campaign identifier (weight: 0.3)",
    "No static URL found — runtime-only construction (weight: -0.1)"
  ],
  "note": "URL fully recoverable only at runtime. Confidence limited by static analysis."
}
```

### 3. Infection Chain Reconstruction as First-Class Output
Most tools give you a list of IOCs. SentinelHive reconstructs the **causal sequence** of what happens when the malware runs — as a typed, structured graph, not just a narrative paragraph. This chain is:
- Visualized in the UI (animated flow diagram)
- Exported as STIX Course of Action relationships
- Used to generate the remediation runbook (the chain tells you exactly what to undo)

### 4. Living-Off-the-Land Detection Focus
Commodity malware increasingly uses built-in Windows tools (wscript, mshta, certutil, regsvr32, ADODB, XMLDOM) rather than custom code. SentinelHive's agents are explicitly prompted to detect these LOLBAS patterns, which signature-based tools frequently miss.

The Qakbot sample in this challenge uses:
- `ADODB.Stream` (built-in COM object)
- `Microsoft.XMLDOM` (built-in COM for base64 decode)
- `WScript.Shell` (built-in scripting host)
- `Scripting.FileSystemObject` (built-in)

Zero custom malware code touches the filesystem — only Windows' own tools. SentinelHive catches this.

### 5. ICS/OT Escalation Mode
For targets in the energy sector (like NextEra), an optional ICS/OT mode adds a layer of analysis specifically for operational technology risk:

```python
OT_ESCALATION_TRIGGERS = [
    "energy", "power", "grid", "scada", "ics", "ot",
    "industrial", "utility", "nextera", "substation",
    "historian", "hmi", "plc", "dcs"
]

if any(t in organization_profile for t in OT_ESCALATION_TRIGGERS):
    # Escalate severity by 1 level
    # Add OT-specific remediation section
    # Tag threat actor with known ICS-targeting TTPs
    # Alert on any samples matching XENOTIME/SANDWORM/APT33 patterns
```

### 6. The "What Would I See in Logs" Behavioral Model
The Behavioral Agent is explicitly prompted to think like a defender: for every confirmed behavior, it asks "what telemetry would this generate?" and maps it to specific log sources (Windows Event IDs, Sysmon events, EDR alerts, network proxy logs). This transforms technical findings into **actionable detection logic** automatically.

---

### 7. Advanced RAG Knowledge Base (ChromaDB)
Every completed analysis is automatically ingested into a ChromaDB vector database using **multi-chunk ingestion** (verdict, IOCs, techniques, infection chain, and remediation stored as separate typed chunks). When a new submission arrives, the pipeline uses a **hybrid retrieval** strategy:

- **Semantic search** — embedding-based similarity for conceptual matches
- **BM25 keyword search** — term-frequency scoring for exact IOC/hash/family matches
- **Reciprocal Rank Fusion (RRF)** — merges both result sets into a single ranked list
- **Query expansion** — generates multiple search angles from file metadata
- **Iterative retrieval** — refines results if initial relevance is low

This enables agents to leverage institutional memory — recognizing patterns like "this obfuscation technique was seen in the Qbot campaign last week" without re-discovering everything from scratch. The KB is auto-pruned to the most recent 1000 reports (6000 chunks).

Inspired by:
- **CyberRAG** — agentic RAG for real-time attack classification (94.92% accuracy)
- **MalGTA** — ATT&CK-aligned malware analysis with RAG and query optimization
- **SHIELD-RAG** — domain-aware embeddings for proactive threat detection

### 8. Gauntlet Persistence
The adversarial consensus (Gauntlet) results — verified and rejected claims — are now explicitly persisted to MongoDB after the Gauntlet phase completes, ensuring they survive server restarts and are available for the Verification tab in the UI.

### 9. Analyst Checkpoints (Pipeline Rewind)
Analysts can intervene in a running analysis and **rewind to any previous phase**. The selected phase and all subsequent phases re-run with new analyst guidance injected into every agent's context. This enables:
- Steering agents toward missed indicators ("focus on registry persistence")
- Correcting false paths early without restarting the full analysis
- Iterative refinement with human expertise in the loop

Interrupt signals propagate into agent tool loops (checked before/after every LLM call and tool execution), ensuring parallel agents halt within seconds. Race conditions between parallel agent DB writes and the rewind clear are handled by a second DB unset in the pipeline's exception handler.

### 10. Light / Dark / System Theme
Full theme support across the entire UI. CSS variables define the color palette for both modes, with Tailwind's `dark:` prefix providing per-component overrides. The theme provider uses `localStorage` for persistence and `matchMedia` for system preference detection, with an inline script to prevent flash of unstyled content (FOUC).

### 11. Mobile-Responsive Design
All pages adapt to mobile viewports:
- Hamburger navigation with slide-down menu
- Horizontally scrollable tab bars with hidden scrollbars
- Stacked card layouts replacing desktop grids
- Responsive typography scaling
- Touch-optimized scroll and interaction targets

---

## Suggested Future Innovations

### Community Threat Sharing
With user consent, anonymized IOCs and YARA rules from the SentinelHive community could be shared peer-to-peer — like a distributed threat intel feed where every user's analysis strengthens everyone else's defenses.

### Predictive Analysis
Using the case history database: "Given that this sample matches Qbot loader patterns, what is the likely next-stage payload, and where should we look for it?" — anticipating the attacker's next move before it happens.

### Automated Red Team Response
Once a malware family is identified with high confidence, SentinelHive could automatically generate a **simulated attack scenario** for tabletop exercises — "here's how this specific attack would unfold in your environment, and here's how to train your team to detect it."

### Natural Language Analyst Interface
Rather than a structured dashboard, analysts could query the system conversationally: "Show me all cases from the last month where the attacker used LOLBAS techniques for persistence" or "Have we seen this C2 infrastructure before?" — powered by the same Claude API that runs the agents.
