# 🏗️ SentinelHive — System Architecture

## Overview

SentinelHive is built around three core ideas:

1. **Isolation** — Every analysis runs in a throwaway Docker container. Nothing touches the host.
2. **Specialization** — Each AI agent has a focused role, unique toolset, and distinct system prompt. No single agent does everything.
3. **Collaboration** — Agents communicate via a message bus, challenge each other's findings, and converge on consensus. Bad findings get filtered out.

---

## High-Level System Diagram

```
┌─────────────────────────────────────────────────────────────────┐
│                         USER INTERFACE                          │
│              Next.js 14 · shadcn/ui · WebSocket live feed       │
└───────────────────────────────┬─────────────────────────────────┘
                                │ HTTPS / WSS
┌───────────────────────────────▼─────────────────────────────────┐
│                          API GATEWAY                            │
│              FastAPI · REST + WebSocket · Auth                  │
└──────┬────────────────────────┬────────────────────────┬────────┘
       │                        │                        │
       ▼                        ▼                        ▼
┌─────────────┐      ┌─────────────────┐      ┌─────────────────┐
│  FILE STORE │      │  JOB SCHEDULER  │      │  KNOWLEDGE BASE │
│  (uploads,  │      │  (Redis queue + │      │  (MongoDB Atlas +  │
│   samples)  │      │   job tracker)  │      │   threat intel) │
└─────────────┘      └────────┬────────┘      └─────────────────┘
                               │ spawns
              ┌────────────────▼──────────────────┐
              │        SANDBOX CONTROLLER          │
              │   Python · Docker SDK · monitor    │
              └────────────────┬──────────────────┘
                               │ docker run
              ┌────────────────▼──────────────────┐
              │      ANALYSIS SANDBOX (Docker)     │
              │  ┌─────────────────────────────┐   │
              │  │      HIVE DIRECTOR          │   │
              │  │   (Orchestrator Agent)      │   │
              │  └──────────────┬──────────────┘   │
              │                 │ message bus        │
              │  ┌──────┬───────┼───────┬──────┐   │
              │  ▼      ▼       ▼       ▼      ▼   │
              │ [T1]  [RE]    [TI]    [BA]  [DE]   │
              │  │      │       │       │      │    │
              │  └──────┴───────┴───────┴──────┘   │
              │         TOOL LAYER (50+ tools)      │
              └───────────────────────────────────  ┘
```

---

## Component Breakdown

### 1. User Interface Layer
**Technology:** Next.js 14 App Router · shadcn/ui · Tailwind CSS · Recharts

Responsibilities:
- Drag-and-drop file upload with MIME/extension validation
- Real-time WebSocket feed of agent activity (live "analyst chat" view)
- Interactive threat report with expandable MITRE ATT&CK matrix
- YARA / Sigma rule download
- Historical case browser with search and filtering
- Admin panel for managing agent configs and tool access

### 2. API Gateway
**Technology:** FastAPI (Python 3.12) · Uvicorn · JWT auth

Key endpoints:
- `POST /api/v1/analyze` — submit file for analysis
- `GET  /api/v1/cases/{id}` — retrieve full case report
- `WS   /api/v1/cases/{id}/live` — stream live agent activity
- `GET  /api/v1/cases` — list all cases with filtering
- `POST /api/v1/feedback/{id}` — human analyst feedback (for self-improvement)

### 3. Job Scheduler
**Technology:** Redis (Celery broker) · MongoDB Atlas (result backend)

- Queues incoming analysis jobs with priority levels (CRITICAL / HIGH / NORMAL)
- Tracks job state: `queued → sandbox_spawning → running → aggregating → complete`
- Handles timeout and retry logic for failed sandbox runs
- Enforces rate limiting per API key

### 4. Sandbox Controller
**Technology:** Python · Docker SDK · inotify · strace

The most critical security component. Responsibilities:
- Spawns a fresh, network-isolated Docker container per analysis job
- Mounts the sample read-only into the container
- Monitors container resource usage (CPU, memory, disk)
- Captures all file system changes via inotify
- Captures all process creation events
- Captures network connection attempts (blocked by default, logged)
- Destroys the container completely when analysis completes
- Diffs the file system snapshot to extract dropped files

**Container Security Model:**
```
docker run \
  --rm \                          # destroy on exit
  --network none \                # no internet access
  --memory 2g \                   # memory cap
  --cpus 2 \                      # CPU cap
  --read-only \                   # read-only root filesystem
  --tmpfs /tmp:size=512m \        # writable temp space
  --tmpfs /home/analyst:size=1g \ # working directory
  --security-opt no-new-privileges \
  --cap-drop ALL \                # drop all Linux capabilities
  --cap-add SYS_PTRACE \          # allow strace (analysis only)
  sentinelhive/sandbox:latest
```

### 5. Agent Swarm (inside sandbox)
See [AGENTS.md](AGENTS.md) for full per-agent documentation.

The swarm runs as a Python asyncio event loop inside the sandbox. Agents communicate via an in-process message bus (no external network required). The Hive Director bootstraps the swarm, assigns initial tasks, and monitors progress.

**Message Bus Protocol:**
```python
@dataclass
class AgentMessage:
    msg_id: str          # UUID
    timestamp: float     # Unix timestamp
    from_agent: str      # agent ID
    to_agent: str        # agent ID or "broadcast"
    msg_type: MessageType # TASK | FINDING | CHALLENGE | REVIEW | ESCALATE
    priority: int        # 1 (low) → 5 (critical)
    case_id: str
    payload: dict        # message-type specific content
    requires_ack: bool   # blocking vs fire-and-forget
```

**Agent Loop (simplified):**
```python
async def agent_loop(agent: BaseAgent):
    while not director.case_complete():
        # Check inbox
        messages = await bus.receive(agent.id)
        for msg in messages:
            response = await agent.process_message(msg)
            if response:
                await bus.send(response)

        # Autonomous work
        if agent.has_pending_work():
            tool = agent.choose_next_tool()          # LLM decision
            result = await tool_runner.run(tool)
            finding = await agent.analyze_result(result)  # LLM analysis
            if finding.confidence > 0.7:
                await bus.broadcast(Finding(agent.id, finding))

        await asyncio.sleep(0.1)
```

### 6. Tool Layer
**Technology:** subprocess wrappers · Python libraries · external binaries

All tools run as sandboxed subprocesses with timeout enforcement. The tool layer is organized into three modular sub-packages:

```
tools/
├── base.py                      # TOOL_COMMANDS aggregator + BaseTool class
├── registry.py                  # OOP tool wrappers (register_all_tools)
├── runner.py                    # Tool execution engine
├── static/                      # Static analysis tools
│   ├── file_analysis.py         #   file, sha256sum, md5sum, exiftool, stat
│   ├── string_analysis.py       #   strings, grep_urls/ips/apis/base64/persistence/crypto/credentials
│   ├── binary_analysis.py       #   xxd, readelf, yara, entropy, rich_header, detect_packer
│   └── content_reader.py        #   unique_lines, find_payload, head/tail/middle readers
├── deobfuscation/               # Deobfuscation & unpacking tools
│   ├── js_deobfuscator.py       #   PyJSClear, multi-layer JS deobfuscation, decode_multilayer
│   ├── script_deobfuscator.py   #   PowerShell & VBA/Macro deobfuscation
│   └── pe_unpacker.py           #   UPX, PE sections, ELF analysis, entropy map, overlay extraction
├── dynamic/                     # Dynamic analysis tools
│   ├── syscall_tracer.py        #   strace_full, ltrace_libs, filesystem_monitor, process_tree
│   ├── network_monitor.py       #   tcpdump_capture, dns_monitor, fakenet_lite
│   └── capability_analyzer.py   #   capa_analysis, floss_strings, import_capability_scan
└── intel/                       # Threat intelligence sources (see INTEL_SOURCES.md)
```

**New libraries integrated:**
- **PyJSClear** — multi-pass JS deobfuscator (JSFuck, JJEncode, AAEncode, eval-packing, control-flow unflattening)
- **LIEF** — cross-platform PE/ELF/Mach-O parser (imports, exports, sections, resources)
- **Capstone** — multi-architecture disassembly framework
- **yara-python** — YARA rule matching from Python

See [TOOLS.md](TOOLS.md) for the full inventory (70+ tools across static, dynamic, deobfuscation, and intel categories).

### 7. Knowledge Base
**Technology:** MongoDB Atlas · ChromaDB (vector search) · Redis cache

Stores:
- Full case records (files, findings, reports) — MongoDB
- IOC database (hashes, IPs, domains, paths, registry keys) — MongoDB
- YARA / Sigma rules generated by the Detection Engineer agent — MongoDB
- **Vector embeddings of completed reports** — ChromaDB
- Agent memory: what patterns have been seen before
- Feedback loop data: human analyst corrections

**ChromaDB** provides semantic similarity search via a self-hosted Docker container (port 8100). When a new sample arrives, the pipeline queries ChromaDB for similar past analyses and pre-loads relevant context into all agents via `kb_context`. On analysis completion, the report is automatically ingested into the knowledge base.

**Embedding pipeline:** Embeddings are generated client-side using `sentence-transformers` (all-MiniLM-L6-v2, 384 dims). A hash-based n-gram fallback ensures operation even without PyTorch. Embeddings are sent explicitly with all upsert and query operations via the ChromaDB REST API v2 — this avoids server-side embedding function compatibility issues.

```python
# agents/knowledge_base.py (key functions)
async def ingest_report(report: dict) -> bool       # Store completed report + embeddings
async def get_context_for_analysis(...) -> str       # Retrieve similar past analyses
async def query_similar(query_text, ...) -> list     # Cosine similarity search with embeddings
async def get_stats() -> dict                        # KB health check
_embed_texts(texts) -> list[list[float]]             # Generate 384-dim embeddings
```

Inspired by:
- **CyberRAG** — iterative retrieval-and-reason loops for attack classification (94.9% accuracy)
- **MalGTA** — ATT&CK-aligned malware analysis with multi-source knowledge base + RAG
- **SHIELD-RAG** — domain-aware embeddings for proactive threat detection in regulated industries
- **RAG-LLM Security Incident Analysis** (2026, arxiv 2603.18196) — retrieval-augmented LLMs achieving 100% recall across malware scenarios

---

## Data Flow: Single Analysis

```
1. User uploads file via UI
   └→ API validates file (size, type, not re-upload of known-clean)
   └→ File stored to upload directory, job created in MongoDB
   └→ File path saved to case document (file.stored_path)
   └→ Background task started via Starlette BackgroundTasks

2. Pipeline begins
   └→ Case status set to "running"
   └→ Agent swarm created (7 agents + message bus)
   └→ Bus listener wired to broadcast findings via WebSocket

3. Knowledge base queried for similar past analyses (ChromaDB)
   └→ Context injected into all agents via kb_context

4. Agent swarm executes (sequential phases with checkpointing)
   Phase 1:   Triage Agent → fast classification, risk level
   Phase 2-4: RE + Behavioral + Intel (PARALLEL) → shared evidence cache
   Phase 4.5: THE GAUNTLET — adversarial peer review (RE ↔ Behavioral)
   Phase 4.7: LLM Deobfuscation Pre-Pass (if significant code found)
   Phase 5-6: Detection + Remediation (PARALLEL)
   Phase 7:   Director Synthesis + Quality Gate → unified threat report

   Each phase result is checkpointed to MongoDB (phase_results.<name>).
   Gauntlet results saved to phase_results.gauntlet with verified/rejected counts.
   If the server restarts mid-analysis, completed phases are skipped on resume.

4. Director aggregates
   └→ Collects all findings via message bus
   └→ Generates unified threat report
   └→ Stores verdict, IOCs, rules, remediation to case document

5. Results streamed to UI
   └→ WebSocket push to connected clients (with event replay for late joiners)
   └→ REST polling fallback every 5 seconds
   └→ Case marked complete in database
   └→ Completed report ingested into ChromaDB knowledge base
```

---

## Checkpoint & Resume Pipeline

Each phase's result is persisted to MongoDB as it completes. On server restart, incomplete cases are automatically detected and resumed from the last checkpoint — no LLM calls are wasted.

```
Normal run:
  Phase 1 → save → Phase 2 → save → ... → Phase 7 → complete

Resume after crash at Phase 5:
  Load phase_results from DB → skip 1-4 → run Phase 5 → 6 → 7 → complete
```

**How it works:**
- `_run_phase()` saves each result to `case.phase_results.<agent_name>` in MongoDB
- `run_analysis_pipeline()` checks for saved results at the start of each phase
- `_resume_incomplete_cases()` runs on server startup, finds cases with `status: "running"` or `"queued"`, and re-enters the pipeline
- Phase 7 (Director Synthesis) always re-runs since it produces the final report

**Key fields on the case document:**
- `phase_results` — dict of `{agent_name: result_dict}` for each completed phase
- `current_phase` — integer (1-7) of the currently running phase
- `completed_phases` — list of completed phase numbers
- `file.stored_path` — path to the uploaded sample for resume after restart

---

## Analyst Checkpoints (Human-in-the-Loop Rewind)

Analysts can intervene in a running analysis via the live page's **Checkpoint** controls. This enables rewinding the pipeline to any previous phase and re-running from that point with new guidance.

```
Running pipeline (phase 4):
  Analyst clicks "Rewind to Triage" with guidance "Focus on persistence"
        │
        ▼
  1. request_checkpoint() clears phase_results for phases >= target in DB
  2. Sets _abort_flags → all parallel agents raise CheckpointRewind
  3. Pipeline catches CheckpointRewind, re-clears DB (race protection),
     destroys the sandbox, and schedules a fresh pipeline run
  4. New pipeline loads saved results → target phase is cleared → re-runs from target
```

**Interrupt propagation for parallel phases:**
- Agents call `_check_pause_and_abort()` at three points per tool iteration: before each LLM call, after each LLM call, and after each tool execution
- Abort/checkpoint flags use `.get()` (not `.pop()`) so all parallel agents see the signal simultaneously
- `_run_phase()` and `asyncio.gather()` propagate `CheckpointRewind` instead of swallowing it
- A second DB clear in the `except CheckpointRewind` handler prevents race conditions where agents save results between the initial clear and the pipeline halt

**Race condition protection:**
When three agents run in parallel via `asyncio.gather(return_exceptions=True)`, agents that finish before hitting the interrupt check will save their results back to MongoDB — undoing the initial clear. The pipeline handler re-clears all target phases immediately before scheduling the restart.

**Additional HITL controls:**
- **Pause / Resume** — halts all agents at the next interrupt check point
- **Abort** — terminates the pipeline immediately, marks case as failed
- **Guidance** — free-text analyst guidance injected into all agent system prompts

**Limits:** Maximum 3 checkpoint rewinds per analysis to prevent infinite loops.

**Visual feedback in UI:**
- Rewind divider lines appear in both the Activity feed and Findings panel
- Phase progress bar resets and re-animates from the rewound point
- Agent acknowledgment messages confirm new guidance received

---

## Self-Teaching Loop

One of SentinelHive's key differentiators. After every analysis:

```
Analysis Complete
       │
       ▼
Human Analyst Review (optional, async)
       │
       ▼ feedback: correct / incorrect / missed IOC
       │
       ▼
Feedback stored in knowledge base
       │
       ▼
Nightly retraining cycle:
  1. Extract all high-confidence cases (human-verified)
  2. Identify patterns in misses and false positives
  3. Update agent system prompt addenda (per-agent)
  4. Update YARA rule library with new patterns
  5. Update tool selection heuristics
       │
       ▼
Next analysis benefits from improved context
```

This is not model fine-tuning — it's **prompt engineering automation**. The system learns which patterns to prioritize, which tools to run first, and which IOCs are most predictive, by analyzing its own historical performance.

---

## Scaling Architecture

For production deployment at enterprise scale:

```
                    Load Balancer (nginx)
                          │
              ┌───────────┴───────────┐
              ▼                       ▼
         API Pod 1               API Pod 2
              │                       │
              └───────────┬───────────┘
                          │
                    Redis Cluster
                    (job queue)
                          │
          ┌───────────────┼───────────────┐
          ▼               ▼               ▼
   Sandbox Worker 1  Worker 2  ...  Worker N
   (each can run                    (auto-scale
    4 parallel                       based on
    analyses)                        queue depth)
          │               │               │
          └───────────────┴───────────────┘
                          │
                   MongoDB Atlas (RDS)
                   + Atlas Vector Search
```

Each worker node runs Docker-in-Docker with a pool of pre-warmed sandbox images to minimize spin-up time (target: < 5s from job pick-up to analysis start).

---

## Security Considerations

| Risk | Mitigation |
|---|---|
| Malware escaping sandbox | Docker + seccomp + capability drop + no network |
| Sample data leakage | Encrypted storage + per-tenant isolation |
| API abuse | Rate limiting + API key auth + file size caps |
| Agent prompt injection | System prompts not exposed; findings sanitized before passing between agents |
| Supply chain (tool binaries) | All tools pinned to known-good versions in Dockerfile |
| Persistent malware in knowledge base | Stored as data (strings, hashes) never as executables |
