# 🛡️ SentinelHive

### Autonomous AI Cybersecurity Analyst Platform

> *Upload any suspicious file. A full team of AI security specialists tears it apart — autonomously, collaboratively, and continuously.*

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Docker](https://img.shields.io/badge/Docker-Ready-blue?logo=docker)](docker/)
[![ElectronHub Powered](https://img.shields.io/badge/Powered%20by-ElectronHub%20AI-orange)](https://electronhub.ai)
[![MongoDB Atlas](https://img.shields.io/badge/Database-MongoDB%20Atlas-green?logo=mongodb)](https://mongodb.com/atlas)
[![NextEra Challenge](https://img.shields.io/badge/NextEra-Cyber%20Challenge-red)](https://nextera.com)

---

## What is SentinelHive?

SentinelHive is an **agentic malware analysis platform** — think VirusTotal, but instead of passive signature checks, you get a full autonomous AI security team that collaborates, debates, and self-improves with every sample analyzed.

Drop in a `.js`, `.exe`, `.dll`, `.ps1`, `.doc`, `.zip`, or any suspicious file. SentinelHive spins up a **sandboxed Docker environment** and deploys a **multi-agent swarm** of AI specialists — each with a distinct role, toolset, and personality — who analyze the file, challenge each other's findings, and produce a comprehensive threat report backed by **15+ threat intelligence sources**. No human in the loop required.

Built for the **NextEra Energy AI-Driven Threat Detection & Response Challenge**.

---

## Why SentinelHive?

| Traditional Sandbox | VirusTotal | SentinelHive |
|---|---|---|
| Static signature rules | 70+ AV signatures | 6 AI agents reason about behavior |
| Single analysis pass | Pass/fail per engine | Multi-agent debate & consensus |
| No explanation | Basic detection names | Full infection chain reconstruction |
| Human analyst bottleneck | No remediation | Step-by-step containment runbook |
| No rule generation | No rule generation | YARA + Sigma + KQL auto-generated |
| No learning | No learning | Self-teaching nightly feedback loop |
| 1 intel source | 1 platform | **15+ cross-source threat intel** |

---

## Core Philosophy: The Hive Model

```
                     ┌─────────────────┐
                     │  HIVE DIRECTOR  │  ← orchestrates the team
                     │  claude-opus-4-6│    heavy reasoning model
                     └────────┬────────┘
                              │
          ┌───────────────────┼───────────────────┐
          ▼                   ▼                   ▼
   ┌─────────────┐    ┌─────────────┐    ┌─────────────┐
   │   TRIAGE    │    │  MALWARE    │    │   THREAT    │
   │   AGENT     │    │  REVERSE    │    │    INTEL    │
   │ sonnet-4-6  │    │  ENGINEER   │    │    AGENT    │
   │             │    │  opus-4-6   │    │ sonnet-4-6  │
   └─────────────┘    └─────────────┘    └─────────────┘
          ▼                   ▼                   ▼
   ┌─────────────┐    ┌─────────────┐    ┌─────────────┐
   │  BEHAVIORAL │    │  DETECTION  │    │  REMEDIATION│
   │  ANALYST    │    │  ENGINEER   │    │  STRATEGIST │
   │ sonnet-4-6  │    │ sonnet-4-6  │    │ sonnet-4-6  │
   └─────────────┘    └─────────────┘    └─────────────┘
```

Model selection is automatic — complex reasoning tasks (`director`, `re`) use `claude-opus-4-6`; lightweight classification and lookups use `claude-sonnet-4-6`. Both served through **ElectronHub's OpenAI-compatible API**.

---

## Threat Intelligence Sources (15+)

SentinelHive queries all of these in parallel for every analysis:

| Source | Type | What we query |
|---|---|---|
| **VirusTotal** | Multi-AV + community | File hash, URL, IP reputation |
| **MalwareBazaar** | Malware sample DB | Hash lookup, family tags, YARA |
| **ANY.RUN** | Interactive sandbox | Dynamic behavior reports |
| **Hybrid-Analysis** | Sandbox | Full behavioral report |
| **AbuseIPDB** | IP reputation | C2 infrastructure scoring |
| **AlienVault OTX** | Community threat intel | Pulses, indicators, campaigns |
| **URLhaus** | Malicious URL DB | C2 URL matching |
| **ThreatFox** | IOC database | Hash / IP / domain cross-reference |
| **Maltiverse** | Threat intel platform | Multi-source IOC lookup |
| **PolySwarm** | Decentralised AV network | Assertion-based detection |
| **Joe Sandbox** | Deep sandbox | Full execution trace |
| **Triage (Hatching)** | Fast sandbox | Rapid behavioral triage |
| **MISP** | Threat sharing platform | Internal + community events |
| **Malshare** | Sample repository | Hash / family lookup |
| **Filescan.io** | OPSWAT platform | Multi-engine scan |
| **InQuest Labs** | Deep file inspection | Macro / script / PE analysis |
| **Shodan** | Internet scanning | C2 infrastructure pivoting |

See [INTEL_SOURCES.md](INTEL_SOURCES.md) for full API integration details per source.

---

## Technology Stack

| Layer | Technology | Purpose |
|---|---|---|
| AI Provider | **ElectronHub** (OpenAI-compatible) | Single endpoint for all agents |
| Heavy model | **claude-opus-4-6** | Orchestration, deobfuscation, synthesis |
| Light model | **claude-sonnet-4-6** | Triage, lookups, formatting |
| Frontend | Next.js 14 + shadcn/ui + Tailwind | Web interface |
| Backend API | FastAPI (Python 3.12) | REST + WebSocket |
| Database | **MongoDB Atlas** | Cases, IOCs, knowledge base, agents |
| Cache / Queue | Redis | Job queue, rate limiting, caching |
| Sandbox | Docker (Kali Linux base) | Isolated analysis container |
| Analysis tools | strings, FLOSS, capa, YARA, Ghidra | 50+ tools |
| Threat Intel | 15+ sources (parallel queries) | IOC enrichment |
| Deployment | Docker Compose / Kubernetes | Scalable orchestration |

---

## Quickstart

### Prerequisites
- Python 3.10+
- Node.js 20+
- Docker (for Redis and MongoDB containers)
- ElectronHub API key (`ek-...` from https://electronhub.ai)

### 1. Clone & configure
```bash
git clone https://github.com/your-org/sentinelhive.git
cd sentinelhive
cp config/.env.example .env
# Edit .env — minimum required values below
```

### 2. Minimum `.env` to get started
```env
ELECTRONHUB_API_KEY=ek-your-key-here
ELECTRONHUB_BASE_URL=https://api.electronhub.ai/v1
AI_MODEL_HEAVY=claude-opus-4-6
AI_MODEL_LIGHT=claude-sonnet-4-6

MONGODB_URI=mongodb://localhost:27017/sentinelhive
MONGODB_DB_NAME=sentinelhive

REDIS_URL=redis://localhost:6379/0
```

### 3. Install & Launch
```bash
# Linux / macOS / Git Bash
./setup.sh install      # create venv, install Python + Node deps
./setup.sh services     # start Redis + MongoDB via Docker
./setup.sh dev          # start API (8080) + UI (3000) + Celery worker

# Windows PowerShell
.\setup.ps1 install
.\setup.ps1 services
.\setup.ps1 dev
```

Or with Docker Compose:
```bash
docker compose up -d
open http://localhost:3000
```

### 4. First analysis
```bash
# API
curl -X POST http://localhost:8080/api/v1/analyze \
  -F "file=@samples/6108674530.JS.malicious"

# Or drag-and-drop at http://localhost:3000
```

### Key Features

- **Checkpoint & resume** — Analysis progress is saved after each phase. If the server restarts, incomplete analyses resume from where they left off automatically.
- **Streaming LLM** — All AI calls use streaming to avoid Cloudflare proxy timeouts, with truncated JSON repair for robustness.
- **Live WebSocket feed** — Real-time agent activity with event replay for late-joining clients, auto-reconnect, and REST polling fallback.
- **Cross-platform** — Full support for Linux, macOS, and Windows (with automatic `--reload` disable on Windows).

---

## Repository Structure

```
sentinelhive/
├── README.md
├── config/
│   └── .env.example              ← All environment variables documented
├── docker/
│   ├── Dockerfile.sandbox        ← Kali-based isolated analysis container
│   ├── Dockerfile.api            ← FastAPI backend
│   ├── Dockerfile.ui             ← Next.js frontend
│   └── compose.yaml
├── agents/
│   ├── base.py                   ← BaseAgent + ElectronHub client
│   ├── director/                 ← Hive Director  (claude-opus-4-6)
│   ├── triage/                   ← Triage Agent   (claude-sonnet-4-6)
│   ├── reverse_engineer/         ← RE Agent       (claude-opus-4-6)
│   ├── behavioral/               ← Behavioral     (claude-sonnet-4-6)
│   ├── intel/                    ← Threat Intel   (claude-sonnet-4-6)
│   ├── detection/                ← Detection Eng  (claude-sonnet-4-6)
│   └── remediation/              ← Remediation    (claude-sonnet-4-6)
├── tools/
│   ├── static/
│   ├── dynamic/
│   ├── deobfuscation/
│   └── intel/                    ← All 15+ intel source clients
├── sandbox/
│   ├── controller.py
│   └── monitor.py
├── ui/
│   ├── src/app/
│   ├── src/components/
│   └── src/lib/
├── api/
│   ├── routes/
│   ├── services/
│   └── db/                       ← MongoDB Atlas models & queries
└── docs/
    ├── ARCHITECTURE.md
    ├── AGENTS.md
    ├── AI_PROVIDER.md            ← ElectronHub integration guide
    ├── DATABASE.md               ← MongoDB Atlas schema reference
    ├── INTEL_SOURCES.md          ← All 15+ intel sources documented
    ├── TOOLS.md
    ├── API.md
    ├── UI_UX.md
    ├── SANDBOX.md
    ├── DEPLOYMENT.md
    ├── SELF_IMPROVEMENT.md
    └── INNOVATIONS.md
```

---

## License

MIT — see [LICENSE](LICENSE). Built for NextEra Energy AI Cyber Challenge 2026.
