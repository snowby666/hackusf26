# 🚀 SentinelHive — Deployment Guide

## Local Development — Quick Start (setup scripts)

The fastest way to get running locally. Works on both **Linux/macOS** (`setup.sh`) and **Windows** (`setup.ps1`).

### Prerequisites
- Python 3.10+
- Node.js 20+
- Docker (for Redis, MongoDB, and ChromaDB containers)
- ElectronHub API key (`ek-...` from https://electronhub.ai)

### 1. Setup & Install
```bash
# Linux / macOS / Git Bash
./setup.sh install      # creates venv, installs Python + Node deps
./setup.sh services     # starts Redis + MongoDB + ChromaDB via Docker

# Windows PowerShell
.\setup.ps1 install
.\setup.ps1 services
```

### 2. Configure Environment
Edit `.env` with your keys:
```env
ELECTRONHUB_API_KEY=ek-your-key-here
ELECTRONHUB_BASE_URL=https://api.electronhub.ai/v1
AI_MODEL_HEAVY=claude-opus-4-6
AI_MODEL_LIGHT=claude-sonnet-4-6

MONGODB_URI=mongodb://localhost:27017/sentinelhive
MONGODB_DB_NAME=sentinelhive

REDIS_URL=redis://localhost:6379/0

CHROMADB_HOST=localhost
CHROMADB_PORT=8100
```

### 3. Run Development Servers
```bash
./setup.sh dev          # starts API (port 8080) + UI (port 3000) + Celery worker
.\setup.ps1 dev         # same for Windows
```

### 4. Other Commands
```bash
./setup.sh test         # run pytest
./setup.sh build        # production build
./setup.sh services-stop  # stop Redis + MongoDB + ChromaDB containers
```

### 5. Access
- Web UI: http://localhost:3000
- API: http://localhost:8080
- API Docs (Swagger): http://localhost:8080/docs

### Windows Notes
- `uvicorn --reload` is **disabled** on Windows due to multiprocessing spawn issues (`PermissionError: [WinError 5]`). Restart the dev server manually after code changes.
- The setup script detects Windows (Cygwin/MinGW/MSYS in Bash, or native PowerShell) and adjusts automatically.

---

## Local Development (Docker Compose)

For a fully containerized setup:

### Prerequisites
- Docker 24+ and Docker Compose v2
- MongoDB Atlas account (free M0 tier) or local MongoDB
- ElectronHub API key (`ek-...` from https://electronhub.ai)

### 1. Environment Setup
```bash
git clone https://github.com/your-org/sentinelhive.git
cd sentinelhive
cp config/.env.example .env
```

**Minimum `.env` to run locally:**
```env
ELECTRONHUB_API_KEY=ek-your-key-here
ELECTRONHUB_BASE_URL=https://api.electronhub.ai/v1
AI_MODEL_HEAVY=claude-opus-4-6
AI_MODEL_LIGHT=claude-sonnet-4-6

MONGODB_URI=mongodb://localhost:27017/sentinelhive
MONGODB_DB_NAME=sentinelhive

REDIS_URL=redis://redis:6379/0
API_SECRET_KEY=change-me-in-production
API_PORT=8080
```

### 2. Build Sandbox Image
```bash
docker build -f docker/Dockerfile.sandbox -t sentinelhive/sandbox:latest .
docker run --rm sentinelhive/sandbox:latest which yara strings capa floss
```

### 3. Start the Stack
```bash
docker compose up -d
docker compose ps
docker compose logs -f api
```

### 4. Initialize MongoDB Indexes
```bash
docker compose exec api python -m scripts.init_mongodb
docker compose exec api python -m scripts.seed_yara_rules
```

### 5. Access
- Web UI: http://localhost:3000
- API: http://localhost:8080
- API Docs: http://localhost:8080/docs

---

## Docker Compose Stack (`compose.yaml`)

```yaml
version: "3.9"

services:

  ui:
    build:
      context: .
      dockerfile: docker/Dockerfile.ui
    ports: ["3000:3000"]
    environment:
      - NEXT_PUBLIC_API_URL=http://api:8080/api/v1
      - NEXT_PUBLIC_WS_URL=ws://api:8080/api/v1
    depends_on: [api]

  api:
    build:
      context: .
      dockerfile: docker/Dockerfile.api
    ports: ["8080:8080"]
    env_file: .env
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock  # sandbox spawning
      - uploads:/data/uploads
      - outputs:/data/outputs
    depends_on: [redis]

  worker:
    build:
      context: .
      dockerfile: docker/Dockerfile.api
    command: celery -A app.worker worker --loglevel=info --concurrency=4
    env_file: .env
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - uploads:/data/uploads
      - outputs:/data/outputs
    depends_on: [redis]
    deploy:
      replicas: 2

  redis:
    image: redis:7-alpine
    volumes: [redisdata:/data]

  # MongoDB Atlas is cloud-hosted — no local container needed.
  # For fully offline dev, uncomment:
  # mongo:
  #   image: mongo:7
  #   ports: ["27017:27017"]
  #   volumes: [mongodata:/data/db]
  #   Then set MONGODB_URI=mongodb://mongo:27017/sentinelhive

volumes:
  redisdata:
  uploads:
  outputs:
```

---

## Sandbox Dockerfile (`docker/Dockerfile.sandbox`)

```dockerfile
FROM kalilinux/kali-rolling@sha256:<pinned_digest>

RUN apt-get update && apt-get install -y --no-install-recommends \
    binutils file xxd strace ltrace tcpdump \
    inotify-tools procps lsof \
    python3 python3-pip nodejs npm gcc make \
    && rm -rf /var/lib/apt/lists/*

# Analysis tools + MongoDB async driver + OpenAI SDK (for ElectronHub)
RUN pip3 install --no-cache-dir \
    floss yara-python capa pefile \
    oletools pdfminer.six volatility3 \
    motor httpx openai

COPY tools/  /opt/sentinelhive/tools/
COPY agents/ /opt/sentinelhive/agents/
RUN pip3 install --no-cache-dir -r /opt/sentinelhive/agents/requirements.txt

RUN useradd -m -u 1000 -s /bin/bash analyst
USER analyst
WORKDIR /home/analyst
ENTRYPOINT ["python3", "/opt/sentinelhive/agents/main.py"]
```

---

## MongoDB Atlas Setup

### Step-by-step
1. Go to https://cloud.mongodb.com → create free M0 cluster
2. Create a database user → save credentials
3. Allowlist your IP (use `0.0.0.0/0` for dev)
4. Database → Connect → Drivers → Python → copy URI
5. Append `/sentinelhive` as the database name
6. Paste full string into `MONGODB_URI` in `.env`

### Initialize indexes (run once)
```python
# scripts/init_mongodb.py
import asyncio, os
from motor.motor_asyncio import AsyncIOMotorClient

async def init():
    client = AsyncIOMotorClient(os.environ["MONGODB_URI"])
    db = client[os.environ.get("MONGODB_DB_NAME", "sentinelhive")]

    await db.cases.create_index([("created_at", -1)])
    await db.cases.create_index([("verdict.severity", 1)])
    await db.cases.create_index([("verdict.family", 1)])
    await db.cases.create_index([("status", 1)])
    await db.cases.create_index([("tags", 1)])
    await db.cases.create_index([
        ("file.original_name", "text"),
        ("verdict.family", "text"),
        ("tags", "text"),
    ])
    await db.iocs.create_index([("value", 1), ("type", 1)], unique=True)
    await db.iocs.create_index([("last_seen", -1)])
    await db.yara_rules.create_index([("family", 1), ("status", 1)])

    print("Indexes created.")
    client.close()

asyncio.run(init())
```

### Atlas Search (full-text)
In Atlas UI → Search → Create Search Index → select `cases` collection → default index config.

### Atlas Vector Search (semantic similarity)
In Atlas UI → Search → Create Search Index → Vector Search:
- Collection: `cases`
- Field: `embedding`
- Dimensions: `1536`
- Similarity: `cosine`

---

## Production (Kubernetes)

```bash
# Store .env as K8s Secret
kubectl create secret generic sentinelhive-secrets \
  --from-env-file=.env \
  --namespace=sentinelhive
```

```yaml
# k8s/worker-deployment.yaml (abbreviated)
apiVersion: apps/v1
kind: Deployment
metadata:
  name: sentinelhive-worker
spec:
  replicas: 4
  template:
    spec:
      containers:
      - name: worker
        image: sentinelhive/api:latest
        command: ["celery", "-A", "app.worker", "worker"]
        envFrom:
        - secretRef:
            name: sentinelhive-secrets
      - name: dind
        image: docker:24-dind
        securityContext:
          privileged: true
```

### Auto-scaling
```yaml
apiVersion: autoscaling/v2
kind: HorizontalPodAutoscaler
metadata:
  name: sentinelhive-worker-hpa
spec:
  scaleTargetRef:
    apiVersion: apps/v1
    kind: Deployment
    name: sentinelhive-worker
  minReplicas: 2
  maxReplicas: 20
  metrics:
  - type: External
    external:
      metric:
        name: redis_queue_depth
      target:
        type: AverageValue
        averageValue: "5"
```

---

## Auto-Resume on Startup

When the API server starts, it automatically scans for cases with `status: "running"` or `"queued"` and resumes their analysis pipelines. This ensures that in-flight analyses survive server restarts.

**How it works:**
1. During FastAPI lifespan startup, `_resume_incomplete_cases()` is called
2. It queries MongoDB for incomplete cases (up to 50)
3. For each case, it reconstructs the sample file path from `file.stored_path` or `file.sha256`
4. It calls `run_analysis_pipeline()` which internally checks `phase_results` and skips already-completed phases
5. If the sample file is missing (e.g., temp dir was cleaned), the case is marked as `failed`

No manual intervention is required. Completed phase results are preserved — the LLM is only called for phases that hadn't finished.

---

## Security Hardening (Production)

| Risk | Control |
|---|---|
| Leaked `.env` | Use AWS Secrets Manager / K8s Secrets — never commit `.env` |
| Atlas credentials | Enable IP allowlist, least-privilege DB user, enable auditing |
| ElectronHub key | Rotate quarterly, separate keys per environment |
| Docker socket exposure | Only worker pods mount it, never exposed externally |
| Container escape | seccomp + capability drop + network none (see SANDBOX.md) |
| File upload abuse | Size cap (50 MB), MIME validation, ZIP bomb detection |

---

## Monitoring Metrics

Prometheus metrics at `/metrics`:
```
sentinelhive_cases_total{status}
sentinelhive_analysis_duration_seconds
sentinelhive_active_sandboxes
sentinelhive_queue_depth
sentinelhive_electronhub_calls_total{model="claude-opus-4-6"}
sentinelhive_electronhub_calls_total{model="claude-sonnet-4-6"}
sentinelhive_intel_queries_total{source}
sentinelhive_mongodb_ops_total{collection}
```
