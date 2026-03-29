#!/usr/bin/env bash
# ═══════════════════════════════════════════════════════════════
#  SentinelHive — Build & Setup Script (Linux/macOS/WSL)
#  Usage: chmod +x setup.sh && ./setup.sh [command]
#
#  Commands:
#    install    — Install all dependencies (Python + Node)
#    services   — Start Redis + MongoDB via Docker
#    services-stop — Stop Redis + MongoDB containers
#    dev        — Start services + development servers (API + UI)
#    build      — Build production artifacts
#    docker     — Build and start full Docker stack
#    test       — Run test suite
#    init-db    — Initialize MongoDB indexes
#    seed       — Seed YARA rules into database
#    clean      — Remove build artifacts and caches
#    full       — Full setup: install + services + init-db + seed + dev
#    help       — Show this help message
# ═══════════════════════════════════════════════════════════════

set -uo pipefail

ROOT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT_DIR"

RED='\033[0;31m'
GREEN='\033[0;32m'
CYAN='\033[0;36m'
YELLOW='\033[1;33m'
NC='\033[0m'

log()  { echo -e "${GREEN}[SentinelHive]${NC} $1"; }
warn() { echo -e "${YELLOW}[WARNING]${NC} $1"; }
err()  { echo -e "${RED}[ERROR]${NC} $1"; exit 1; }

# Resolve python command — handles Git Bash/MINGW64 on Windows
PYTHON=""
resolve_python() {
    # 1. Check for venv first
    if [ -f "venv/bin/python" ]; then
        PYTHON="$ROOT_DIR/venv/bin/python"
        return
    elif [ -f "venv/Scripts/python.exe" ]; then
        PYTHON="$ROOT_DIR/venv/Scripts/python.exe"
        return
    fi

    # 2. Try standard commands
    for cmd in python3 python; do
        if command -v "$cmd" >/dev/null 2>&1; then
            # Verify it's real Python, not the Windows Store stub
            if "$cmd" --version >/dev/null 2>&1; then
                PYTHON="$cmd"
                return
            fi
        fi
    done

    # 3. Windows-specific: check common install locations
    for winpath in \
        "$LOCALAPPDATA/Programs/Python/Python312/python.exe" \
        "$LOCALAPPDATA/Programs/Python/Python311/python.exe" \
        "$LOCALAPPDATA/Programs/Python/Python310/python.exe" \
        "/c/Users/$USER/AppData/Local/Programs/Python/Python312/python.exe" \
        "/c/Users/$USER/AppData/Local/Programs/Python/Python311/python.exe" \
        "/c/Users/$USER/AppData/Local/Programs/Python/Python310/python.exe" \
        "/c/Python312/python.exe" \
        "/c/Python311/python.exe" \
        "/c/Python310/python.exe"; do
        if [ -f "$winpath" ]; then
            PYTHON="$winpath"
            return
        fi
    done

    # 4. Try py launcher (Windows Python Launcher)
    if command -v py >/dev/null 2>&1; then
        PYTHON="py -3"
        return
    fi

    err "Python 3.10+ is required. Install from https://python.org"
}

activate_venv() {
    if [ -f "venv/bin/activate" ]; then
        source venv/bin/activate
    elif [ -f "venv/Scripts/activate" ]; then
        source venv/Scripts/activate
    fi
}

# ── Check prerequisites ──────────────────────────────────────
check_prereqs() {
    log "Checking prerequisites..."
    resolve_python

    command -v node >/dev/null 2>&1 || err "Node.js 20+ is required"
    command -v npm >/dev/null 2>&1  || err "npm is required"

    log "  Python: $($PYTHON --version 2>&1)"
    log "  Node:   $(node --version)"
    log "  npm:    $(npm --version)"

    if command -v docker >/dev/null 2>&1; then
        log "  Docker: $(docker --version | head -1)"
    else
        warn "Docker not found — Docker commands will not work"
    fi
}

# ── Environment setup ─────────────────────────────────────────
setup_env() {
    if [ ! -f ".env" ]; then
        if [ -f "config/.env.example" ]; then
            cp config/.env.example .env
            log "Created .env from config/.env.example"
            warn "Edit .env and add your API keys before running the app"
        fi
    else
        log ".env already exists"
    fi
}

# ── Python dependencies ───────────────────────────────────────
install_python() {
    log "Installing Python dependencies..."
    resolve_python

    if [ ! -d "venv" ]; then
        $PYTHON -m venv venv 2>/dev/null && log "  Created virtual environment" || warn "  venv creation failed, using system Python"
    fi

    activate_venv
    resolve_python

    $PYTHON -m pip install --upgrade pip -q 2>/dev/null
    if ! $PYTHON -m pip install -r requirements.txt; then
        err "pip install failed — check errors above"
    fi
    log "  Python dependencies installed"
}

# ── Node.js dependencies ─────────────────────────────────────
install_node() {
    log "Installing Node.js dependencies..."
    cd "$ROOT_DIR/ui"
    npm ci --silent 2>/dev/null || npm install --silent
    log "  Node dependencies installed"
    cd "$ROOT_DIR"
}

# ── Install all ───────────────────────────────────────────────
cmd_install() {
    check_prereqs
    setup_env
    install_python
    install_node
    log "All dependencies installed successfully!"
}

# ── Docker services (Redis + MongoDB) ─────────────────────────
cmd_services() {
    command -v docker >/dev/null 2>&1 || err "Docker is required to start services"

    log "Starting infrastructure services via Docker..."

    # Redis
    if docker ps --format '{{.Names}}' | grep -q '^sentinelhive-redis$'; then
        log "  Redis already running"
    else
        docker rm -f sentinelhive-redis >/dev/null 2>&1 || true
        docker run -d \
            --name sentinelhive-redis \
            -p 6379:6379 \
            --restart unless-stopped \
            redis:7-alpine \
            redis-server --appendonly yes --loglevel verbose --save 60 1
        log "  Redis started on :6379 (verbose logging)"
    fi

    # MongoDB (only if MONGODB_URI points to localhost)
    MONGO_URI=$(grep "^MONGODB_URI=" .env 2>/dev/null | cut -d= -f2-)
    if echo "$MONGO_URI" | grep -q "localhost\|127\.0\.0\.1"; then
        if docker ps --format '{{.Names}}' | grep -q '^sentinelhive-mongo$'; then
            log "  MongoDB already running"
        else
            docker rm -f sentinelhive-mongo >/dev/null 2>&1 || true
            docker run -d \
                --name sentinelhive-mongo \
                -p 27017:27017 \
                -v sentinelhive-mongo-data:/data/db \
                --restart unless-stopped \
                mongo:7 \
                >/dev/null 2>&1
            log "  MongoDB started on :27017"
        fi
    else
        log "  MongoDB: using remote URI (Atlas), skipping local container"
    fi

    # ChromaDB (Knowledge Base)
    if docker ps --format '{{.Names}}' 2>/dev/null | grep -q '^sentinelhive-chromadb$'; then
        log "  ChromaDB already running"
    else
        docker rm -f sentinelhive-chromadb >/dev/null 2>&1 || true
        docker run -d \
            --name sentinelhive-chromadb \
            -p 8100:8000 \
            -v sentinelhive-chroma-data:/chroma/chroma \
            -e IS_PERSISTENT=TRUE \
            -e ANONYMIZED_TELEMETRY=FALSE \
            -e LOG_LEVEL=DEBUG \
            --restart unless-stopped \
            chromadb/chroma:latest
        log "  ChromaDB started on :8100 (debug logging)"
    fi

    log "Services ready!"
}

cmd_services_stop() {
    log "Stopping infrastructure services..."
    docker rm -f sentinelhive-redis >/dev/null 2>&1 && log "  Redis stopped" || log "  Redis was not running"
    docker rm -f sentinelhive-mongo >/dev/null 2>&1 && log "  MongoDB stopped" || log "  MongoDB was not running"
    docker rm -f sentinelhive-chromadb >/dev/null 2>&1 && log "  ChromaDB stopped" || log "  ChromaDB was not running"
    log "Services stopped!"
}

# ── Development servers ───────────────────────────────────────
cmd_dev() {
    setup_env
    cmd_services
    activate_venv
    resolve_python

    # Build sandbox image if Docker is available and image is missing
    if command -v docker >/dev/null 2>&1; then
        if ! docker image inspect sentinelhive/sandbox:latest >/dev/null 2>&1; then
            log "Building sandbox Docker image (first time)..."
            docker build -f docker/Dockerfile.sandbox -t sentinelhive/sandbox:latest . 2>&1 | tail -1
            log "  Sandbox image built"
        fi
    fi

    log "Starting development servers..."

    export PYTHONPATH="$ROOT_DIR"

    log "Starting Celery worker..."
    $PYTHON -m celery -A api.worker.celery_app worker --loglevel=info --pool=solo -Q analysis,default &
    WORKER_PID=$!

    log "Starting API server on :8080..."
    RELOAD_FLAG="--reload"
    case "$(uname -s)" in
        CYGWIN*|MINGW*|MSYS*) RELOAD_FLAG="" ;;
    esac
    $PYTHON -m uvicorn api.main:app --host 0.0.0.0 --port 8080 $RELOAD_FLAG &
    API_PID=$!

    log "Starting UI dev server on :3000..."
    # Sync NEXT_PUBLIC_* vars from root .env into ui/.env.local so Next.js picks them up
    grep "^NEXT_PUBLIC_" "$ROOT_DIR/.env" > "$ROOT_DIR/ui/.env.local" 2>/dev/null || true
    cd "$ROOT_DIR/ui"
    npm run dev &
    UI_PID=$!
    cd "$ROOT_DIR"

    log ""
    log "  API:    http://localhost:8080"
    log "  UI:     http://localhost:3000"
    log "  Docs:   http://localhost:8080/docs"
    log "  Worker: Celery (PID $WORKER_PID)"
    log ""
    log "Press Ctrl+C to stop all servers"

    trap "kill $API_PID $UI_PID $WORKER_PID 2>/dev/null; exit 0" INT TERM
    wait
}

# ── Build production ──────────────────────────────────────────
cmd_build() {
    log "Building production artifacts..."

    log "Building Next.js UI..."
    cd "$ROOT_DIR/ui"
    npm run build
    cd "$ROOT_DIR"
    log "  UI build complete"

    if command -v docker >/dev/null 2>&1; then
        log "Building Docker images..."
        docker build -f docker/Dockerfile.api -t sentinelhive/api:latest .
        docker build -f docker/Dockerfile.ui -t sentinelhive/ui:latest .
        docker build -f docker/Dockerfile.sandbox -t sentinelhive/sandbox:latest .
        log "  Docker images built"
    else
        warn "Docker not available, skipping image builds"
    fi

    log "Build complete!"
}

# ── Docker stack ──────────────────────────────────────────────
cmd_docker() {
    command -v docker >/dev/null 2>&1 || err "Docker is required"

    setup_env
    log "Building and starting Docker stack..."

    cd "$ROOT_DIR/docker"
    docker compose up --build -d
    cd "$ROOT_DIR"

    log "Docker stack started!"
    log "  UI:   http://localhost:3000"
    log "  API:  http://localhost:8080"
    log "  Docs: http://localhost:8080/docs"
}

# ── Tests ─────────────────────────────────────────────────────
cmd_test() {
    activate_venv
    resolve_python
    export PYTHONPATH="$ROOT_DIR"
    log "Running tests..."
    $PYTHON -m pytest tests/ -v --tb=short
    log "Tests complete!"
}

# ── Initialize MongoDB ────────────────────────────────────────
cmd_init_db() {
    activate_venv
    resolve_python
    export PYTHONPATH="$ROOT_DIR"
    log "Initializing MongoDB indexes..."
    $PYTHON -m scripts.init_mongodb
    log "MongoDB initialized!"
}

# ── Seed YARA rules ──────────────────────────────────────────
cmd_seed() {
    activate_venv
    resolve_python
    export PYTHONPATH="$ROOT_DIR"
    log "Seeding YARA rules..."
    $PYTHON -m scripts.seed_yara_rules
    log "YARA rules seeded!"
}

# ── Clean ─────────────────────────────────────────────────────
cmd_clean() {
    log "Cleaning build artifacts..."
    rm -rf venv __pycache__ .pytest_cache
    rm -rf ui/.next ui/node_modules
    find . -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null || true
    find . -type f -name "*.pyc" -delete 2>/dev/null || true
    log "Clean complete!"
}

# ── Full setup ────────────────────────────────────────────────
cmd_full() {
    cmd_install
    echo ""
    cmd_services
    echo ""
    if grep -q "MONGODB_URI=mongodb" .env 2>/dev/null; then
        cmd_init_db
        cmd_seed
    else
        warn "MONGODB_URI not configured — skipping database initialization"
        warn "Edit .env and run: ./setup.sh init-db && ./setup.sh seed"
    fi
    echo ""
    cmd_dev
}

# ── Help ──────────────────────────────────────────────────────
cmd_help() {
    echo -e "${CYAN}SentinelHive — Autonomous AI Cybersecurity Analyst Platform${NC}"
    echo ""
    echo "Usage: ./setup.sh [command]"
    echo ""
    echo "Commands:"
    echo "  install        Install all dependencies (Python + Node)"
    echo "  services       Start Redis + MongoDB via Docker"
    echo "  services-stop  Stop Redis + MongoDB containers"
    echo "  dev            Start services + dev servers (API + UI)"
    echo "  build          Build production artifacts (UI + Docker images)"
    echo "  docker         Build and start full Docker Compose stack"
    echo "  test           Run the test suite"
    echo "  init-db        Initialize MongoDB indexes"
    echo "  seed           Seed YARA rules into database"
    echo "  clean          Remove build artifacts and caches"
    echo "  full           Full setup: install + services + init-db + seed + dev"
    echo "  help           Show this help message"
    echo ""
    echo "Quick start:"
    echo "  1. ./setup.sh install"
    echo "  2. Edit .env with your API keys"
    echo "  3. ./setup.sh dev"
}

# ── Main ──────────────────────────────────────────────────────
case "${1:-help}" in
    install)        cmd_install ;;
    services)       cmd_services ;;
    services-stop)  cmd_services_stop ;;
    dev)            cmd_dev ;;
    build)          cmd_build ;;
    docker)         cmd_docker ;;
    test)           cmd_test ;;
    init-db)        cmd_init_db ;;
    seed)           cmd_seed ;;
    clean)          cmd_clean ;;
    full)           cmd_full ;;
    help|*)         cmd_help ;;
esac
