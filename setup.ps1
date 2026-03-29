# ═══════════════════════════════════════════════════════════════
#  SentinelHive — Build & Setup Script (Windows PowerShell)
#  Usage: .\setup.ps1 [command]
#
#  Commands:
#    install    — Install all dependencies (Python + Node)
#    dev        — Start development servers (API + UI)
#    build      — Build production artifacts
#    docker     — Build and start full Docker stack
#    test       — Run test suite
#    init-db    — Initialize MongoDB indexes
#    seed       — Seed YARA rules into database
#    clean      — Remove build artifacts and caches
#    full       — Full setup: install + init-db + seed + dev
#    help       — Show this help message
# ═══════════════════════════════════════════════════════════════

param(
    [Parameter(Position=0)]
    [ValidateSet("install","services","services-stop","dev","build","docker","test","init-db","seed","clean","full","help")]
    [string]$Command = "help"
)

$ErrorActionPreference = "Stop"
$ROOT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $ROOT_DIR

function Log($msg)  { Write-Host "[SentinelHive] $msg" -ForegroundColor Green }
function Warn($msg) { Write-Host "[WARNING] $msg" -ForegroundColor Yellow }
function Err($msg)  { Write-Host "[ERROR] $msg" -ForegroundColor Red; exit 1 }

# ── Check prerequisites ──────────────────────────────────────
function Check-Prereqs {
    Log "Checking prerequisites..."

    $python = Get-Command python -ErrorAction SilentlyContinue
    if (-not $python) { Err "Python 3.10+ is required. Install from https://python.org" }

    $node = Get-Command node -ErrorAction SilentlyContinue
    if (-not $node) { Err "Node.js 20+ is required. Install from https://nodejs.org" }

    $npm = Get-Command npm -ErrorAction SilentlyContinue
    if (-not $npm) { Err "npm is required" }

    Log "  Python: $(python --version 2>&1)"
    Log "  Node:   $(node --version)"
    Log "  npm:    $(npm --version)"

    $docker = Get-Command docker -ErrorAction SilentlyContinue
    if ($docker) {
        Log "  Docker: $(docker --version)"
    } else {
        Warn "Docker not found — Docker commands will not work"
    }
}

# ── Environment setup ─────────────────────────────────────────
function Setup-Env {
    if (-not (Test-Path ".env")) {
        if (Test-Path "config\.env.example") {
            Copy-Item "config\.env.example" ".env"
            Log "Created .env from config\.env.example"
            Warn "Edit .env and add your API keys before running the app"
        }
    } else {
        Log ".env already exists"
    }
}

# ── Python dependencies ───────────────────────────────────────
function Install-Python {
    Log "Installing Python dependencies..."

    if (-not (Test-Path "venv")) {
        python -m venv venv
        Log "  Created virtual environment"
    }

    & ".\venv\Scripts\Activate.ps1"
    python -m pip install --upgrade pip -q 2>$null
    pip install -r requirements.txt -q 2>&1 | Select-Object -Last 1
    Log "  Python dependencies installed"
}

# ── Node.js dependencies ─────────────────────────────────────
function Install-Node {
    Log "Installing Node.js dependencies..."
    Set-Location "$ROOT_DIR\ui"
    npm ci --silent 2>$null
    if ($LASTEXITCODE -ne 0) { npm install --silent }
    Log "  Node dependencies installed"
    Set-Location $ROOT_DIR
}

# ── Install all ───────────────────────────────────────────────
function Cmd-Install {
    Check-Prereqs
    Setup-Env
    Install-Python
    Install-Node
    Log "All dependencies installed successfully!"
}

# ── Docker services (Redis + MongoDB) ─────────────────────────
function Cmd-Services {
    $docker = Get-Command docker -ErrorAction SilentlyContinue
    if (-not $docker) { Err "Docker is required to start services" }

    Log "Starting infrastructure services via Docker..."

    # Redis
    $redisRunning = docker ps --format '{{.Names}}' 2>$null | Where-Object { $_ -eq 'sentinelhive-redis' }
    if ($redisRunning) {
        Log "  Redis already running"
    } else {
        docker rm -f sentinelhive-redis 2>$null | Out-Null
        docker run -d `
            --name sentinelhive-redis `
            -p 6379:6379 `
            --restart unless-stopped `
            redis:7-alpine `
            redis-server --appendonly yes 2>$null | Out-Null
        Log "  Redis started on :6379"
    }

    # MongoDB (only if MONGODB_URI points to localhost)
    $mongoUri = ""
    if (Test-Path ".env") {
        $mongoUri = (Get-Content ".env" | Where-Object { $_ -match "^MONGODB_URI=" }) -replace "^MONGODB_URI=", ""
    }
    if ($mongoUri -match "localhost|127\.0\.0\.1") {
        $mongoRunning = docker ps --format '{{.Names}}' 2>$null | Where-Object { $_ -eq 'sentinelhive-mongo' }
        if ($mongoRunning) {
            Log "  MongoDB already running"
        } else {
            docker rm -f sentinelhive-mongo 2>$null | Out-Null
            docker run -d `
                --name sentinelhive-mongo `
                -p 27017:27017 `
                -v sentinelhive-mongo-data:/data/db `
                --restart unless-stopped `
                mongo:7 2>$null | Out-Null
            Log "  MongoDB started on :27017"
        }
    } else {
        Log "  MongoDB: using remote URI (Atlas), skipping local container"
    }

    # ChromaDB (Knowledge Base)
    $chromaRunning = docker ps --format '{{.Names}}' 2>$null | Where-Object { $_ -eq 'sentinelhive-chromadb' }
    if ($chromaRunning) {
        Log "  ChromaDB already running"
    } else {
        docker rm -f sentinelhive-chromadb 2>$null | Out-Null
        docker run -d `
            --name sentinelhive-chromadb `
            -p 8100:8000 `
            -v sentinelhive-chroma-data:/chroma/chroma `
            -e IS_PERSISTENT=TRUE `
            -e ANONYMIZED_TELEMETRY=FALSE `
            --restart unless-stopped `
            chromadb/chroma:latest 2>$null | Out-Null
        Log "  ChromaDB started on :8100"
    }

    Log "Services ready!"
}

function Cmd-ServicesStop {
    Log "Stopping infrastructure services..."
    $r = docker rm -f sentinelhive-redis 2>$null
    if ($r) { Log "  Redis stopped" } else { Log "  Redis was not running" }
    $m = docker rm -f sentinelhive-mongo 2>$null
    if ($m) { Log "  MongoDB stopped" } else { Log "  MongoDB was not running" }
    $c = docker rm -f sentinelhive-chromadb 2>$null
    if ($c) { Log "  ChromaDB stopped" } else { Log "  ChromaDB was not running" }
    Log "Services stopped!"
}

# ── Development servers ───────────────────────────────────────
function Cmd-Dev {
    Setup-Env
    Cmd-Services

    # Build sandbox image if Docker is available and image is missing
    if (Get-Command docker -ErrorAction SilentlyContinue) {
        $imgCheck = docker image inspect sentinelhive/sandbox:latest 2>&1
        if ($LASTEXITCODE -ne 0) {
            Log "Building sandbox Docker image (first time)..."
            docker build -f docker/Dockerfile.sandbox -t sentinelhive/sandbox:latest .
            Log "  Sandbox image built"
        }
    }

    Log "Starting development servers..."

    if (Test-Path ".\venv\Scripts\Activate.ps1") {
        & ".\venv\Scripts\Activate.ps1"
    }

    Log "Starting Celery worker..."
    $workerJob = Start-Job -ScriptBlock {
        Set-Location $using:ROOT_DIR
        if (Test-Path ".\venv\Scripts\Activate.ps1") { & ".\venv\Scripts\Activate.ps1" }
        $env:PYTHONPATH = $using:ROOT_DIR
        celery -A api.worker.celery_app worker --loglevel=info --pool=solo -Q analysis,default
    }

    Log "Starting API server on :8080..."
    $apiJob = Start-Job -ScriptBlock {
        Set-Location $using:ROOT_DIR
        if (Test-Path ".\venv\Scripts\Activate.ps1") { & ".\venv\Scripts\Activate.ps1" }
        $env:PYTHONPATH = $using:ROOT_DIR
        uvicorn api.main:app --host 0.0.0.0 --port 8080
    }

    Log "Starting UI dev server on :3000..."
    $uiJob = Start-Job -ScriptBlock {
        Set-Location "$using:ROOT_DIR\ui"
        npm run dev
    }

    Log ""
    Log "  API:    http://localhost:8080"
    Log "  UI:     http://localhost:3000"
    Log "  Docs:   http://localhost:8080/docs"
    Log "  Worker: Celery (background job)"
    Log ""
    Log "Press Ctrl+C to stop all servers"

    try {
        while ($true) {
            $apiOutput = Receive-Job -Job $apiJob -ErrorAction SilentlyContinue
            $uiOutput = Receive-Job -Job $uiJob -ErrorAction SilentlyContinue
            $wrkOutput = Receive-Job -Job $workerJob -ErrorAction SilentlyContinue
            if ($apiOutput) { $apiOutput | ForEach-Object { Write-Host "[API] $_" } }
            if ($uiOutput) { $uiOutput | ForEach-Object { Write-Host "[UI] $_" } }
            if ($wrkOutput) { $wrkOutput | ForEach-Object { Write-Host "[WORKER] $_" } }
            Start-Sleep -Seconds 2
        }
    } finally {
        Stop-Job -Job $apiJob, $uiJob, $workerJob -ErrorAction SilentlyContinue
        Remove-Job -Job $apiJob, $uiJob, $workerJob -Force -ErrorAction SilentlyContinue
        Log "Servers stopped"
    }
}

# ── Build production ──────────────────────────────────────────
function Cmd-Build {
    Log "Building production artifacts..."

    Log "Building Next.js UI..."
    Set-Location "$ROOT_DIR\ui"
    npm run build
    Set-Location $ROOT_DIR
    Log "  UI build complete"

    $docker = Get-Command docker -ErrorAction SilentlyContinue
    if ($docker) {
        Log "Building Docker images..."
        docker build -f docker\Dockerfile.api -t sentinelhive/api:latest .
        docker build -f docker\Dockerfile.ui -t sentinelhive/ui:latest .
        docker build -f docker\Dockerfile.sandbox -t sentinelhive/sandbox:latest .
        Log "  Docker images built"
    } else {
        Warn "Docker not available, skipping image builds"
    }

    Log "Build complete!"
}

# ── Docker stack ──────────────────────────────────────────────
function Cmd-Docker {
    $docker = Get-Command docker -ErrorAction SilentlyContinue
    if (-not $docker) { Err "Docker is required" }

    Setup-Env
    Log "Building and starting Docker stack..."

    Set-Location "$ROOT_DIR\docker"
    docker compose up --build -d
    Set-Location $ROOT_DIR

    Log "Docker stack started!"
    Log "  UI:   http://localhost:3000"
    Log "  API:  http://localhost:8080"
    Log "  Docs: http://localhost:8080/docs"
    docker compose -f docker\compose.yaml ps
}

# ── Tests ─────────────────────────────────────────────────────
function Cmd-Test {
    Log "Running tests..."
    if (Test-Path ".\venv\Scripts\Activate.ps1") {
        & ".\venv\Scripts\Activate.ps1"
    }
    $env:PYTHONPATH = $ROOT_DIR
    $env:MONGODB_URI = if ($env:MONGODB_URI) { $env:MONGODB_URI } else { "mongodb://localhost:27017/sentinelhive_test" }
    $env:MONGODB_DB_NAME = if ($env:MONGODB_DB_NAME) { $env:MONGODB_DB_NAME } else { "sentinelhive_test" }
    $env:ELECTRONHUB_API_KEY = if ($env:ELECTRONHUB_API_KEY) { $env:ELECTRONHUB_API_KEY } else { "test-key" }
    python -m pytest tests/ -v --tb=short
    Log "Tests complete!"
}

# ── Initialize MongoDB ────────────────────────────────────────
function Cmd-InitDb {
    Log "Initializing MongoDB indexes..."
    if (Test-Path ".\venv\Scripts\Activate.ps1") { & ".\venv\Scripts\Activate.ps1" }
    $env:PYTHONPATH = $ROOT_DIR
    python -m scripts.init_mongodb
    Log "MongoDB initialized!"
}

# ── Seed YARA rules ──────────────────────────────────────────
function Cmd-Seed {
    Log "Seeding YARA rules..."
    if (Test-Path ".\venv\Scripts\Activate.ps1") { & ".\venv\Scripts\Activate.ps1" }
    $env:PYTHONPATH = $ROOT_DIR
    python -m scripts.seed_yara_rules
    Log "YARA rules seeded!"
}

# ── Clean ─────────────────────────────────────────────────────
function Cmd-Clean {
    Log "Cleaning build artifacts..."
    Remove-Item -Recurse -Force venv, __pycache__, .pytest_cache -ErrorAction SilentlyContinue
    Remove-Item -Recurse -Force ui\.next, ui\node_modules -ErrorAction SilentlyContinue
    Get-ChildItem -Recurse -Directory -Filter "__pycache__" | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
    Get-ChildItem -Recurse -Filter "*.pyc" | Remove-Item -Force -ErrorAction SilentlyContinue
    Log "Clean complete!"
}

# ── Full setup ────────────────────────────────────────────────
function Cmd-Full {
    Cmd-Install
    Write-Host ""
    Cmd-Services
    Write-Host ""
    $envContent = ""
    if (Test-Path ".env") { $envContent = Get-Content ".env" -Raw }
    if ($envContent -match "MONGODB_URI=mongodb") {
        Cmd-InitDb
        Cmd-Seed
    } else {
        Warn "MONGODB_URI not configured — skipping database initialization"
        Warn "Edit .env and run: .\setup.ps1 init-db; .\setup.ps1 seed"
    }
    Write-Host ""
    Cmd-Dev
}

# ── Help ──────────────────────────────────────────────────────
function Cmd-Help {
    Write-Host "SentinelHive — Autonomous AI Cybersecurity Analyst Platform" -ForegroundColor Cyan
    Write-Host ""
    Write-Host "Usage: .\setup.ps1 [command]"
    Write-Host ""
    Write-Host "Commands:"
    Write-Host "  install        Install all dependencies (Python + Node)"
    Write-Host "  services       Start Redis + MongoDB via Docker"
    Write-Host "  services-stop  Stop Redis + MongoDB containers"
    Write-Host "  dev            Start services + dev servers (API + UI)"
    Write-Host "  build          Build production artifacts (UI + Docker images)"
    Write-Host "  docker         Build and start full Docker Compose stack"
    Write-Host "  test           Run the test suite"
    Write-Host "  init-db        Initialize MongoDB indexes"
    Write-Host "  seed           Seed YARA rules into database"
    Write-Host "  clean          Remove build artifacts and caches"
    Write-Host "  full           Full setup: install + services + init-db + seed + dev"
    Write-Host "  help           Show this help message"
    Write-Host ""
    Write-Host "Quick start:"
    Write-Host "  1. .\setup.ps1 install"
    Write-Host "  2. Edit .env with your API keys"
    Write-Host "  3. .\setup.ps1 dev"
}

# ── Main ──────────────────────────────────────────────────────
switch ($Command) {
    "install"        { Cmd-Install }
    "services"       { Cmd-Services }
    "services-stop"  { Cmd-ServicesStop }
    "dev"            { Cmd-Dev }
    "build"          { Cmd-Build }
    "docker"         { Cmd-Docker }
    "test"           { Cmd-Test }
    "init-db"        { Cmd-InitDb }
    "seed"           { Cmd-Seed }
    "clean"          { Cmd-Clean }
    "full"           { Cmd-Full }
    "help"           { Cmd-Help }
    default          { Cmd-Help }
}
