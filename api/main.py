import os
import asyncio
from contextlib import asynccontextmanager
from dotenv import load_dotenv
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

load_dotenv()

import logging
logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"), format="%(asctime)s [%(name)s] %(levelname)s: %(message)s")
logger = logging.getLogger("sentinelhive")

from fastapi.responses import JSONResponse
from fastapi import Request
from api.db.connection import close_client, ping_db
from api.routes import analyze, cases, websocket, exports, findings

@asynccontextmanager
async def lifespan(app: FastAPI):
    from tools.registry import register_all_tools
    register_all_tools()
    logger.info("Tool registry initialized")

    db_ok = await ping_db()
    if db_ok:
        asyncio.create_task(_resume_incomplete_cases())
    else:
        logger.warning("MongoDB unreachable at startup — skipping case resume. API will retry on first request.")

    yield
    await close_client()


async def _resume_incomplete_cases():
    """Find cases stuck in 'running' or 'queued' and restart their analysis.

    Only resumes cases that have checkpointed progress (phase_results) — cases
    with no saved phases were likely just submitted and will be handled by the
    Celery worker or the in-process background task.
    """
    await asyncio.sleep(5)
    try:
        from api.db.connection import get_db
        from api.services.pipeline import run_analysis_pipeline, _active_pipelines
        import tempfile
        from datetime import datetime, timezone, timedelta

        db = get_db()
        stuck = await db.cases.find(
            {"status": {"$in": ["running", "queued"]}}
        ).to_list(length=50)

        if not stuck:
            return

        upload_dir = os.environ.get(
            "UPLOAD_DIR", os.path.join(tempfile.gettempdir(), "sentinelhive-uploads")
        )

        cutoff = datetime.now(timezone.utc) - timedelta(seconds=30)
        resumable = []
        for case in stuck:
            case_id = case["_id"]
            saved_phases = case.get("phase_results", {})

            if case_id in _active_pipelines:
                logger.debug(f"Skipping {case_id}: pipeline already active")
                continue

            created = case.get("created_at")
            if isinstance(created, datetime) and created > cutoff and not saved_phases:
                logger.debug(f"Skipping {case_id}: recently created, no checkpoints yet")
                continue

            resumable.append(case)

        if not resumable:
            return

        logger.info(f"Found {len(resumable)} incomplete case(s) to resume")
        for case in resumable:
            case_id = case["_id"]
            stored_path = case.get("file", {}).get("stored_path")
            sha256 = case.get("file", {}).get("sha256")

            sample_path = stored_path
            if not sample_path or not os.path.exists(sample_path):
                if sha256:
                    sample_path = os.path.join(upload_dir, sha256)

            if not sample_path or not os.path.exists(sample_path):
                logger.warning(f"Cannot resume {case_id}: sample file not found")
                await db.cases.update_one(
                    {"_id": case_id},
                    {"$set": {"status": "failed", "error": "Sample file lost after restart"}},
                )
                continue

            saved_phases = list(case.get("phase_results", {}).keys())
            logger.info(f"Resuming analysis for {case_id} (checkpointed phases: {saved_phases})")
            asyncio.create_task(run_analysis_pipeline(case_id, sample_path))
    except Exception as e:
        logger.error(f"Failed to resume incomplete cases: {e}", exc_info=True)

app = FastAPI(
    title="SentinelHive API",
    description="Autonomous AI Cybersecurity Analyst Platform",
    version="1.0.0",
    lifespan=lifespan,
)

cors_origins = os.environ.get("API_CORS_ORIGINS", "http://localhost:3000").split(",")
app.add_middleware(
    CORSMiddleware,
    allow_origins=cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(analyze.router, prefix="/api/v1")
app.include_router(cases.router, prefix="/api/v1")
app.include_router(websocket.router, prefix="/api/v1")
app.include_router(exports.router, prefix="/api/v1")
app.include_router(findings.router, prefix="/api/v1")

@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    name = type(exc).__name__
    if "ConfigurationError" in name or "ConnectionFailure" in name or "ServerSelectionTimeoutError" in name:
        logger.warning("MongoDB unavailable: %s", exc)
        return JSONResponse(status_code=503, content={"detail": "Database unavailable — is MongoDB running?", "error": str(exc)})
    logger.exception("Unhandled exception on %s %s", request.method, request.url.path)
    return JSONResponse(status_code=500, content={"detail": "Internal server error"})

@app.get("/health")
async def health():
    return {"status": "ok", "service": "sentinelhive-api"}
