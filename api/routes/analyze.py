import hashlib
import os
import asyncio
import logging
import tempfile
import aiofiles
from fastapi import APIRouter, UploadFile, File, Form, HTTPException, BackgroundTasks
from api.services.analysis import create_case

logger = logging.getLogger(__name__)
router = APIRouter()

UPLOAD_DIR = os.environ.get("UPLOAD_DIR", os.path.join(tempfile.gettempdir(), "sentinelhive-uploads"))


ARCHIVE_EXTENSIONS = {".zip", ".rar", ".7z", ".gz", ".tar", ".tgz", ".bz2"}


def _is_archive(filename: str) -> bool:
    lower = filename.lower()
    return any(lower.endswith(ext) for ext in ARCHIVE_EXTENSIONS)


async def _start_analysis_background(case_id: str, sample_path: str):
    from api.services.pipeline import run_analysis_pipeline
    logger.info(f"Running analysis in-process for {case_id}")
    await run_analysis_pipeline(case_id, sample_path)


@router.post("/analyze", status_code=202)
async def analyze_file(
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...),
    priority: str = Form("normal"),
    tags: str = Form(""),
    archive_password: str = Form(""),
):
    if file.size and file.size > 50 * 1024 * 1024:
        raise HTTPException(413, "File too large (max 50MB)")

    os.makedirs(UPLOAD_DIR, exist_ok=True)

    contents = await file.read()
    sha256 = hashlib.sha256(contents).hexdigest()

    file_path = os.path.join(UPLOAD_DIR, sha256)
    async with aiofiles.open(file_path, "wb") as f:
        await f.write(contents)

    tag_list = [t.strip() for t in tags.split(",") if t.strip()] if tags else []

    case = await create_case(
        file_name=file.filename or "unknown",
        file_size=len(contents),
        file_hash=sha256,
        priority=priority,
        tags=tag_list,
    )

    case_id = case["_id"]
    from api.services.analysis import update_case

    update_data: dict = {"file.stored_path": file_path}
    if archive_password and _is_archive(file.filename or ""):
        update_data["file.archive_password"] = archive_password
        update_data["file.is_archive"] = True
    elif _is_archive(file.filename or ""):
        update_data["file.is_archive"] = True

    await update_case(case_id, update_data)
    background_tasks.add_task(_start_analysis_background, case_id, file_path)

    return {
        "case_id": case_id,
        "status": "queued",
        "estimated_start_seconds": 5,
        "live_url": f"/api/v1/cases/{case_id}/live",
        "poll_url": f"/api/v1/cases/{case_id}",
    }
