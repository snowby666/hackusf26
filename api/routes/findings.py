from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel
from api.services.findings import (
    list_findings,
    get_finding,
    update_finding_status,
    add_analyst_note,
    get_finding_stats,
)

router = APIRouter()


class StatusUpdate(BaseModel):
    status: str
    note: str = ""


class NoteCreate(BaseModel):
    author: str = "analyst"
    text: str


@router.get("/findings")
async def get_findings(
    case_id: str = Query(None),
    status: str = Query(None),
    agent_id: str = Query(None),
    severity_min: float = Query(None),
    page: int = Query(1, ge=1),
    per_page: int = Query(50, ge=1, le=200),
):
    findings = await list_findings(
        case_id=case_id, status=status, agent_id=agent_id,
        severity_min=severity_min, page=page, per_page=per_page,
    )
    return {"findings": findings, "page": page, "per_page": per_page}


@router.get("/findings/stats")
async def findings_stats():
    return await get_finding_stats()


@router.get("/findings/{finding_id}")
async def get_finding_detail(finding_id: str):
    finding = await get_finding(finding_id)
    if not finding:
        raise HTTPException(404, "Finding not found")
    return finding


@router.patch("/findings/{finding_id}")
async def update_finding(finding_id: str, body: StatusUpdate):
    valid = {"open", "in_progress", "confirmed", "false_positive", "wont_fix"}
    if body.status not in valid:
        raise HTTPException(400, f"Invalid status. Must be one of: {valid}")
    ok = await update_finding_status(finding_id, body.status, body.note)
    if not ok:
        raise HTTPException(404, "Finding not found")
    return {"status": "updated", "finding_id": finding_id, "new_status": body.status}


@router.post("/findings/{finding_id}/notes")
async def create_note(finding_id: str, body: NoteCreate):
    ok = await add_analyst_note(finding_id, body.author, body.text)
    if not ok:
        raise HTTPException(404, "Finding not found")
    return {"status": "note_added"}
