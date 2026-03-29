from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel
from api.services.analysis import get_case, list_cases, submit_feedback, delete_case, delete_cases_bulk

router = APIRouter()

@router.get("/cases/{case_id}")
async def get_case_report(case_id: str):
    case = await get_case(case_id)
    if not case:
        raise HTTPException(404, "Case not found")
    return case

@router.get("/cases")
async def get_cases(
    severity: str = Query(None),
    family: str = Query(None),
    status: str = Query(None),
    tag: str = Query(None),
    page: int = Query(1, ge=1),
    per_page: int = Query(20, ge=1, le=100),
):
    cases = await list_cases(severity=severity, family=family, status=status, tag=tag, page=page, per_page=per_page)
    return {"cases": cases, "page": page, "per_page": per_page}

@router.delete("/cases/{case_id}")
async def delete_single_case(case_id: str):
    deleted = await delete_case(case_id)
    if not deleted:
        raise HTTPException(404, "Case not found")
    return {"deleted": case_id}


class BulkDeleteRequest(BaseModel):
    case_ids: list[str]


@router.post("/cases/bulk-delete")
async def bulk_delete_cases(body: BulkDeleteRequest):
    if not body.case_ids:
        raise HTTPException(400, "No case IDs provided")
    count = await delete_cases_bulk(body.case_ids)
    return {"deleted_count": count}

@router.post("/feedback/{case_id}")
async def post_feedback(case_id: str, feedback: dict):
    case = await get_case(case_id)
    if not case:
        raise HTTPException(404, "Case not found")

    fb_id = await submit_feedback(case_id, feedback)

    from api.services.feedback import apply_feedback
    await apply_feedback(case_id, feedback)

    return {"feedback_id": fb_id, "status": "accepted"}

@router.get("/knowledge-base/stats")
async def kb_stats():
    from agents.knowledge_base import get_stats
    return await get_stats()


@router.get("/knowledge-base/recent")
async def kb_recent(limit: int = Query(10, ge=1, le=50)):
    from agents.knowledge_base import get_recent_reports
    reports = await get_recent_reports(limit=limit)
    return {"reports": reports, "count": len(reports)}


class KBSearchRequest(BaseModel):
    query: str
    n_results: int = 5
    severity: str | None = None
    family: str | None = None


@router.post("/knowledge-base/search")
async def kb_search(body: KBSearchRequest):
    from agents.knowledge_base import query_similar
    if not body.query or len(body.query.strip()) < 2:
        raise HTTPException(400, "Query must be at least 2 characters")
    results = await query_similar(
        query_text=body.query.strip(),
        n_results=min(body.n_results, 20),
        severity_filter=body.severity,
        family_filter=body.family,
    )
    return {"results": results, "query": body.query, "count": len(results)}

@router.get("/agents/{agent_id}/accuracy")
async def agent_accuracy(agent_id: str):
    from api.services.feedback import get_agent_accuracy
    return await get_agent_accuracy(agent_id)

@router.post("/agents/{agent_id}/refresh-addenda")
async def refresh_agent_addenda(agent_id: str):
    from api.services.feedback import generate_prompt_addenda
    addendum = await generate_prompt_addenda(agent_id)
    return {"agent_id": agent_id, "addendum": addendum, "status": "updated" if addendum else "no_changes"}
