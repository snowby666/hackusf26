import uuid
from datetime import datetime, timezone
from api.db.connection import get_db

VALID_STATUSES = {"open", "in_progress", "confirmed", "false_positive", "wont_fix"}


async def create_finding(
    case_id: str,
    agent_id: str,
    title: str,
    description: str,
    severity_score: float,
    severity_label: str,
    confidence: float,
    category: str = "",
    mitre_ids: list[str] | None = None,
    evidence: list[dict] | None = None,
) -> dict:
    db = get_db()
    short = uuid.uuid4().hex[:4].upper()
    finding_id = f"FIND-{case_id}-{short}"
    doc = {
        "_id": finding_id,
        "case_id": case_id,
        "agent_id": agent_id,
        "title": title,
        "description": description,
        "category": category,
        "severity_score": round(severity_score, 1),
        "severity_label": severity_label,
        "confidence": round(confidence, 2),
        "status": "open",
        "mitre_ids": mitre_ids or [],
        "evidence": evidence or [],
        "analyst_notes": [],
        "created_at": datetime.now(timezone.utc).isoformat(),
        "updated_at": datetime.now(timezone.utc).isoformat(),
    }
    await db.findings.insert_one(doc)
    return doc


async def create_finding_from_payload(case_id: str, agent_id: str, payload: dict) -> dict | None:
    """Convenience wrapper called by the pipeline bus listener."""
    title = payload.get("title") or payload.get("summary", "Finding")
    description = payload.get("summary", "")
    severity_score = float(payload.get("severity_score", 5.0))
    severity_label = payload.get("severity", "MEDIUM")
    confidence = float(payload.get("confidence", 0.5))
    category = payload.get("category", "")
    mitre_ids = payload.get("mitre_ids", [])
    evidence = payload.get("evidence", [])

    return await create_finding(
        case_id=case_id,
        agent_id=agent_id,
        title=title,
        description=description,
        severity_score=severity_score,
        severity_label=severity_label,
        confidence=confidence,
        category=category,
        mitre_ids=mitre_ids,
        evidence=evidence,
    )


async def update_finding_status(finding_id: str, status: str, note: str = "") -> bool:
    if status not in VALID_STATUSES:
        return False
    db = get_db()
    updates: dict = {
        "status": status,
        "updated_at": datetime.now(timezone.utc).isoformat(),
    }
    result = await db.findings.update_one({"_id": finding_id}, {"$set": updates})
    if note:
        await add_analyst_note(finding_id, "system", note)
    return result.modified_count > 0


async def add_analyst_note(finding_id: str, author: str, text: str) -> bool:
    db = get_db()
    entry = {
        "author": author,
        "text": text,
        "ts": datetime.now(timezone.utc).isoformat(),
    }
    result = await db.findings.update_one(
        {"_id": finding_id},
        {"$push": {"analyst_notes": entry}, "$set": {"updated_at": datetime.now(timezone.utc).isoformat()}},
    )
    return result.modified_count > 0


async def list_findings(
    case_id: str | None = None,
    status: str | None = None,
    agent_id: str | None = None,
    severity_min: float | None = None,
    page: int = 1,
    per_page: int = 50,
) -> list[dict]:
    db = get_db()
    query: dict = {}
    if case_id:
        query["case_id"] = case_id
    if status:
        query["status"] = status
    if agent_id:
        query["agent_id"] = agent_id
    if severity_min is not None:
        query["severity_score"] = {"$gte": severity_min}

    cursor = (
        db.findings.find(query)
        .sort("severity_score", -1)
        .skip((page - 1) * per_page)
        .limit(per_page)
    )
    return await cursor.to_list(length=per_page)


async def get_finding(finding_id: str) -> dict | None:
    db = get_db()
    return await db.findings.find_one({"_id": finding_id})


async def get_finding_stats() -> dict:
    db = get_db()
    pipeline = [
        {"$group": {
            "_id": "$status",
            "count": {"$sum": 1},
            "avg_severity": {"$avg": "$severity_score"},
        }},
    ]
    results = await db.findings.aggregate(pipeline).to_list(length=20)
    status_counts = {r["_id"]: r["count"] for r in results}
    total = sum(status_counts.values())
    fp_count = status_counts.get("false_positive", 0)

    agent_pipeline = [
        {"$group": {
            "_id": "$agent_id",
            "total": {"$sum": 1},
            "fp_count": {"$sum": {"$cond": [{"$eq": ["$status", "false_positive"]}, 1, 0]}},
        }},
    ]
    agent_results = await db.findings.aggregate(agent_pipeline).to_list(length=20)
    agent_fp_rates = {}
    for r in agent_results:
        rate = r["fp_count"] / r["total"] if r["total"] > 0 else 0
        agent_fp_rates[r["_id"]] = {"total": r["total"], "fp_count": r["fp_count"], "fp_rate": round(rate, 3)}

    return {
        "total_findings": total,
        "by_status": status_counts,
        "fp_rate": round(fp_count / total, 3) if total > 0 else 0,
        "agent_fp_rates": agent_fp_rates,
    }
