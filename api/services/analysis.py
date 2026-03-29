import uuid
from datetime import datetime, timezone
from api.db.connection import get_db

async def create_case(file_name: str, file_size: int, file_hash: str, priority: str = "normal", tags: list[str] = None) -> dict:
    db = get_db()
    case_id = f"SH-{datetime.now(timezone.utc).strftime('%Y')}-{uuid.uuid4().hex[:4].upper()}"
    case = {
        "_id": case_id,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "completed_at": None,
        "status": "queued",
        "duration_seconds": None,
        "file": {
            "original_name": file_name,
            "size_bytes": file_size,
            "sha256": file_hash,
            "md5": None,
            "ssdeep": None,
            "true_type": None,
            "submitted_extension": file_name.rsplit(".", 1)[-1] if "." in file_name else None,
            "stored_path": None,
        },
        "verdict": None,
        "obfuscation": None,
        "infection_chain": [],
        "iocs": {"file_paths": [], "registry_keys": [], "domains": [], "ips": [], "hashes": [], "mutexes": []},
        "mitre_techniques": [],
        "intel_results": {},
        "generated_rules": {},
        "remediation": {},
        "agent_log": [],
        "phase_results": {},
        "model_usage": {},
        "tags": tags or [],
        "feedback": None,
        "priority": priority,
    }
    await db.cases.insert_one(case)
    return case

async def update_case(case_id: str, updates: dict, unset_fields: list[str] | None = None) -> bool:
    db = get_db()
    ops: dict = {"$set": updates} if updates else {}
    if unset_fields:
        ops["$unset"] = {f: "" for f in unset_fields}
    if not ops:
        return False
    result = await db.cases.update_one({"_id": case_id}, ops)
    return result.modified_count > 0

async def append_agent_log(case_id: str, agent: str, message: str):
    db = get_db()
    entry = {"agent": agent, "ts": datetime.now(timezone.utc).isoformat(), "msg": message}
    await db.cases.update_one({"_id": case_id}, {"$push": {"agent_log": entry}})

async def get_case(case_id: str) -> dict | None:
    db = get_db()
    return await db.cases.find_one({"_id": case_id})

async def list_cases(severity: str = None, family: str = None, status: str = None, tag: str = None, page: int = 1, per_page: int = 20) -> list[dict]:
    db = get_db()
    query = {}
    if severity:
        query["verdict.severity"] = severity
    if family:
        query["verdict.family"] = family
    if status:
        query["status"] = status
    if tag:
        query["tags"] = tag
    cursor = db.cases.find(query).sort("created_at", -1).skip((page - 1) * per_page).limit(per_page)
    return await cursor.to_list(length=per_page)

async def submit_feedback(case_id: str, feedback: dict) -> str:
    db = get_db()
    fb_id = f"FB-{case_id}-{uuid.uuid4().hex[:3].upper()}"
    feedback_doc = {
        "_id": fb_id,
        "case_id": case_id,
        "submitted_at": datetime.now(timezone.utc).isoformat(),
        "incorporated": False,
        **feedback,
    }
    await db.feedback.insert_one(feedback_doc)
    await db.cases.update_one({"_id": case_id}, {"$set": {"feedback": fb_id}})
    return fb_id

async def delete_case(case_id: str) -> bool:
    db = get_db()
    result = await db.cases.delete_one({"_id": case_id})
    if result.deleted_count:
        await db.feedback.delete_many({"case_id": case_id})
        await db.iocs.update_many({"case_ids": case_id}, {"$pull": {"case_ids": case_id}})
    return result.deleted_count > 0


async def delete_cases_bulk(case_ids: list[str]) -> int:
    db = get_db()
    result = await db.cases.delete_many({"_id": {"$in": case_ids}})
    if result.deleted_count:
        await db.feedback.delete_many({"case_id": {"$in": case_ids}})
        await db.iocs.update_many({"case_ids": {"$in": case_ids}}, {"$pullAll": {"case_ids": case_ids}})
    return result.deleted_count


async def store_ioc(ioc_type: str, value: str, case_id: str, families: list[str] = None, severity: str = "MEDIUM"):
    db = get_db()
    doc_id = f"{ioc_type}:{value}"
    await db.iocs.update_one(
        {"_id": doc_id},
        {
            "$set": {"type": ioc_type, "value": value, "severity": severity, "last_seen": datetime.now(timezone.utc).isoformat()},
            "$addToSet": {"case_ids": case_id, "families": {"$each": families or []}},
            "$setOnInsert": {"first_seen": datetime.now(timezone.utc).isoformat(), "tags": [], "intel_hits": {}},
        },
        upsert=True,
    )
