import logging
from datetime import datetime, timezone
from api.db.connection import get_db

logger = logging.getLogger(__name__)


async def apply_feedback(case_id: str, feedback: dict) -> str:
    """Process analyst feedback and update findings accordingly."""
    db = get_db()

    if feedback.get("verdict_correct") is False:
        actual = feedback.get("actual_family", "")
        if actual:
            await db.cases.update_one(
                {"_id": case_id},
                {"$set": {"feedback_correction.family": actual}},
            )

    finding_corrections = feedback.get("finding_corrections", [])
    for fc in finding_corrections:
        finding_id = fc.get("finding_id")
        new_status = fc.get("status")
        if finding_id and new_status:
            from api.services.findings import update_finding_status
            await update_finding_status(finding_id, new_status,
                                        note=fc.get("note", "From case feedback"))

    missed_iocs = feedback.get("missed_iocs", [])
    if missed_iocs:
        await db.cases.update_one(
            {"_id": case_id},
            {"$set": {"feedback_correction.missed_iocs": missed_iocs}},
        )

    fp_iocs = feedback.get("false_positive_iocs", [])
    if fp_iocs:
        await db.cases.update_one(
            {"_id": case_id},
            {"$set": {"feedback_correction.false_positive_iocs": fp_iocs}},
        )

    return case_id


async def get_agent_accuracy(agent_id: str) -> dict:
    """Calculate accuracy metrics for an agent based on finding feedback."""
    db = get_db()
    pipeline = [
        {"$match": {"agent_id": agent_id}},
        {"$group": {
            "_id": "$agent_id",
            "total": {"$sum": 1},
            "confirmed": {"$sum": {"$cond": [{"$eq": ["$status", "confirmed"]}, 1, 0]}},
            "fp": {"$sum": {"$cond": [{"$eq": ["$status", "false_positive"]}, 1, 0]}},
            "wont_fix": {"$sum": {"$cond": [{"$eq": ["$status", "wont_fix"]}, 1, 0]}},
            "avg_severity": {"$avg": "$severity_score"},
            "avg_confidence": {"$avg": "$confidence"},
        }},
    ]
    results = await db.findings.aggregate(pipeline).to_list(length=1)
    if not results:
        return {"agent_id": agent_id, "total": 0, "accuracy": 0, "fp_rate": 0}

    r = results[0]
    reviewed = r["confirmed"] + r["fp"] + r["wont_fix"]
    accuracy = r["confirmed"] / reviewed if reviewed > 0 else 0
    fp_rate = r["fp"] / r["total"] if r["total"] > 0 else 0

    return {
        "agent_id": agent_id,
        "total": r["total"],
        "confirmed": r["confirmed"],
        "false_positives": r["fp"],
        "accuracy": round(accuracy, 3),
        "fp_rate": round(fp_rate, 3),
        "avg_severity": round(r.get("avg_severity", 0), 1),
        "avg_confidence": round(r.get("avg_confidence", 0), 2),
    }


async def get_relevant_feedback(case_id: str) -> str:
    """Load patterns from past feedback to inject into agent system prompts.

    Looks at recent feedback, FP patterns, and common corrections to build
    a short context string that helps agents avoid repeating past mistakes.
    """
    try:
        db = get_db()

        fp_findings = await db.findings.find(
            {"status": "false_positive"},
            {"agent_id": 1, "category": 1, "title": 1, "severity_label": 1},
        ).sort("updated_at", -1).limit(20).to_list(length=20)

        corrections = await db.cases.find(
            {"feedback_correction": {"$exists": True}},
            {"feedback_correction": 1, "verdict.family": 1},
        ).sort("created_at", -1).limit(10).to_list(length=10)

        if not fp_findings and not corrections:
            return ""

        parts = []

        if fp_findings:
            fp_summary: dict[str, list[str]] = {}
            for f in fp_findings:
                agent = f.get("agent_id", "unknown")
                fp_summary.setdefault(agent, []).append(f.get("title", ""))
            parts.append("Common false positive patterns from past analyses:")
            for agent, titles in fp_summary.items():
                parts.append(f"  Agent '{agent}' FPs: {', '.join(titles[:3])}")

        if corrections:
            parts.append("Recent analyst corrections:")
            for c in corrections[:5]:
                fc = c.get("feedback_correction", {})
                if fc.get("family"):
                    parts.append(f"  Family corrected to: {fc['family']} (was: {c.get('verdict', {}).get('family', '?')})")
                missed = fc.get("missed_iocs", [])
                if missed:
                    parts.append(f"  Missed IOCs: {', '.join(missed[:3])}")

        return "\n".join(parts)

    except Exception as e:
        logger.debug(f"Failed to load feedback context: {e}")
        return ""


async def generate_prompt_addenda(agent_id: str) -> str:
    """Generate agent-specific prompt additions from feedback patterns.

    Called periodically or on-demand to update agent behavior based on
    accumulated analyst corrections.
    """
    try:
        db = get_db()

        fp_findings = await db.findings.find(
            {"agent_id": agent_id, "status": "false_positive"},
            {"title": 1, "category": 1, "severity_score": 1},
        ).sort("updated_at", -1).limit(30).to_list(length=30)

        if len(fp_findings) < 3:
            return ""

        categories: dict[str, int] = {}
        for f in fp_findings:
            cat = f.get("category", "unknown")
            categories[cat] = categories.get(cat, 0) + 1

        worst_cat = max(categories, key=categories.get) if categories else ""
        fp_rate_text = f"{len(fp_findings)} false positives found"

        addendum = (
            f"IMPORTANT: You have a history of {fp_rate_text}. "
            f"The category '{worst_cat}' has the most FPs ({categories.get(worst_cat, 0)}). "
            f"Be more conservative in this category — raise your evidence threshold "
            f"before flagging findings as high-severity."
        )

        await db.agents.update_one(
            {"_id": agent_id},
            {
                "$set": {
                    "prompt_addenda_auto": addendum,
                    "addenda_updated_at": datetime.now(timezone.utc).isoformat(),
                },
            },
            upsert=True,
        )

        return addendum

    except Exception as e:
        logger.debug(f"Failed to generate prompt addenda for {agent_id}: {e}")
        return ""
