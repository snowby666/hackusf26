import io
import csv
import json
import logging
from datetime import datetime, timezone
from fastapi import APIRouter, HTTPException
from fastapi.responses import JSONResponse, StreamingResponse
from api.services.analysis import get_case

logger = logging.getLogger(__name__)
router = APIRouter()


def _build_stix_bundle(case_data: dict) -> dict:
    """Build a STIX 2.1 bundle from case data."""
    objects = []
    now = datetime.now(timezone.utc).isoformat() + "Z"
    case_id = case_data.get("_id", "unknown")

    malware_id = f"malware--{case_id}"
    verdict = case_data.get("verdict", {})
    objects.append({
        "type": "malware",
        "spec_version": "2.1",
        "id": malware_id,
        "created": now,
        "modified": now,
        "name": verdict.get("family", "Unknown"),
        "description": f"Severity: {verdict.get('severity', 'UNKNOWN')}, Category: {verdict.get('category', 'unknown')}",
        "malware_types": [verdict.get("category", "unknown-malware")],
        "is_family": False,
    })

    file_info = case_data.get("file", {})
    if file_info.get("sha256"):
        obs_id = f"file--{file_info['sha256'][:8]}"
        objects.append({
            "type": "file",
            "spec_version": "2.1",
            "id": obs_id,
            "hashes": {"SHA-256": file_info["sha256"]},
            "name": file_info.get("original_name", ""),
            "size": file_info.get("size_bytes", 0),
        })
        objects.append({
            "type": "relationship",
            "spec_version": "2.1",
            "id": f"relationship--{case_id}-file",
            "created": now,
            "modified": now,
            "relationship_type": "related-to",
            "source_ref": malware_id,
            "target_ref": obs_id,
        })

    iocs = case_data.get("iocs", {})
    for i, ip in enumerate(iocs.get("ips", [])):
        if ip:
            ip_id = f"ipv4-addr--{case_id}-{i}"
            objects.append({
                "type": "ipv4-addr",
                "spec_version": "2.1",
                "id": ip_id,
                "value": ip,
            })
            objects.append({
                "type": "indicator",
                "spec_version": "2.1",
                "id": f"indicator--ip-{case_id}-{i}",
                "created": now,
                "modified": now,
                "name": f"Malicious IP: {ip}",
                "pattern": f"[ipv4-addr:value = '{ip}']",
                "pattern_type": "stix",
                "valid_from": now,
            })

    for i, domain in enumerate(iocs.get("domains", [])):
        if domain:
            objects.append({
                "type": "domain-name",
                "spec_version": "2.1",
                "id": f"domain-name--{case_id}-{i}",
                "value": domain,
            })

    for technique in case_data.get("mitre_techniques", []):
        objects.append({
            "type": "attack-pattern",
            "spec_version": "2.1",
            "id": f"attack-pattern--{technique.get('id', 'unknown')}",
            "created": now,
            "modified": now,
            "name": technique.get("name", ""),
            "external_references": [{
                "source_name": "mitre-attack",
                "external_id": technique.get("id", ""),
            }],
        })

    return {
        "type": "bundle",
        "id": f"bundle--{case_id}",
        "objects": objects,
    }


@router.get("/cases/{case_id}/export/stix")
async def export_stix(case_id: str):
    case = await get_case(case_id)
    if not case:
        raise HTTPException(404, "Case not found")
    bundle = _build_stix_bundle(case)
    return JSONResponse(content=bundle, media_type="application/json",
                       headers={"Content-Disposition": f"attachment; filename={case_id}.stix.json"})


@router.get("/cases/{case_id}/export/iocs")
async def export_iocs_csv(case_id: str):
    case = await get_case(case_id)
    if not case:
        raise HTTPException(404, "Case not found")

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["type", "value", "severity", "family", "case_id"])

    iocs = case.get("iocs", {})
    verdict = case.get("verdict", {})
    for ioc_type, values in iocs.items():
        if isinstance(values, list):
            for val in values:
                if isinstance(val, str) and val:
                    writer.writerow([ioc_type, val, verdict.get("severity", ""),
                                   verdict.get("family", ""), case_id])

    output.seek(0)
    return StreamingResponse(
        io.BytesIO(output.getvalue().encode()),
        media_type="text/csv",
        headers={"Content-Disposition": f"attachment; filename={case_id}-iocs.csv"},
    )


@router.get("/cases/{case_id}/export/yara")
async def export_yara(case_id: str):
    case = await get_case(case_id)
    if not case:
        raise HTTPException(404, "Case not found")
    rule = case.get("generated_rules", {}).get("yara", "")
    if not rule:
        raise HTTPException(404, "No YARA rule generated for this case")
    return StreamingResponse(
        io.BytesIO(rule.encode()),
        media_type="text/plain",
        headers={"Content-Disposition": f"attachment; filename={case_id}.yar"},
    )


@router.get("/cases/{case_id}/export/sigma")
async def export_sigma(case_id: str):
    case = await get_case(case_id)
    if not case:
        raise HTTPException(404, "Case not found")
    rule = case.get("generated_rules", {}).get("sigma", "")
    if not rule:
        raise HTTPException(404, "No Sigma rule generated for this case")
    return StreamingResponse(
        io.BytesIO(rule.encode()),
        media_type="text/yaml",
        headers={"Content-Disposition": f"attachment; filename={case_id}.sigma.yml"},
    )


@router.get("/cases/{case_id}/export/mitre_layer")
async def export_mitre_layer(case_id: str):
    case = await get_case(case_id)
    if not case:
        raise HTTPException(404, "Case not found")

    techniques = case.get("mitre_techniques", [])
    layer = {
        "name": f"SentinelHive - {case_id}",
        "versions": {"attack": "14", "navigator": "4.9", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": f"MITRE ATT&CK techniques for case {case_id}",
        "techniques": [
            {
                "techniqueID": t.get("id", ""),
                "tactic": t.get("tactic", "").lower().replace(" ", "-"),
                "score": int(t.get("confidence", 0.5) * 100),
                "color": "#ff6666" if t.get("confidence", 0) > 0.8 else "#ffcc66",
                "comment": f"Confidence: {t.get('confidence', 0):.0%}",
                "enabled": True,
            }
            for t in techniques
        ],
    }
    return JSONResponse(content=layer,
                       headers={"Content-Disposition": f"attachment; filename={case_id}-mitre-layer.json"})
