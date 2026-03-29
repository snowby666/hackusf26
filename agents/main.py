import os
import sys
import json
import asyncio
import logging
from datetime import datetime, timezone

logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s [%(name)s] %(levelname)s: %(message)s")
logger = logging.getLogger("sentinelhive")

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if os.path.exists("/opt/sentinelhive"):
    sys.path.insert(0, "/opt/sentinelhive")

from dotenv import load_dotenv
load_dotenv()

from agents.registry import create_swarm
from agents.message_bus import AgentMessage, MessageType


async def run_analysis(case_id: str, sample_path: str, output_dir: str):
    logger.info(f"Starting analysis for case {case_id}")
    logger.info(f"Sample: {sample_path}")

    swarm = create_swarm()
    bus = swarm["_bus"]
    director = swarm["director"]

    results = {"case_id": case_id, "phases": [], "findings": [], "errors": []}

    file_info = {
        "original_name": os.path.basename(sample_path),
        "size_bytes": os.path.getsize(sample_path) if os.path.exists(sample_path) else 0,
        "sha256": case_id,
        "submitted_extension": sample_path.rsplit(".", 1)[-1] if "." in sample_path else "unknown",
    }

    async def on_message(msg):
        results["findings"].append({
            "agent": msg.from_agent,
            "type": msg.msg_type.value if hasattr(msg.msg_type, "value") else str(msg.msg_type),
            "payload": msg.payload,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })
        if msg.msg_type == MessageType.FINDING:
            director.all_findings.append(msg.payload)

    bus.add_listener(on_message)

    async def run_phase(name, phase_num, func, context):
        logger.info(f"Phase {phase_num}: {name}")
        try:
            result = await func(context, case_id)
            results["phases"].append({"phase": phase_num, "name": name, "result": result})
            return result if isinstance(result, dict) else {}
        except Exception as e:
            logger.error(f"{name} failed: {e}", exc_info=True)
            results["errors"].append({"phase": name, "error": str(e)})
            return {}

    # Run all phases sequentially
    triage_result = await run_phase("triage", 1, swarm["triage"].triage, file_info)

    re_ctx = {**file_info, "triage": triage_result}
    re_result = await run_phase("reverse_engineering", 2, swarm["re"].analyze, re_ctx)

    behav_ctx = {**file_info, "triage": triage_result, "re": re_result}
    behav_result = await run_phase("behavioral", 3,
                                    swarm["behavioral"].analyze_behavior, behav_ctx)

    # Intel enrichment with real API calls
    intel_ctx = {**file_info, "triage": triage_result, "re": re_result,
                 "behavioral": behav_result}
    try:
        from tools.intel.orchestrator import enrich_case
        sha256 = file_info.get("sha256", "")
        api_results = await enrich_case(sha256)
        intel_ctx["intel_api_results"] = api_results
        logger.info(f"Intel API enrichment: {len(api_results)} sources queried")
    except Exception as e:
        logger.warning(f"Intel API enrichment failed: {e}")

    intel_result = await run_phase("threat_intel", 4, swarm["intel"].enrich, intel_ctx)

    detect_ctx = {**file_info, "triage": triage_result, "re": re_result,
                  "intel": intel_result, "behavioral": behav_result}
    detect_result = await run_phase("detection", 5,
                                     swarm["detection"].generate_rules, detect_ctx)

    remed_ctx = {**file_info, "triage": triage_result, "re": re_result,
                 "behavioral": behav_result, "intel": intel_result}
    remed_result = await run_phase("remediation", 6,
                                    swarm["remediation"].create_runbook, remed_ctx)

    # Synthesis
    logger.info("Phase 7: Director Synthesis")
    try:
        report = await director.synthesize_report(case_id)
        results["report"] = report
        logger.info("Final report synthesized")
    except Exception as e:
        logger.error(f"Report synthesis failed: {e}", exc_info=True)
        results["errors"].append({"phase": "synthesis", "error": str(e)})
        report = {}

    results["generated_rules"] = {
        "yara": detect_result.get("yara_rule", ""),
        "sigma": detect_result.get("sigma_rule", ""),
        "kql": detect_result.get("kql_query", ""),
        "splunk": detect_result.get("splunk_query", ""),
    }

    output_file = os.path.join(output_dir, "results.json")
    os.makedirs(output_dir, exist_ok=True)
    with open(output_file, "w") as f:
        json.dump(results, f, indent=2, default=str)

    logger.info(f"Analysis complete. Results written to {output_file}")
    return results


if __name__ == "__main__":
    case_id = os.environ.get("CASE_ID", "test-case")
    sample_path = os.environ.get("SAMPLE_PATH", "/sample")
    output_dir = os.environ.get("OUTPUT_DIR", "/output")

    if len(sys.argv) > 1:
        sample_path = sys.argv[1]
    if len(sys.argv) > 2:
        output_dir = sys.argv[2]

    asyncio.run(run_analysis(case_id, sample_path, output_dir))
