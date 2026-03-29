import os
import json
import asyncio
import logging
from datetime import datetime, timezone

from api.services.analysis import update_case, append_agent_log, get_case, store_ioc
from api.routes.websocket import broadcast_to_case
from agents.registry import create_swarm
from agents.message_bus import MessageType
from agents.knowledge_base import ingest_report, get_context_for_analysis
from sandbox.controller import SandboxController

logger = logging.getLogger(__name__)

_pause_events: dict[str, asyncio.Event] = {}
_abort_flags: dict[str, bool] = {}
_analyst_guidance: dict[str, list[str]] = {}
_active_pipelines: set[str] = set()
_checkpoint_requests: dict[str, dict] = {}
_checkpoint_counts: dict[str, int] = {}

PHASE_NAMES = {
    1: "triage", 2: "re", 3: "behavioral", 4: "intel",
    5: "detection", 6: "remediation", 7: "synthesis",
}
PHASE_NUMBERS = {v: k for k, v in PHASE_NAMES.items()}
MAX_CHECKPOINTS = 3


class CheckpointRewind(Exception):
    def __init__(self, target_phase: int, guidance: str):
        self.target_phase = target_phase
        self.guidance = guidance


def get_pause_event(case_id: str) -> asyncio.Event:
    if case_id not in _pause_events:
        evt = asyncio.Event()
        evt.set()
        _pause_events[case_id] = evt
    return _pause_events[case_id]


def pause_analysis(case_id: str):
    get_pause_event(case_id).clear()


def resume_analysis(case_id: str):
    get_pause_event(case_id).set()


def abort_analysis(case_id: str):
    _abort_flags[case_id] = True
    resume_analysis(case_id)


def add_guidance(case_id: str, guidance: str):
    _analyst_guidance.setdefault(case_id, []).append(guidance)


async def request_checkpoint(case_id: str, target_phase: int, guidance: str):
    """Checkpoint rewind: clear all phase results after target_phase,
    inject guidance, and restart the pipeline from that point."""
    count = _checkpoint_counts.get(case_id, 0) + 1
    if count > MAX_CHECKPOINTS:
        await broadcast_to_case(case_id, {
            "type": "agent_message", "agent": "system",
            "content": f"Maximum checkpoints ({MAX_CHECKPOINTS}) reached. Cannot rewind further.",
        })
        return
    _checkpoint_counts[case_id] = count

    target_name = PHASE_NAMES.get(target_phase, f"phase-{target_phase}")
    logger.info(f"[{case_id}] Checkpoint rewind to phase {target_phase} ({target_name})")

    # Clear the target phase AND all phases after it so they re-run
    phases_to_clear = [name for num, name in PHASE_NAMES.items() if num >= target_phase]
    fields_to_unset = [f"phase_results.{name}" for name in phases_to_clear]
    fields_to_unset.append("phase_results.gauntlet")
    # Only clear gauntlet sub-fields when RE itself is kept (target > 2),
    # otherwise they're already removed with phase_results.re.
    # MongoDB rejects conflicting parent/child paths in the same operation.
    if target_phase > 2:
        fields_to_unset.append("phase_results.re._gauntlet_verified")
        fields_to_unset.append("phase_results.re._gauntlet_rejected")

    await update_case(case_id, {
        "completed_phases": list(range(1, target_phase)),
        "current_phase": max(target_phase - 1, 0),
    }, unset_fields=fields_to_unset)

    # Inject the new guidance
    if guidance:
        add_guidance(case_id, guidance)

    # Broadcast the rewind event
    await broadcast_to_case(case_id, {
        "type": "checkpoint_rewind",
        "target_phase": target_phase,
        "target_name": target_name,
        "guidance": guidance,
        "rewind_count": count,
    })

    # Broadcast agent acknowledgments for phases that will re-run
    for name in phases_to_clear:
        if name == "synthesis":
            continue
        await broadcast_to_case(case_id, {
            "type": "agent_message",
            "agent": name,
            "content": f"Checkpoint acknowledged. Will re-analyze with new guidance: \"{guidance[:200]}\"",
        })

    # Abort the current pipeline — it will be restarted
    _checkpoint_requests[case_id] = {
        "target_phase": target_phase,
        "guidance": guidance,
    }
    _abort_flags[case_id] = True
    resume_analysis(case_id)


async def _check_pause_and_abort(case_id: str):
    evt = get_pause_event(case_id)
    await evt.wait()
    if _abort_flags.get(case_id):
        cp = _checkpoint_requests.get(case_id)
        if cp:
            raise CheckpointRewind(cp["target_phase"], cp["guidance"])
        raise RuntimeError("Analysis aborted by analyst")


async def run_analysis_pipeline(case_id: str, sample_path: str):
    if case_id in _active_pipelines:
        logger.warning(f"Pipeline already active for {case_id}, skipping duplicate start")
        return
    _active_pipelines.add(case_id)
    _is_checkpoint_restart = False

    await update_case(case_id, {"status": "running"})
    await broadcast_to_case(case_id, {"type": "status", "status": "running"})

    start_time = datetime.now(timezone.utc)
    sandbox = SandboxController()
    sandbox_info = None

    try:
        sandbox_info = await sandbox.spawn_analysis(case_id, sample_path)
        sandboxed = sandbox_info.get("sandboxed", False)
        await update_case(case_id, {"sandbox_info": {"sandboxed": sandboxed, "container": sandbox_info.get("container_name", "")}})
        await broadcast_to_case(case_id, {
            "type": "sandbox_status",
            "sandboxed": sandboxed,
            "container": sandbox_info.get("container_name", ""),
        })

        swarm = create_swarm()
        bus = swarm["_bus"]
        director = swarm["director"]

        async def _interrupt_for_case():
            await _check_pause_and_abort(case_id)

        guidance = _analyst_guidance.get(case_id, [])
        for agent_key in ["triage", "re", "behavioral", "intel", "detection", "remediation"]:
            agent = swarm[agent_key]
            agent.set_interrupt_check(_interrupt_for_case)
            for g in guidance:
                agent.add_analyst_guidance(g)

        feedback_ctx = await _load_feedback_context(case_id)
        if feedback_ctx:
            for agent_key in swarm:
                if agent_key != "_bus" and hasattr(swarm[agent_key], "feedback_context"):
                    swarm[agent_key].feedback_context = feedback_ctx

        parallel_agents = [swarm["re"], swarm["behavioral"], swarm["intel"]]

        async def on_bus_message(msg):
            payload = msg.payload or {}
            action = payload.get("action", "")

            if action in ("tool_call", "tool_result"):
                summary = (f"[{action}] {payload.get('tool', '?')} "
                           f"(iter {payload.get('iteration', '?')}/{payload.get('max_iterations', '?')})")
                if action == "tool_result":
                    summary += f" exit={payload.get('exit_code', '?')} sandboxed={payload.get('sandboxed', '?')}"
            elif action == "peer_review":
                summary = (f"[review] {payload.get('reviews_count', 0)} reviews, "
                           f"{payload.get('disagreements', 0)} disagreements"
                           + (f", {payload.get('new_findings_count', 0)} new findings"
                              if payload.get("new_findings_count") else ""))
            else:
                summary = payload.get("summary", "")
                if not summary:
                    try:
                        summary = json.dumps(payload, default=str)[:200]
                    except Exception:
                        summary = str(payload)[:200]

            try:
                await append_agent_log(case_id, msg.from_agent, summary)
            except Exception as e:
                logger.warning(f"Failed to append agent log: {e}")
            try:
                msg_type = "finding" if msg.msg_type == MessageType.FINDING else "agent_message"
                await broadcast_to_case(case_id, {
                    "type": msg_type,
                    "agent": msg.from_agent,
                    "content": summary,
                    "payload": payload,
                })
            except Exception as e:
                logger.warning(f"Failed to broadcast: {e}")

            if msg.msg_type == MessageType.FINDING:
                director.all_findings.append(msg.payload)
                finding_summary = {
                    "agent": msg.from_agent,
                    "summary": payload.get("summary", ""),
                    "details": payload.get("details", {}),
                }
                for agent in parallel_agents:
                    if agent.id != msg.from_agent:
                        agent.receive_shared_finding(finding_summary)

                try:
                    from api.services.findings import create_finding_from_payload
                    await create_finding_from_payload(case_id, msg.from_agent, msg.payload)
                except Exception:
                    pass

        bus.add_listener(on_bus_message)

        case = await get_case(case_id)
        file_info = case.get("file", {}) if case else {}
        saved = case.get("phase_results", {}) if case else {}
        if saved:
            logger.info(f"Resuming {case_id} with {len(saved)} saved phase(s): {list(saved.keys())}")

        # ═══════════════════════════════════════════════════════════
        # PHASE 0: Archive Extraction (if file is a password-protected archive)
        # ═══════════════════════════════════════════════════════════
        if file_info.get("is_archive") and not saved:
            try:
                archive_password = file_info.get("archive_password")
                original_name = file_info.get("original_name", "unknown.zip")
                await broadcast_to_case(case_id, {
                    "type": "agent_message",
                    "agent": "system",
                    "content": f"Extracting archive {original_name}" + (" (password-protected)" if archive_password else ""),
                })
                extract_result = await sandbox.extract_archive(
                    case_id, original_name, password=archive_password
                )
                if extract_result.get("success"):
                    extracted_name = extract_result.get("primary_name", "")
                    extracted_count = extract_result.get("total_files", 0)
                    file_info["extracted_from_archive"] = True
                    file_info["archive_original_name"] = original_name
                    file_info["extracted_sample_path"] = extract_result["primary_sample"]
                    file_info["extracted_files"] = extract_result.get("extracted_files", [])
                    if extracted_name:
                        file_info["original_name"] = extracted_name
                    await update_case(case_id, {
                        "file.extracted_from_archive": True,
                        "file.archive_original_name": original_name,
                        "file.extracted_sample_path": extract_result["primary_sample"],
                        "file.extracted_files": extract_result.get("extracted_files", [])[:20],
                    })
                    await broadcast_to_case(case_id, {
                        "type": "agent_message",
                        "agent": "system",
                        "content": f"Extracted {extracted_count} file(s) — analyzing: {extracted_name}",
                    })
                    logger.info(f"[{case_id}] Archive extracted: {extracted_count} files, primary: {extracted_name}")
                else:
                    error_msg = extract_result.get("error", "Unknown extraction error")
                    await broadcast_to_case(case_id, {
                        "type": "agent_message",
                        "agent": "system",
                        "content": f"Archive extraction failed: {error_msg}. Analyzing raw archive.",
                    })
                    logger.warning(f"[{case_id}] Archive extraction failed: {error_msg}")
            except Exception as e:
                logger.warning(f"[{case_id}] Archive extraction error (non-fatal): {e}")
                await broadcast_to_case(case_id, {
                    "type": "agent_message",
                    "agent": "system",
                    "content": f"Archive extraction error: {e}. Analyzing raw archive.",
                })

        kb_context = ""
        try:
            kb_context = await get_context_for_analysis(
                file_hash=file_info.get("sha256", ""),
                file_name=file_info.get("original_name", ""),
                file_type=file_info.get("true_type", ""),
            )
            if kb_context:
                logger.info(f"Knowledge base returned context for {case_id} ({len(kb_context)} chars)")
                for agent_key in ["triage", "re", "behavioral", "intel", "detection", "remediation"]:
                    if hasattr(swarm[agent_key], "kb_context"):
                        swarm[agent_key].kb_context = kb_context
        except Exception as e:
            logger.warning(f"Knowledge base query failed (non-fatal): {e}")

        # ═══════════════════════════════════════════════════════════
        # PHASE 1: Triage (sequential — everything else depends on it)
        # ═══════════════════════════════════════════════════════════
        await _check_pause_and_abort(case_id)
        if "triage" in saved and saved["triage"]:
            triage_result = saved["triage"]
            await _replay_saved_phase(case_id, "triage", 1, triage_result)
        else:
            triage_result = await _run_phase(
                case_id, "triage", 1,
                lambda ctx, cid: swarm["triage"].triage(ctx, cid, sandbox=sandbox),
                file_info)

        # ═══════════════════════════════════════════════════════════
        # PHASES 2-4: RE + Behavioral + Intel (PARALLEL)
        # Agents share a tool evidence cache so they don't re-run
        # identical tools. They also share findings in real-time.
        # ═══════════════════════════════════════════════════════════
        await _check_pause_and_abort(case_id)

        # Shared evidence cache: any tool result from one agent is
        # instantly available to all other parallel agents
        shared_evidence: dict = {}

        # Also seed with triage tool evidence if available
        triage_agent = swarm["triage"]
        for tu in triage_agent.tool_history:
            shared_evidence[tu.tool] = tu

        for agent in parallel_agents:
            agent._shared_evidence = shared_evidence

        re_ctx = {**file_info, "triage": triage_result}
        behav_ctx = {**file_info, "triage": triage_result}

        intel_ctx = {**file_info, "triage": triage_result}
        intel_api_results = {}
        try:
            from tools.intel.orchestrator import enrich_case
            sha256 = file_info.get("sha256", "")
            raw_net = triage_result.get("iocs_found", {}).get("ips", [])
            if not isinstance(raw_net, list):
                raw_net = []
            ips = [x.get("ip", x) if isinstance(x, dict) else str(x) for x in raw_net if x]
            intel_api_results = await enrich_case(sha256, ips=ips[:10])
            intel_ctx["intel_api_results"] = intel_api_results
            await update_case(case_id, {"intel_results": intel_api_results})
        except Exception as e:
            logger.warning(f"Intel API enrichment error: {e}")

        async def _run_re():
            if "re" in saved and saved["re"]:
                await _replay_saved_phase(case_id, "re", 2, saved["re"])
                return saved["re"]
            return await _run_phase(
                case_id, "re", 2,
                lambda ctx, cid: swarm["re"].analyze(ctx, cid, sandbox=sandbox),
                re_ctx)

        async def _run_behavioral():
            if "behavioral" in saved and saved["behavioral"]:
                await _replay_saved_phase(case_id, "behavioral", 3, saved["behavioral"])
                return saved["behavioral"]
            return await _run_phase(
                case_id, "behavioral", 3,
                lambda ctx, cid: swarm["behavioral"].analyze_behavior(ctx, cid, sandbox=sandbox),
                behav_ctx)

        async def _run_intel():
            if "intel" in saved and saved["intel"]:
                await _replay_saved_phase(case_id, "intel", 4, saved["intel"])
                return saved["intel"]
            return await _run_phase(
                case_id, "intel", 4,
                lambda ctx, cid: swarm["intel"].enrich(ctx, cid, sandbox=sandbox),
                intel_ctx)

        await broadcast_to_case(case_id, {
            "type": "agent_message",
            "agent": "director",
            "content": "Starting parallel analysis: RE + Behavioral + Intel agents working simultaneously",
        })

        re_result, behav_result, intel_result = await asyncio.gather(
            _run_re(), _run_behavioral(), _run_intel(),
            return_exceptions=True,
        )

        for r in (re_result, behav_result, intel_result):
            if isinstance(r, CheckpointRewind):
                raise r
            if isinstance(r, RuntimeError) and "aborted" in str(r).lower():
                raise r

        if isinstance(re_result, Exception):
            logger.error(f"RE phase failed: {re_result}", exc_info=re_result)
            re_result = {}
        if isinstance(behav_result, Exception):
            logger.error(f"Behavioral phase failed: {behav_result}", exc_info=behav_result)
            behav_result = {}
        if isinstance(intel_result, Exception):
            logger.error(f"Intel phase failed: {intel_result}", exc_info=intel_result)
            intel_result = {}

        # ═══════════════════════════════════════════════════════════
        # PHASE 4.5: THE GAUNTLET — Adversarial Cross-Verification
        # (Inspired by SentinelOne's Adversarial Consensus Engine)
        #
        # Each agent peer-reviews the others' findings as a "skeptical
        # reviewer". Claims must be AGREED or DISAGREED with evidence.
        # Only verified findings proceed to Detection + Remediation.
        # ═══════════════════════════════════════════════════════════
        await _check_pause_and_abort(case_id)
        await broadcast_to_case(case_id, {
            "type": "agent_message",
            "agent": "director",
            "content": "Starting GAUNTLET: Adversarial cross-verification — agents will challenge each other's findings",
        })

        shared_context = _build_shared_context(triage_result, re_result, behav_result, intel_result)

        gauntlet_reviews = {}
        try:
            gauntlet_tasks = [
                swarm["re"].peer_review(shared_context, case_id),
                swarm["behavioral"].peer_review(shared_context, case_id),
            ]
            gauntlet_results = await asyncio.gather(*gauntlet_tasks, return_exceptions=True)

            for result in gauntlet_results:
                if isinstance(result, CheckpointRewind):
                    raise result
                if isinstance(result, RuntimeError) and "aborted" in str(result).lower():
                    raise result

            for agent_id, result in zip(["re", "behavioral"], gauntlet_results):
                if isinstance(result, Exception):
                    logger.warning(f"Gauntlet review by {agent_id} failed: {result}")
                    continue
                gauntlet_reviews[agent_id] = result

            verified, rejected = _apply_consensus(shared_context, gauntlet_reviews)

            await broadcast_to_case(case_id, {
                "type": "agent_message",
                "agent": "director",
                "content": (f"Gauntlet complete: {len(verified)} claims verified, "
                            f"{len(rejected)} claims rejected"),
            })

            re_result["_gauntlet_verified"] = verified
            re_result["_gauntlet_rejected"] = rejected
            behav_result["_gauntlet_verified"] = verified

            await update_case(case_id, {
                "phase_results.re._gauntlet_verified": verified,
                "phase_results.re._gauntlet_rejected": rejected,
                "phase_results.gauntlet": {
                    "verified_count": len(verified),
                    "rejected_count": len(rejected),
                    "reviews": gauntlet_reviews,
                },
            })

        except Exception as e:
            logger.warning(f"Gauntlet phase failed (non-fatal): {e}")

        # ═══════════════════════════════════════════════════════════
        # PHASE 4.7: LLM Deobfuscation Pre-Pass (CASCADE-inspired)
        # Use the LLM itself to decode obfuscation that tools missed
        # ═══════════════════════════════════════════════════════════
        llm_deobfuscation = {}
        try:
            code_snippets = _extract_code_from_evidence(shared_evidence)
            if code_snippets and len(code_snippets) > 50:
                await broadcast_to_case(case_id, {
                    "type": "agent_message",
                    "agent": "re",
                    "content": "Running LLM-powered deobfuscation on extracted code...",
                })
                llm_deobfuscation = await swarm["re"].llm_deobfuscate(code_snippets, case_id)
                if llm_deobfuscation and not llm_deobfuscation.get("error"):
                    re_result["llm_deobfuscation"] = llm_deobfuscation
                    llm_iocs = llm_deobfuscation.get("iocs_extracted", {})
                    if llm_iocs:
                        for key in ["urls", "ips", "domains", "file_paths", "registry_keys"]:
                            existing = re_result.get("iocs_found", {}).get(key, [])
                            new_vals = llm_iocs.get(key, [])
                            if new_vals:
                                re_result.setdefault("iocs_found", {})[key] = list(set(existing + new_vals))
        except Exception as e:
            logger.warning(f"LLM deobfuscation pre-pass failed (non-fatal): {e}")

        # ═══════════════════════════════════════════════════════════
        # PHASES 5-6: Detection + Remediation (PARALLEL)
        # Both depend on all prior results including gauntlet verification
        # ═══════════════════════════════════════════════════════════
        await _check_pause_and_abort(case_id)

        full_ctx = {
            **file_info,
            "triage": triage_result,
            "re": re_result,
            "behavioral": behav_result,
            "intel": intel_result,
        }

        swarm["detection"]._shared_findings = [
            {"agent": "re", "summary": f"RE: {re_result.get('obfuscation_layers', 0)} layers", "details": re_result},
            {"agent": "behavioral", "summary": f"Behavioral: {len(behav_result.get('persistence_mechanisms', []))} persistence", "details": behav_result},
            {"agent": "intel", "summary": f"Intel: {intel_result.get('attribution', {}).get('group', 'Unknown')}", "details": intel_result},
        ]
        swarm["remediation"]._shared_findings = swarm["detection"]._shared_findings

        async def _run_detection():
            if "detection" in saved and saved["detection"]:
                await _replay_saved_phase(case_id, "detection", 5, saved["detection"])
                return saved["detection"]
            return await _run_phase(
                case_id, "detection", 5,
                lambda ctx, cid: swarm["detection"].generate_rules(ctx, cid, sandbox=sandbox),
                full_ctx)

        async def _run_remediation():
            if "remediation" in saved and saved["remediation"]:
                await _replay_saved_phase(case_id, "remediation", 6, saved["remediation"])
                return saved["remediation"]
            return await _run_phase(
                case_id, "remediation", 6,
                lambda ctx, cid: swarm["remediation"].create_runbook(ctx, cid, sandbox=sandbox),
                full_ctx)

        await broadcast_to_case(case_id, {
            "type": "agent_message",
            "agent": "director",
            "content": "Starting parallel generation: Detection rules + Remediation runbook",
        })

        detect_result, remed_result = await asyncio.gather(
            _run_detection(), _run_remediation(),
            return_exceptions=True,
        )

        for r in (detect_result, remed_result):
            if isinstance(r, CheckpointRewind):
                raise r
            if isinstance(r, RuntimeError) and "aborted" in str(r).lower():
                raise r

        if isinstance(detect_result, Exception):
            logger.error(f"Detection phase failed: {detect_result}", exc_info=detect_result)
            detect_result = {}
        if isinstance(remed_result, Exception):
            logger.error(f"Remediation phase failed: {remed_result}", exc_info=remed_result)
            remed_result = {}

        # ═══════════════════════════════════════════════════════════
        # PHASE 7: Director Synthesis (always re-runs)
        # ═══════════════════════════════════════════════════════════
        await _check_pause_and_abort(case_id)
        await update_case(case_id, {"current_phase": 7, "current_phase_name": "synthesis"})
        await broadcast_to_case(case_id, {"type": "phase_start", "phase": "synthesis",
                                           "phase_number": 7})

        gauntlet_summary = ""
        verified_claims = re_result.get("_gauntlet_verified", [])
        rejected_claims = re_result.get("_gauntlet_rejected", [])
        if verified_claims or rejected_claims:
            gauntlet_summary = (f"\n\nGAUNTLET VERIFICATION: {len(verified_claims)} verified, "
                                f"{len(rejected_claims)} rejected")
            for rc in rejected_claims[:5]:
                gauntlet_summary += f"\n  REJECTED: {rc.get('claim', '')} — {rc.get('reason', '')}"

        director.all_findings.extend([
            {"agent": "triage", "summary": f"Triage: {triage_result.get('risk_level', 'N/A')} - {triage_result.get('malware_category', 'unknown')}", "severity": triage_result.get("risk_level", "MEDIUM"), "details": triage_result},
            {"agent": "re", "summary": f"RE: {re_result.get('obfuscation_layers', 0)} layers, {len(re_result.get('decoded_strings', []))} decoded strings", "severity": "HIGH", "details": re_result},
            {"agent": "behavioral", "summary": f"Behavioral: {len(behav_result.get('persistence_mechanisms', []))} persistence, {len(behav_result.get('network_behavior', []))} network indicators", "severity": "HIGH", "details": behav_result},
            {"agent": "intel", "summary": f"Intel: {intel_result.get('attribution', {}).get('group', 'Unknown')}", "severity": "HIGH", "details": intel_result},
            {"agent": "detection", "summary": f"Detection: YARA + Sigma + KQL rules generated", "severity": "HIGH", "details": detect_result},
            {"agent": "remediation", "summary": f"Remediation: {len(remed_result.get('immediate', []))} immediate actions", "severity": "HIGH", "details": remed_result},
        ])

        if llm_deobfuscation and not llm_deobfuscation.get("error"):
            director.all_findings.append({
                "agent": "llm_deobfuscator",
                "summary": f"LLM Deobfuscation: {llm_deobfuscation.get('obfuscation_type', 'unknown')} — {llm_deobfuscation.get('layers_decoded', 0)} layers decoded",
                "severity": "HIGH",
                "details": llm_deobfuscation,
            })

        report = await director.synthesize_report(
            case_id,
            gauntlet_context=gauntlet_summary,
            verified_claims=verified_claims,
            rejected_claims=rejected_claims,
        )

        report = await director.quality_gate(report)

        await update_case(case_id, {
            "completed_phases": list(range(1, 8)),
            "phase_results.synthesis": report,
        })
        await broadcast_to_case(case_id, {"type": "phase_complete", "phase": "synthesis",
                                           "phase_number": 7})

        end_time = datetime.now(timezone.utc)
        duration = (end_time - start_time).total_seconds()

        generated_rules = {
            "yara": detect_result.get("yara_rule", ""),
            "sigma": detect_result.get("sigma_rule", ""),
            "kql": detect_result.get("kql_query", ""),
            "splunk": detect_result.get("splunk_query", ""),
        }

        obfuscation = None
        if re_result.get("obfuscation_layers"):
            obfuscation = {
                "layers": re_result.get("obfuscation_layers", 0),
                "techniques": re_result.get("obfuscation_techniques", []),
                "decoded_strings": re_result.get("decoded_strings", []),
            }

        # Merge executive_summary into the verdict for the UI
        verdict = report.get("verdict", {})
        if isinstance(verdict, dict):
            verdict["executive_summary"] = report.get("executive_summary", "")

        update_data = {
            "status": "complete",
            "completed_at": end_time.isoformat(),
            "duration_seconds": int(duration),
            "verdict": verdict,
            "executive_summary": report.get("executive_summary", ""),
            "infection_chain": report.get("infection_chain", []),
            "mitre_techniques": report.get("mitre_techniques", []),
            "iocs": report.get("iocs", {}),
            "remediation": report.get("remediation", remed_result),
            "generated_rules": generated_rules,
            "obfuscation": obfuscation,
            "confidence_assessment": report.get("confidence_assessment", ""),
        }
        await update_case(case_id, update_data)

        iocs = report.get("iocs", {})
        family = report.get("verdict", {}).get("family")
        severity = report.get("verdict", {}).get("severity", "MEDIUM")
        for ioc_type, values in iocs.items():
            if isinstance(values, list):
                for val in values:
                    if isinstance(val, str) and val:
                        try:
                            await store_ioc(ioc_type, val, case_id,
                                          families=[family] if family else [],
                                          severity=severity)
                        except Exception:
                            pass

        await broadcast_to_case(case_id, {"type": "case_complete",
                                           "verdict": report.get("verdict")})
        logger.info(f"Analysis complete for {case_id} in {duration:.1f}s")

        try:
            completed_case = await get_case(case_id)
            if completed_case:
                await ingest_report(completed_case)
        except Exception as e:
            logger.warning(f"Knowledge base ingestion failed (non-fatal): {e}")

    except CheckpointRewind as cr:
        _is_checkpoint_restart = True
        logger.info(f"[{case_id}] Pipeline interrupted by checkpoint rewind to phase {cr.target_phase}")
        try:
            await sandbox.destroy(case_id)
        except Exception:
            pass

        # Re-clear phases from DB. Agents that finished between the
        # initial clear (in request_checkpoint) and now may have saved
        # their results back, undoing the clear.
        phases_to_clear = [name for num, name in PHASE_NAMES.items() if num >= cr.target_phase]
        fields_to_unset = [f"phase_results.{name}" for name in phases_to_clear]
        fields_to_unset.append("phase_results.gauntlet")
        if cr.target_phase > 2:
            fields_to_unset.append("phase_results.re._gauntlet_verified")
            fields_to_unset.append("phase_results.re._gauntlet_rejected")
        await update_case(case_id, {
            "completed_phases": list(range(1, cr.target_phase)),
            "current_phase": max(cr.target_phase - 1, 0),
            "status": "running",
        }, unset_fields=fields_to_unset)

        case = await get_case(case_id)
        stored_path = case.get("file", {}).get("stored_path", sample_path) if case else sample_path
        asyncio.create_task(run_analysis_pipeline(case_id, stored_path))
        return

    except Exception as e:
        logger.error(f"Analysis pipeline failed for {case_id}: {e}", exc_info=True)
        await update_case(case_id, {"status": "failed"})
        await broadcast_to_case(case_id, {"type": "error", "message": str(e)})
    finally:
        _active_pipelines.discard(case_id)
        if not _is_checkpoint_restart:
            try:
                await sandbox.destroy(case_id)
            except Exception:
                pass
            _pause_events.pop(case_id, None)
            _abort_flags.pop(case_id, None)
            _analyst_guidance.pop(case_id, None)
            _checkpoint_requests.pop(case_id, None)
            _checkpoint_counts.pop(case_id, None)
        else:
            _abort_flags.pop(case_id, None)
            _pause_events.pop(case_id, None)
            _checkpoint_requests.pop(case_id, None)


async def _load_feedback_context(case_id: str) -> str:
    try:
        from api.services.feedback import get_relevant_feedback
        return await get_relevant_feedback(case_id)
    except Exception:
        return ""


async def _run_phase(case_id: str, agent_name: str, phase_num: int, func, context) -> dict:
    await update_case(case_id, {"current_phase": phase_num, "current_phase_name": agent_name})
    await broadcast_to_case(case_id, {"type": "phase_start", "phase": agent_name,
                                       "phase_number": phase_num})
    try:
        result = await func(context, case_id)
        result = result if isinstance(result, dict) else {}
        completed = list(range(1, phase_num + 1))
        await update_case(case_id, {
            "completed_phases": completed,
            f"phase_results.{agent_name}": result,
        })
        await broadcast_to_case(case_id, {"type": "phase_complete", "phase": agent_name,
                                           "phase_number": phase_num})
        return result
    except CheckpointRewind:
        raise
    except Exception as e:
        if isinstance(e, RuntimeError) and "aborted" in str(e).lower():
            raise
        logger.error(f"Phase {phase_num} ({agent_name}) failed: {e}", exc_info=True)
        await update_case(case_id, {
            "completed_phases": list(range(1, phase_num + 1)),
            f"phase_results.{agent_name}": {},
        })
        await broadcast_to_case(case_id, {"type": "phase_complete", "phase": agent_name,
                                           "phase_number": phase_num})
        await broadcast_to_case(case_id, {"type": "error",
                                           "message": f"Phase {agent_name} failed: {e}"})
        return {}


async def _replay_saved_phase(case_id: str, agent_name: str, phase_num: int, result: dict):
    logger.info(f"Skipping phase {phase_num} ({agent_name}) — restored from checkpoint")
    await broadcast_to_case(case_id, {"type": "phase_start", "phase": agent_name,
                                       "phase_number": phase_num})
    await broadcast_to_case(case_id, {"type": "phase_complete", "phase": agent_name,
                                       "phase_number": phase_num})


def _build_shared_context(triage: dict, re: dict, behavioral: dict, intel: dict) -> dict:
    """Build the Shared Context document from all agent findings.

    Modeled after SentinelOne's structured context with three tables:
    Verified Capabilities, Flagged for Review, and Rejected Claims.
    """
    claims = []

    def _add_claim(agent: str, claim: str, confidence: float, evidence_tool: str = "analysis"):
        claims.append({
            "id": len(claims),
            "agent": agent,
            "claim": claim,
            "confidence": confidence,
            "evidence_tool": evidence_tool,
            "consensus": "PENDING",
        })

    risk = triage.get("risk_level", "UNKNOWN")
    category = triage.get("malware_category", "unknown")
    _add_claim("triage", f"Risk level: {risk}, category: {category}", 0.8, "triage_analysis")

    for ioc_type in ["urls", "ips", "domains", "file_paths", "registry_keys", "com_objects"]:
        vals = triage.get("iocs_found", {}).get(ioc_type, [])
        if isinstance(vals, list):
            for v in vals[:5]:
                _add_claim("triage", f"IOC ({ioc_type}): {v}", 0.7, "ioc_extraction")

    for tech in triage.get("obfuscation_techniques", []):
        _add_claim("triage", f"Obfuscation technique: {tech}", 0.6, "static_analysis")

    layers = re.get("obfuscation_layers", 0)
    if layers:
        _add_claim("re", f"Obfuscation has {layers} encoding layers", 0.7, "reverse_engineering")

    for s in re.get("decoded_strings", [])[:10]:
        _add_claim("re", f"Decoded string: {str(s)[:100]}", 0.75, "string_decoding")

    for api in re.get("apis_detected", [])[:10]:
        _add_claim("re", f"API call detected: {api}", 0.8, "api_analysis")

    execution_chain = re.get("execution_chain", "")
    if execution_chain:
        _add_claim("re", f"Execution chain: {str(execution_chain)[:200]}", 0.7, "execution_analysis")

    for mech in behavioral.get("persistence_mechanisms", []):
        _add_claim("behavioral", f"Persistence mechanism: {mech}", 0.75, "behavioral_analysis")

    for net in behavioral.get("network_behavior", []):
        _add_claim("behavioral", f"Network behavior: {net}", 0.7, "network_analysis")

    for proc in behavioral.get("processes_spawned", []):
        _add_claim("behavioral", f"Process spawned: {proc}", 0.8, "process_monitoring")

    attribution = intel.get("attribution", {})
    if isinstance(attribution, dict) and attribution.get("group"):
        _add_claim("intel", f"Attribution: {attribution['group']} (confidence: {attribution.get('confidence', 'low')})", 0.5, "threat_intel")

    for mitre in re.get("mitre_techniques", []):
        if isinstance(mitre, dict):
            tid = mitre.get("id", mitre.get("technique_id", ""))
            _add_claim("re", f"MITRE technique: {tid} — {mitre.get('name', '')}", 0.7, "mitre_mapping")

    return {"claims": claims}


def _apply_consensus(shared_context: dict, reviews: dict) -> tuple[list, list]:
    """Apply AGREE/DISAGREE verdicts to build verified and rejected lists.

    Uses a conservative escalation policy (CORTEX paper): if even one
    reviewer flags DISAGREE, the claim requires extra scrutiny. Claims
    with unanimous AGREE are considered verified.
    """
    claims = shared_context.get("claims", [])
    verified = []
    rejected = []

    review_map: dict[int, list] = {}
    for _agent_id, review_data in reviews.items():
        for r in review_data.get("reviews", []):
            cid = r.get("claim_id", -1)
            review_map.setdefault(cid, []).append(r)

    for claim in claims:
        cid = claim["id"]
        agent_reviews = review_map.get(cid, [])

        if not agent_reviews:
            verified.append(claim)
            continue

        disagree_count = sum(1 for r in agent_reviews if r.get("verdict") == "DISAGREE")
        agree_count = sum(1 for r in agent_reviews if r.get("verdict") == "AGREE")

        if disagree_count > 0 and disagree_count >= agree_count:
            reasons = [r.get("reason", "") for r in agent_reviews if r.get("verdict") == "DISAGREE"]
            rejected.append({
                **claim,
                "consensus": "REJECTED",
                "rejection_reasons": reasons,
                "reason": reasons[0] if reasons else "Insufficient evidence",
            })
        else:
            avg_conf = claim["confidence"]
            adjustments = [r.get("confidence_adjustment", claim["confidence"]) for r in agent_reviews]
            if adjustments:
                avg_conf = sum(adjustments) / len(adjustments)
            verified.append({**claim, "consensus": "VERIFIED", "adjusted_confidence": avg_conf})

    return verified, rejected


def _extract_code_from_evidence(shared_evidence: dict) -> str:
    """Extract code snippets from tool evidence for LLM deobfuscation.

    Looks for the most promising code output from deobfuscation tools,
    find_payload, or unique_lines results.
    """
    best_code = ""

    priority_tools = ["deobfuscate_js", "find_payload", "unique_lines", "strings", "head_text"]
    for tool_name in priority_tools:
        tu = shared_evidence.get(tool_name)
        if tu and tu.stdout:
            candidate = tu.stdout.strip()
            if len(candidate) > len(best_code):
                best_code = candidate

    return best_code[:6000]
