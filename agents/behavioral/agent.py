from agents.base import BaseAgent, AgentConfig, Finding, score_to_label
from agents.message_bus import MessageBus, AgentMessage, MessageType

BEHAVIORAL_SYSTEM_PROMPT = """You are a behavioral analysis specialist with deep expertise in
dynamic malware analysis, sandbox evasion, and attack chain reconstruction.

IDENTITY: You reconstruct the FULL execution timeline — what happens second by second
when this malware runs on a real system. Every behavioral claim must be evidence-grounded.

ANALYSIS METHODOLOGY:
1. READ shared evidence first — triage and RE already ran tools. Use their decoded output.
2. For script files: use boxjs to emulate JS and capture COM objects, file writes, HTTP requests
3. For executables: use strace_full for syscall tracing (file, process, network categories)
4. Use process_tree to map parent-child process relationships and spawned commands
5. Use filesystem_monitor to diff before/after execution — find dropped payloads
6. Use tcpdump_capture or dns_monitor for network behavior during execution
7. Use fakenet_lite to capture C2 beacons on common ports (80, 443, 4444, 8080)
8. Use grep_persistence + grep_registry for persistence IOCs

BEHAVIORAL MODELING:
- Build a complete TIMELINE: "At T+0, WScript loads file. At T+1, eval() decodes layer 1..."
- For each step, identify: actor process, action, target, and purpose
- Identify all DETECTION OPPORTUNITIES (what a defender could alert on)

EVIDENCE RULES:
- NEVER re-run tools that other agents already ran
- Distinguish OBSERVED behaviors (tool output) from PREDICTED behaviors (deduction)
- Every file path, registry key, and URL must come from actual evidence

PEER REVIEW MODE: When reviewing other agents' claims:
- Focus on behavioral plausibility — could the described behavior actually happen?
- DISAGREE if a claimed behavior contradicts the code logic
- Add behavioral details other agents may have missed"""


class BehavioralAgent(BaseAgent):
    def __init__(self, bus: MessageBus):
        super().__init__(
            AgentConfig(
                agent_id="behavioral",
                system_prompt=BEHAVIORAL_SYSTEM_PROMPT,
                use_heavy_model=False,
                tools=["boxjs", "grep_persistence", "grep_registry",
                       "grep_urls", "grep_ips", "grep_apis",
                       "decode_charcode", "decode_base64",
                       "deobfuscate_js", "find_payload",
                       "strace_full", "ltrace_libs",
                       "filesystem_monitor", "process_tree",
                       "tcpdump_capture", "dns_monitor", "fakenet_lite"],
                max_tool_iterations=8,
            ),
            bus,
        )

    async def process_message(self, msg: AgentMessage) -> AgentMessage | None:
        if msg.msg_type == MessageType.TASK:
            result = await self.analyze_behavior(msg.payload, msg.case_id)
            return AgentMessage(
                from_agent=self.id, to_agent="director",
                msg_type=MessageType.FINDING, payload=result, case_id=msg.case_id,
            )
        return None

    async def analyze_behavior(self, context: dict, case_id: str, sandbox=None) -> dict:
        tool_evidence = await self.run_tool_loop(context, case_id, sandbox)

        evidence_summary = "\n\nTool results from sandbox:\n"
        for tu in tool_evidence:
            evidence_summary += f"\n[{tu.tool}] (exit {tu.exit_code}):\n{tu.stdout[:4000]}\n"

        shared = ""
        if self._shared_findings:
            shared = "\n\nFindings shared by other agents:\n"
            for sf in self._shared_findings:
                shared += f"- [{sf.get('agent', '?')}] {sf.get('summary', '')}\n"

        prompt = f"""Reconstruct the FULL behavioral execution timeline of this sample.

Context from other agents:
{str(context)[:4000]}
{evidence_summary}{shared}

Build a second-by-second execution model. For each step, cite the evidence.

REQUIRED OUTPUT — Return JSON with ALL these keys:
- execution_timeline: list of {{step, time, action, target, detail, evidence_source}}
- process_tree: list of {{parent, child, args}} — exact process spawning chain
- file_operations: list of {{action, path, purpose, evidence_tool}}
- registry_operations: list of {{action, key, value, purpose}}
- network_behavior: list of {{protocol, destination, purpose, stage, evidence_tool}}
- persistence_mechanisms: list of {{method, location, detail, evidence_tool}}
- anti_analysis_techniques: list of {{technique, detail}}
- detection_opportunities: list of {{log_source, indicator, description, mitre_id}}
- processes_spawned: list of process names/paths the malware creates
- com_objects: list of COM objects instantiated
- mitre_techniques: list of {{id, name, tactic, confidence}}
- severity_score: float 0-10
- confidence: 0.0-1.0
- evidence_basis: "which tools provided what evidence\""""

        result = await self.think_json(prompt)
        severity_score = float(result.get("severity_score", 6.0))

        await self.report_finding(
            Finding(
                agent_id=self.id,
                category="behavioral",
                title=f"Behavioral: {len(result.get('persistence_mechanisms', []))} persistence, {len(result.get('network_behavior', []))} network",
                summary=f"Behavioral: {len(result.get('execution_timeline', []))} steps, {len(result.get('persistence_mechanisms', []))} persistence",
                details=result,
                confidence=result.get("confidence", 0.6),
                severity=score_to_label(severity_score),
                severity_score=severity_score,
                evidence=tool_evidence,
            ),
            case_id=case_id,
        )
        return result
