from agents.base import BaseAgent, AgentConfig, Finding, score_to_label
from agents.message_bus import MessageBus, AgentMessage, MessageType

DETECTION_SYSTEM_PROMPT = """You are a detection engineering specialist. Your output is rules, not analysis.

CRITICAL: Only use VERIFIED findings from the Gauntlet consensus process.
If a finding was REJECTED during peer review, do NOT write rules for it.

For every confirmed finding, generate:
- YARA rules: unique stable strings from the malware, NOT generic strings
- Sigma rules: for SIEM log-based detection (process creation, registry, network)
- Snort/Suricata rules: for network detection of C2 patterns
- KQL / SPL queries: for Microsoft Sentinel / Splunk

Rule quality: detect the BEHAVIOR at scale, not just this specific sample.
Each rule must include metadata: author, date, family, severity, MITRE IDs.
Each rule must trace back to specific evidence from the analysis.

Use shared findings from RE and Behavioral agents for your rules.
Only run tools if you need additional unique strings for YARA."""


class DetectionAgent(BaseAgent):
    def __init__(self, bus: MessageBus):
        super().__init__(
            AgentConfig(
                agent_id="detection",
                system_prompt=DETECTION_SYSTEM_PROMPT,
                use_heavy_model=False,
                tools=["strings", "grep_apis", "unique_lines",
                       "grep_persistence", "grep_urls",
                       "grep_crypto", "grep_credentials",
                       "import_capability_scan"],
                max_tool_iterations=5,
            ),
            bus,
        )

    async def process_message(self, msg: AgentMessage) -> AgentMessage | None:
        if msg.msg_type == MessageType.TASK:
            result = await self.generate_rules(msg.payload, msg.case_id)
            return AgentMessage(
                from_agent=self.id, to_agent="director",
                msg_type=MessageType.FINDING, payload=result, case_id=msg.case_id,
            )
        return None

    async def generate_rules(self, context: dict, case_id: str, sandbox=None) -> dict:
        tool_evidence = await self.run_tool_loop(context, case_id, sandbox)

        evidence_summary = "\n\nTool results from sandbox:\n"
        for tu in tool_evidence:
            evidence_summary += f"\n[{tu.tool}] (exit {tu.exit_code}):\n{tu.stdout[:2000]}\n"

        shared = ""
        if self._shared_findings:
            shared = "\n\nFindings from parallel agents:\n"
            for sf in self._shared_findings:
                shared += f"- [{sf.get('agent', '?')}] {sf.get('summary', '')}: {str(sf.get('details', {}))[:800]}\n"

        prompt = f"""Generate detection rules based on these analysis findings.

Context:
{str(context)[:5000]}
{evidence_summary}{shared}

Generate complete, production-quality rules using REAL strings and IOCs from the evidence.
Return JSON with:
- yara_rule: string — complete YARA rule with unique strings from THIS sample
- sigma_rule: string — complete Sigma YAML for process/registry/network detection
- kql_query: string — Microsoft Sentinel query
- splunk_query: string — Splunk SPL query
- snort_rule: string — if network indicators present
- rule_metadata: dict with author, family, severity, mitre_ids, description
- estimated_fp_rate: float
- severity_score: float 0-10
- confidence: 0.0-1.0"""

        result = await self.think_json(prompt)
        severity_score = float(result.get("severity_score", 7.0))

        await self.report_finding(
            Finding(
                agent_id=self.id,
                category="detection_rules",
                title="Detection: Generated YARA + Sigma + KQL rules",
                summary="Detection: Generated YARA + Sigma + KQL rules",
                details=result,
                confidence=result.get("confidence", 0.8),
                severity=score_to_label(severity_score),
                severity_score=severity_score,
                evidence=tool_evidence,
            ),
            case_id=case_id,
        )
        return result
