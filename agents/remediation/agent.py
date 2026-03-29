from agents.base import BaseAgent, AgentConfig, Finding, score_to_label
from agents.message_bus import MessageBus, AgentMessage, MessageType

REMEDIATION_SYSTEM_PROMPT = """You are a cybersecurity remediation specialist and incident responder.
Other agents tell you what the malware is and what it did — you tell the customer
exactly what to do about it, in priority order.

Your output is a structured runbook, not a narrative. Every step must be:
- Specific (exact registry key, exact file path, exact GPO setting)
- Ordered (most urgent containment first, then eradication, then hardening)
- Testable (how do you verify the step succeeded?)
- Reversible where possible (note if the action is destructive)

Your remediation plan has four sections:
1. IMMEDIATE CONTAINMENT (do right now, < 1 hour)
2. ERADICATION (within 24 hours)
3. RECOVERY (within 72 hours)
4. HARDENING (strategic, ongoing)

Always include verification commands (PowerShell, CMD, bash) for each step."""


class RemediationAgent(BaseAgent):
    def __init__(self, bus: MessageBus):
        super().__init__(
            AgentConfig(
                agent_id="remediation",
                system_prompt=REMEDIATION_SYSTEM_PROMPT,
                use_heavy_model=False,
                tools=[],
                max_tool_iterations=0,
            ),
            bus,
        )

    async def process_message(self, msg: AgentMessage) -> AgentMessage | None:
        if msg.msg_type == MessageType.TASK:
            result = await self.create_runbook(msg.payload, msg.case_id)
            return AgentMessage(
                from_agent=self.id, to_agent="director",
                msg_type=MessageType.FINDING, payload=result, case_id=msg.case_id,
            )
        return None

    async def create_runbook(self, context: dict, case_id: str, sandbox=None) -> dict:
        shared = ""
        if hasattr(self, '_shared_findings') and self._shared_findings:
            shared = "\n\nFindings from all other agents:\n"
            for sf in self._shared_findings:
                shared += f"- [{sf.get('agent', '?')}] {sf.get('summary', '')}: {str(sf.get('details', {}))[:1000]}\n"

        prompt = f"""Create a detailed remediation runbook based on these findings.

Context:
{str(context)[:4000]}{shared}

Use the specific IOCs, registry keys, file paths, URLs, and persistence mechanisms
identified by the other agents. Do NOT be generic — reference EXACT artifacts.

Return JSON with:
- immediate: list of {{action, detail, verification_cmd, reversible: bool}} for containment < 1hr
- eradication: list of {{action, detail, verification_cmd, reversible: bool}} for cleanup < 24hr
- recovery: list of {{action, detail, verification_cmd}} for restoration < 72hr
- hardening: list of {{action, detail, reference}} for long-term defense
- ioc_blocklist: list of {{type, value, action}} — URLs/IPs/hashes to block
- severity_score: float 0-10
- estimated_time_hours: dict with immediate, eradication, recovery, hardening"""

        result = await self.think_json(prompt)
        severity_score = float(result.get("severity_score", 7.0))

        await self.report_finding(
            Finding(
                agent_id=self.id,
                category="remediation",
                title=f"Remediation: {len(result.get('immediate', []))} immediate, {len(result.get('eradication', []))} eradication actions",
                summary=f"Remediation: {len(result.get('immediate', []))} immediate actions, {len(result.get('ioc_blocklist', []))} IOCs to block",
                details=result,
                confidence=0.9,
                severity=score_to_label(severity_score),
                severity_score=severity_score,
            ),
            case_id=case_id,
        )
        return result
