import json
from agents.base import BaseAgent, AgentConfig, Finding, score_to_label
from agents.message_bus import MessageBus, AgentMessage, MessageType

INTEL_SYSTEM_PROMPT = """You are a threat intelligence analyst. You connect malware artifacts to threat actors,
campaigns, and the broader attack ecosystem.

Given IOCs and behavioral patterns from other agents, your job is to:
1. Search threat intel databases for matching indicators
2. Attribute to known threat groups when evidence supports it
3. Map TTPs to MITRE ATT&CK techniques and sub-techniques
4. Identify campaign patterns (naming conventions, infrastructure, delivery methods)
5. Assess the strategic motivation (financial / espionage / disruption / hacktivism)
6. Predict likely next stages if the initial access succeeds
7. Identify other samples in the knowledge base that share this actor's fingerprint

For attribution, be conservative. Say "consistent with TA570" not "definitely TA570"
unless you have multiple high-confidence corroborating indicators.

Always provide MITRE ATT&CK IDs for every identified technique.
Always provide confidence scores and your evidence chain.
For ICS/OT-adjacent targets (energy, water, manufacturing), escalate severity one level."""


class IntelAgent(BaseAgent):
    def __init__(self, bus: MessageBus):
        super().__init__(
            AgentConfig(
                agent_id="intel",
                system_prompt=INTEL_SYSTEM_PROMPT,
                use_heavy_model=False,
                tools=[],
            ),
            bus,
        )

    async def process_message(self, msg: AgentMessage) -> AgentMessage | None:
        if msg.msg_type == MessageType.TASK:
            result = await self.enrich(msg.payload, msg.case_id)
            return AgentMessage(
                from_agent=self.id, to_agent="director",
                msg_type=MessageType.FINDING, payload=result, case_id=msg.case_id,
            )
        return None

    async def enrich(self, context: dict, case_id: str, sandbox=None) -> dict:
        intel_api = context.get("intel_api_results", {})
        intel_summary = ""
        if intel_api:
            for source, data in intel_api.items():
                if data.get("found"):
                    intel_summary += f"\n- {source}: {json.dumps(data.get('data', {}), default=str)[:300]}"

        prompt = f"""Perform threat intelligence enrichment on these findings.

Context from analysis:
{json.dumps(context, default=str)[:3000]}

{f'Real-time intel API results:{intel_summary}' if intel_summary else 'No external intel API results available.'}

Analyze the IOCs and behavioral patterns. Return JSON with:
attribution (dict with group, confidence, evidence), mitre_techniques (list of {{id, tactic, name, confidence}}),
campaign_info (dict), strategic_motivation, predicted_next_stages (list),
related_cases (list), intel_sources_consulted (list), severity_score (float 0-10), confidence (0.0-1.0)."""

        result = await self.think_json(prompt)
        severity_score = float(result.get("severity_score", 7.0))
        mitre_ids = [t.get("id", "") for t in result.get("mitre_techniques", [])]

        await self.report_finding(
            Finding(
                agent_id=self.id,
                category="threat_intel",
                title=f"Intel: {result.get('attribution', {}).get('group', 'Unknown')} attribution",
                summary=f"Intel: {result.get('attribution', {}).get('group', 'Unknown')} attribution",
                details=result,
                confidence=result.get("confidence", 0.5),
                severity=score_to_label(severity_score),
                severity_score=severity_score,
                mitre_ids=mitre_ids,
            ),
            case_id=case_id,
        )
        return result
