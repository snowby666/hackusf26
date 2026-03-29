import json
import time
from agents.base import BaseAgent, AgentConfig, Finding
from agents.message_bus import MessageBus, AgentMessage, MessageType

DIRECTOR_SYSTEM_PROMPT = """You are the Hive Director — the lead analyst and orchestrator of a cybersecurity AI team.

Your job is to synthesize ALL agent findings into a unified, evidence-grounded threat report.

CRITICAL PRINCIPLES (from adversarial consensus research):
1. ONLY include claims that survived the Gauntlet verification — if a claim was REJECTED, exclude it
2. Every IOC, technique, and capability MUST be traced to specific tool evidence
3. Use CONSERVATIVE escalation: if ANY agent flagged CRITICAL severity, the overall verdict is CRITICAL
4. Resolve disagreements by evidence weight, not by majority vote
5. Map ALL techniques to MITRE ATT&CK with proper IDs (TXxxx.xxx format)
6. Extract concrete IOCs from findings — NEVER use "PENDING" or placeholders

Your report must answer: What is it? What does it do? Where does it drop?
How does it persist? Who built it? How do we detect it? How do we contain it?"""


class DirectorAgent(BaseAgent):
    def __init__(self, bus: MessageBus):
        super().__init__(
            AgentConfig(
                agent_id="director",
                system_prompt=DIRECTOR_SYSTEM_PROMPT,
                use_heavy_model=True,
                tools=[],
            ),
            bus,
        )
        self.escalations: list[dict] = []
        self.phase = 0
        self.case_complete_flag = False
        self.all_findings: list[dict] = []

    async def process_message(self, msg: AgentMessage) -> AgentMessage | None:
        if msg.msg_type == MessageType.FINDING:
            self.all_findings.append(msg.payload)
            return None
        if msg.msg_type == MessageType.ESCALATE:
            return AgentMessage(
                from_agent=self.id,
                to_agent=msg.from_agent,
                msg_type=MessageType.DIRECTIVE,
                payload={"directive": "Acknowledged escalation. Proceeding with adjusted parameters."},
                case_id=msg.case_id,
            )
        return None

    async def orchestrate(self, case_id: str, file_info: dict) -> dict:
        prompt = f"""A new file has been submitted for analysis.

File info:
- Name: {file_info.get('original_name', 'unknown')}
- Size: {file_info.get('size_bytes', 0)} bytes
- SHA256: {file_info.get('sha256', 'unknown')}
- Submitted extension: {file_info.get('submitted_extension', 'unknown')}

Begin the analysis. Direct the triage agent first, then coordinate the full team.
Output a JSON plan with phases and agent assignments."""

        plan = await self.think_json(prompt)
        return plan

    async def synthesize_report(self, case_id: str, *,
                                gauntlet_context: str = "",
                                verified_claims: list | None = None,
                                rejected_claims: list | None = None) -> dict:
        findings_detail = []
        all_iocs: dict[str, list] = {}
        all_mitre: list[dict] = []
        max_severity = "LOW"
        severity_rank = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}

        for f in self.all_findings:
            sev = f.get("severity", "MEDIUM")
            if severity_rank.get(sev, 0) > severity_rank.get(max_severity, 0):
                max_severity = sev

            entry = {"severity": sev, "summary": f.get("summary", "")}
            details = f.get("details", f)
            if isinstance(details, dict):
                for key in ["decoded_strings", "apis_and_objects", "apis_detected",
                            "execution_chain", "network_indicators",
                            "persistence_mechanisms", "iocs_found", "iocs_extracted",
                            "file_operations", "registry_operations", "network_behavior",
                            "execution_timeline", "mitre_techniques", "attribution",
                            "obfuscation_techniques", "obfuscation_layers",
                            "com_objects", "processes_spawned",
                            "final_payload", "execution_flow", "decoded_stages"]:
                    if key in details:
                        entry[key] = details[key]

                for ioc_key in ["iocs_found", "iocs_extracted"]:
                    iocs_data = details.get(ioc_key, {})
                    if isinstance(iocs_data, dict):
                        for k, v in iocs_data.items():
                            if isinstance(v, list):
                                all_iocs.setdefault(k, []).extend(v)

                mitre_data = details.get("mitre_techniques", [])
                if isinstance(mitre_data, list):
                    all_mitre.extend(mitre_data)

            findings_detail.append(entry)

        findings_text = json.dumps(findings_detail, default=str)[:15000]

        gauntlet_section = ""
        if gauntlet_context:
            gauntlet_section = f"\n\n=== GAUNTLET VERIFICATION RESULTS ==={gauntlet_context}"
        if verified_claims:
            gauntlet_section += f"\n\nVERIFIED claims ({len(verified_claims)}):"
            for vc in verified_claims[:15]:
                gauntlet_section += f"\n  [VERIFIED] [{vc.get('agent')}] {vc.get('claim', '')} (conf={vc.get('adjusted_confidence', vc.get('confidence', 0)):.2f})"
        if rejected_claims:
            gauntlet_section += f"\n\nREJECTED claims ({len(rejected_claims)}) — DO NOT include these:"
            for rc in rejected_claims[:10]:
                gauntlet_section += f"\n  [REJECTED] [{rc.get('agent')}] {rc.get('claim', '')} — Reason: {rc.get('reason', 'insufficient evidence')}"

        pre_extracted_iocs = ""
        if all_iocs:
            deduped = {k: list(set(str(x) for x in v if x)) for k, v in all_iocs.items()}
            pre_extracted_iocs = f"\n\nPRE-EXTRACTED IOCs from all agents (merge into your report):\n{json.dumps(deduped, default=str)[:3000]}"

        pre_extracted_mitre = ""
        if all_mitre:
            pre_extracted_mitre = f"\n\nPRE-EXTRACTED MITRE techniques from agents (include all valid ones):\n{json.dumps(all_mitre, default=str)[:2000]}"

        prompt = f"""All agents have completed analysis for case {case_id}.
Conservative escalation: highest severity from any agent = {max_severity}

Complete findings from all agents:
{findings_text}{gauntlet_section}{pre_extracted_iocs}{pre_extracted_mitre}

Synthesize a COMPLETE unified threat report. You MUST:
- Use the PRE-EXTRACTED IOCs and MITRE techniques above as a starting point
- Merge additional IOCs found in the agent findings text
- EXCLUDE any REJECTED claims from the Gauntlet
- Use the highest severity found ({max_severity}) as the minimum verdict severity

Return JSON with EXACTLY these keys:
{{
  "verdict": {{
    "severity": "CRITICAL|HIGH|MEDIUM|LOW",
    "family": "malware family name",
    "family_confidence": 0.0-1.0,
    "category": "dropper|ransomware|RAT|stealer|loader",
    "risk_score": 0-100,
    "is_clean": false
  }},
  "executive_summary": "2-3 sentence summary of what this malware is and what it does",
  "infection_chain": [
    {{"type": "delivery", "detail": "How it arrives"}},
    {{"type": "execution", "detail": "First stage execution"}},
    {{"type": "deobfuscation", "detail": "How layers are decoded"}},
    {{"type": "download", "detail": "What gets fetched from where"}},
    {{"type": "persistence", "detail": "How it persists"}},
    {{"type": "c2", "detail": "C2 communication"}},
    {{"type": "payload", "detail": "Final payload purpose"}}
  ],
  "mitre_techniques": [
    {{"id": "T1059.007", "name": "JavaScript", "tactic": "Execution", "confidence": 0.95}}
  ],
  "iocs": {{
    "file_paths": [], "registry_keys": [], "domains": [], "ips": [],
    "urls": [], "hashes": [], "mutexes": [], "com_objects": [],
    "processes": [], "user_agents": []
  }},
  "remediation": {{
    "immediate": [], "eradication": [], "recovery": [], "hardening": []
  }},
  "confidence_assessment": "overall assessment with evidence basis"
}}

RULES:
- infection_chain: objects with "type" and "detail" — provide EVERY step observed
- mitre_techniques: objects with "id", "name", "tactic", "confidence"
- Tactic names: Reconnaissance, Initial Access, Execution, Persistence, Privilege Escalation,
  Defense Evasion, Credential Access, Discovery, Lateral Movement, Collection,
  Command and Control, Exfiltration, Impact
- iocs: ACTUAL values only — NEVER "PENDING" — empty list if none found
- severity MUST be at least {max_severity} (conservative escalation policy)"""

        return await self.think_json(prompt)

    async def quality_gate(self, report: dict) -> dict:
        """Post-synthesis quality check: verify report completeness and evidence grounding.

        Inspired by CORTEX conservative escalation: if the report is weak
        in any area, flag it rather than ship a low-quality report.
        """
        issues = []

        chain = report.get("infection_chain", [])
        if not chain or len(chain) < 2:
            issues.append("infection_chain is empty or has fewer than 2 steps")

        mitre = report.get("mitre_techniques", [])
        if not mitre:
            issues.append("No MITRE ATT&CK techniques mapped")

        iocs = report.get("iocs", {})
        total_iocs = sum(len(v) for v in iocs.values() if isinstance(v, list))
        if total_iocs == 0:
            issues.append("No IOCs extracted — report may lack concrete indicators")

        verdict = report.get("verdict", {})
        if not verdict.get("family") or verdict.get("family", "").lower() in ("unknown", "n/a"):
            issues.append("Malware family not identified")

        if not report.get("executive_summary"):
            issues.append("No executive summary provided")

        if not issues:
            return report

        repair_prompt = f"""Your synthesized report has quality issues that need fixing:

ISSUES:
{chr(10).join(f"- {issue}" for issue in issues)}

CURRENT REPORT:
{json.dumps(report, default=str)[:8000]}

Fix ALL issues. For missing infection_chain, reconstruct from the findings.
For missing MITRE techniques, map the observed behaviors.
For missing IOCs, re-extract from the findings text.
Return the COMPLETE fixed report in the same JSON schema."""

        fixed = await self.think_json(repair_prompt)
        if fixed and not fixed.get("error"):
            for key in ["infection_chain", "mitre_techniques", "iocs", "verdict", "executive_summary"]:
                if key in fixed and fixed[key]:
                    report[key] = fixed[key]

        return report

    async def maybe_escalate(self, agent: BaseAgent, reason: str):
        if not agent.use_heavy:
            agent.use_heavy = True
            self.escalations.append({
                "agent": agent.id,
                "reason": reason,
                "timestamp": time.time(),
            })
            await self.bus.send(AgentMessage(
                from_agent=self.id,
                to_agent=agent.id,
                msg_type=MessageType.DIRECTIVE,
                payload={"directive": f"Escalated to heavy model: {reason}"},
                case_id="",
            ))

    def mark_complete(self):
        self.case_complete_flag = True

    def is_complete(self) -> bool:
        return self.case_complete_flag
