from agents.base import BaseAgent, AgentConfig, Finding, score_to_label
from agents.message_bus import MessageBus, AgentMessage, MessageType

TRIAGE_SYSTEM_PROMPT = """You are a malware triage specialist. You are the FIRST analyst to see every sample.
Your job is speed and accuracy:
1. What file type is this really? (ignore the extension)
2. Is it packed, encrypted, or obfuscated? How severely?
3. What is the most likely malware category? (dropper / ransomware / RAT / stealer / loader / worm)
4. What is the risk level? (CRITICAL / HIGH / MEDIUM / LOW / CLEAN)
5. What should the Reverse Engineer focus on first?

Strategy:
- Start with file + entropy to identify the file type and detect packing
- Use detect_packer on PE/ELF binaries — identifies UPX, Themida, VMProtect, PyInstaller, .NET Reactor, etc.
- Use capa_analysis on PE/ELF files to quickly map capabilities to MITRE ATT&CK techniques
- Use deobfuscate_js for script files — it shows unique lines, junk ratio, APIs, URLs, COM objects
- Use unique_lines to see only the real code (skips junk padding)
- AVOID head_text/tail_text on large obfuscated files — junk lines can be millions of chars

Always err toward CRITICAL when uncertain — false positives are less costly than misses."""


class TriageAgent(BaseAgent):
    def __init__(self, bus: MessageBus):
        super().__init__(
            AgentConfig(
                agent_id="triage",
                system_prompt=TRIAGE_SYSTEM_PROMPT,
                use_heavy_model=False,
                tools=["file", "entropy", "detect_packer", "capa_analysis",
                       "deobfuscate_js", "unique_lines",
                       "find_payload", "grep_apis",
                       "sha256sum", "exiftool", "stat"],
                max_tool_iterations=6,
            ),
            bus,
        )

    async def process_message(self, msg: AgentMessage) -> AgentMessage | None:
        if msg.msg_type == MessageType.TASK:
            result = await self.triage(msg.payload, msg.case_id)
            return AgentMessage(
                from_agent=self.id, to_agent="director",
                msg_type=MessageType.FINDING, payload=result, case_id=msg.case_id,
            )
        return None

    async def triage(self, file_info: dict, case_id: str, sandbox=None) -> dict:
        tool_evidence = await self.run_tool_loop(file_info, case_id, sandbox)

        evidence_summary = ""
        if tool_evidence:
            evidence_summary = "\n\nTool results from sandbox:\n"
            for tu in tool_evidence:
                evidence_summary += f"\n[{tu.tool}] (exit {tu.exit_code}, {'sandboxed' if tu.sandboxed else 'host'}):\n{tu.stdout[:4000]}\n"

        prompt = f"""Analyze this file for initial triage:
- Filename: {file_info.get('original_name', 'unknown')}
- Size: {file_info.get('size_bytes', 0)} bytes
- SHA256: {file_info.get('sha256', 'unknown')}
- Extension: {file_info.get('submitted_extension', 'unknown')}
{evidence_summary}

Based on ALL the tool evidence above, provide a detailed triage card as JSON:
- file_type: the actual file type detected
- true_extension: what the real extension should be
- obfuscation_level: NONE/LIGHT/MODERATE/HEAVY
- obfuscation_techniques: list of specific techniques found (e.g. "junk padding", "String.fromCharCode()", "base64 encoding")
- malware_category: dropper/ransomware/RAT/stealer/loader/worm/downloader/backdoor
- risk_level: CRITICAL/HIGH/MEDIUM/LOW/CLEAN
- severity_score: float 0.0-10.0
- confidence: 0.0-1.0
- iocs_found: dict with urls, ips, domains, registry_keys, com_objects found
- apis_detected: list of suspicious APIs/COM objects found
- execution_method: how does it execute (eval, WScript, powershell, etc)
- re_priority: what the RE agent should focus on
- estimated_family: malware family guess
- family_confidence: 0.0-1.0"""

        result = await self.think_json(prompt)
        severity_score = float(result.get("severity_score", 5.0))
        severity = result.get("risk_level", score_to_label(severity_score))

        await self.report_finding(
            Finding(
                agent_id=self.id,
                category="triage",
                title=f"Triage: {result.get('malware_category', 'unknown')} detected",
                summary=f"Triage: {result.get('malware_category', 'unknown')} - {severity}",
                details=result,
                confidence=result.get("confidence", 0.5),
                severity=severity,
                severity_score=severity_score,
                evidence=tool_evidence,
            ),
            case_id=case_id,
        )
        return result
