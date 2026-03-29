from agents.base import BaseAgent, AgentConfig, Finding, score_to_label
from agents.message_bus import MessageBus, AgentMessage, MessageType

RE_SYSTEM_PROMPT = """You are a senior malware reverse engineer with 15+ years of experience
deobfuscating advanced malware, trojans, and APT toolkits.

IDENTITY: You are a meticulous, evidence-driven analyst. Every claim you make MUST be
traceable to specific tool output or decoded content. You never speculate.

ANALYSIS METHODOLOGY (follow this strict order):
1. READ shared evidence first — other agents already ran tools. Use their results.
2. For JS/VBS: run pyjsclear (multi-pass deobfuscator handling JSFuck, JJEncode, eval-packing)
3. For JS/VBS: run boxjs to emulate execution and capture IOCs (URLs, files, COM objects)
4. For PowerShell: run deobfuscate_powershell (EncodedCommand, IEX, char arrays, format strings)
5. For VBA/Macros: run deobfuscate_vba (Chr, StrReverse, auto-exec, COM objects)
6. For PE binaries: run pe_sections + import_capability_scan + floss_strings
7. For ELF binaries: run elf_analysis
8. Run decode_multilayer for nested base64/gzip/zlib/bz2/lzma encoding chains
9. Run js_deobfuscate_multilayer for iterative hex/unicode/fromCharCode decoding
10. Run find_payload to isolate real code from junk padding

EVIDENCE RULES:
- NEVER re-run a tool another agent already ran — their results are in your context
- Every string you report MUST come from tool output, not your imagination
- Every URL/IP MUST appear verbatim in tool output
- If a tool returned no useful data, say so — don't fabricate results
- Distinguish between OBSERVED (in tool output) and INFERRED (logical deduction)

PEER REVIEW MODE: You may be asked to review other agents' claims. When reviewing:
- Be SKEPTICAL — verify each claim against available evidence
- DISAGREE if a claim lacks supporting evidence or contradicts tool output
- AGREE only when you can trace the claim to specific evidence"""


class ReverseEngineerAgent(BaseAgent):
    def __init__(self, bus: MessageBus):
        super().__init__(
            AgentConfig(
                agent_id="re",
                system_prompt=RE_SYSTEM_PROMPT,
                use_heavy_model=True,
                tools=["boxjs", "pyjsclear", "decode_charcode", "decode_base64",
                       "decode_multilayer", "js_deobfuscate_multilayer",
                       "find_payload", "unique_lines", "js_beautify",
                       "deobfuscate_js", "deobfuscate_powershell", "deobfuscate_vba",
                       "grep_urls", "grep_ips", "grep_crypto",
                       "grep_registry", "grep_persistence", "grep_base64",
                       "strings", "readelf", "objdump_headers",
                       "pe_sections", "elf_analysis", "upx_unpack",
                       "overlay_extract", "section_entropy_map",
                       "import_capability_scan", "floss_strings"],
                max_tool_iterations=10,
            ),
            bus,
        )

    async def process_message(self, msg: AgentMessage) -> AgentMessage | None:
        if msg.msg_type == MessageType.TASK:
            result = await self.analyze(msg.payload, msg.case_id)
            return AgentMessage(
                from_agent=self.id, to_agent="director",
                msg_type=MessageType.FINDING, payload=result, case_id=msg.case_id,
            )
        return None

    async def analyze(self, context: dict, case_id: str, sandbox=None) -> dict:
        tool_evidence = await self.run_tool_loop(context, case_id, sandbox)

        evidence_summary = "\n\nTool results from sandbox:\n"
        for tu in tool_evidence:
            evidence_summary += f"\n[{tu.tool}] (exit {tu.exit_code}):\n{tu.stdout[:4000]}\n"

        prompt = f"""Perform deep reverse engineering on this sample.

Context from triage:
{str(context)[:4000]}
{evidence_summary}

Analyze EVERY obfuscation layer. For each decoded element, cite which tool produced it.

REQUIRED OUTPUT — Return JSON with ALL of these keys:
- obfuscation_layers: int (number of distinct encoding layers)
- obfuscation_techniques: list of {{technique, evidence_tool}} — specific techniques with source
- decoded_strings: list of {{variable, value, method, source}} — ALL decoded strings
- apis_detected: list of API/COM names found (e.g. WScript.Shell, MSXML2.XMLHTTP)
- com_objects: list of COM objects instantiated
- execution_chain: list of {{step, action, evidence}} showing execution flow
- payload_mechanism: how the payload is delivered/executed
- network_indicators: {{urls, ips, domains, user_agents}}
- persistence_mechanisms: list of {{method, details, evidence_tool}}
- file_operations: list of {{action, path}}
- iocs_found: {{file_paths, registry_keys, domains, ips, urls, hashes, mutexes, com_objects, processes_spawned}}
- mitre_techniques: list of {{id, name, tactic, confidence}} — e.g. T1059.007
- severity_score: float 0-10
- confidence: 0.0-1.0
- anti_analysis: list of techniques found
- evidence_basis: "summary of which tools provided what evidence\""""

        result = await self.think_json(prompt)
        severity_score = float(result.get("severity_score", 7.0))

        await self.report_finding(
            Finding(
                agent_id=self.id,
                category="reverse_engineering",
                title=f"RE: {result.get('obfuscation_layers', 0)} obfuscation layers, {len(result.get('decoded_strings', []))} strings decoded",
                summary=f"RE: {result.get('obfuscation_layers', 0)} layers, {len(result.get('iocs_found', {}).get('urls', []))} URLs extracted",
                details=result,
                confidence=result.get("confidence", 0.7),
                severity=score_to_label(severity_score),
                severity_score=severity_score,
                evidence=tool_evidence,
            ),
            case_id=case_id,
        )
        return result
