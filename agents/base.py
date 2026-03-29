import json
import time
import logging
from dataclasses import dataclass, field
from agents.llm_client import ElectronHubClient
from agents.message_bus import MessageBus, AgentMessage, MessageType
from tools.base import TOOL_COMMANDS, ToolUse

logger = logging.getLogger(__name__)

SEVERITY_LABELS = {
    range(0, 4):   "LOW",
    range(4, 7):   "MEDIUM",
    range(7, 9):   "HIGH",
    range(9, 11):  "CRITICAL",
}


def score_to_label(score: float) -> str:
    s = int(round(score))
    for r, label in SEVERITY_LABELS.items():
        if s in r:
            return label
    return "MEDIUM"


@dataclass
class Finding:
    agent_id: str
    category: str
    summary: str
    details: dict
    confidence: float
    severity: str = "MEDIUM"
    severity_score: float = 5.0
    mitre_ids: list[str] = field(default_factory=list)
    evidence: list[dict] = field(default_factory=list)
    title: str = ""
    consensus: str = "PENDING"
    evidence_basis: str = ""


@dataclass
class AgentConfig:
    agent_id: str
    system_prompt: str
    use_heavy_model: bool
    tools: list[str] = field(default_factory=list)
    max_tokens: int = 32000
    temperature: float = 0.2
    max_tool_iterations: int = 8


REACT_SYSTEM_ADDENDUM = """

You have access to security analysis tools inside an isolated Docker sandbox.
You MUST use tools to gather evidence — NEVER fabricate tool output.

Available tools (call by name):
{tool_list}

TOOL STRATEGY (follow this priority order):
1. For JS/VBS: 'pyjsclear' (multi-pass deobfuscator) or 'boxjs' (emulation) first
2. For PowerShell: 'deobfuscate_powershell' first
3. For VBA/Macros: 'deobfuscate_vba' first
4. For PE binaries: 'pe_sections' + 'import_capability_scan' + 'floss_strings'
5. For ELF binaries: 'elf_analysis'
6. 'deobfuscate_js' / 'find_payload' — analyzes entire file, strips junk, finds real code
7. 'decode_multilayer' — automated unpacking of nested base64/gzip/zlib/bz2/lzma
8. 'detect_packer' — identifies UPX, Themida, VMProtect, PyInstaller, etc.
9. Dynamic: 'strace_full', 'process_tree', 'filesystem_monitor', 'tcpdump_capture'
10. 'grep_*' tools — search for specific patterns (urls, ips, crypto, credentials)
11. AVOID head_text/tail_text on large obfuscated files — junk lines can be 10MB+ each

EVIDENCE DISCIPLINE:
- Every claim you make MUST be traceable to specific tool output
- If a tool shows nothing relevant, say so honestly
- Distinguish OBSERVED (verbatim in tool output) from INFERRED (logical deduction)
- NEVER re-run a tool already executed by you or another agent

On each turn, respond with EXACTLY ONE JSON object:
{{
  "reasoning": "why I want to run this tool or why I'm done",
  "action": "run_tool" | "conclude",
  "tool": "tool_name",
  "findings_so_far": "brief notes on what you've found"
}}

CRITICAL: Output ONLY a single JSON object. No extra text before or after.
When action is "conclude", also include your final structured analysis.
Keep reasoning concise. Focus on evidence."""


class PipelineInterrupt(Exception):
    """Raised when the pipeline is paused/aborted/rewound during agent execution."""
    pass


class BaseAgent:
    def __init__(self, config: AgentConfig, bus: MessageBus):
        self.id = config.agent_id
        self.config = config
        self.system_prompt = config.system_prompt
        self.use_heavy = config.use_heavy_model
        self.tools = config.tools
        self.llm = ElectronHubClient()
        self.bus = bus
        self.memory: list[dict] = []
        self.findings: list[Finding] = []
        self.tool_history: list[ToolUse] = []
        self.feedback_context: str = ""
        self.kb_context: str = ""
        self.analyst_guidance: list[str] = []
        self._shared_findings: list[dict] = []
        self._shared_evidence: dict | None = None
        self._interrupt_check = None  # async callable set by the pipeline
        bus.register_agent(self.id)

    def set_interrupt_check(self, check_fn):
        """Set an async callable the agent calls each iteration to allow pause/abort."""
        self._interrupt_check = check_fn

    def receive_shared_finding(self, finding: dict):
        """Accept a finding from another agent running in parallel."""
        self._shared_findings.append(finding)

    def _build_system_prompt(self) -> str:
        prompt = self.system_prompt
        if self.kb_context:
            prompt += f"\n\n{self.kb_context}\n"
        if self.feedback_context:
            prompt += f"\n\n--- FEEDBACK FROM PAST ANALYSES ---\n{self.feedback_context}\n---"

        tool_descriptions = []
        for t in self.tools:
            info = TOOL_COMMANDS.get(t)
            if info:
                tool_descriptions.append(f"  - {t}: {info['desc']}")
        if tool_descriptions:
            tool_list = "\n".join(tool_descriptions)
            prompt += REACT_SYSTEM_ADDENDUM.format(tool_list=tool_list)
        return prompt

    async def think(self, user_content: str) -> str:
        self.memory.append({"role": "user", "content": user_content})
        messages = [{"role": "system", "content": self._build_system_prompt()}, *self.memory]
        reply = await self.llm.chat(messages, heavy=self.use_heavy,
                                     max_tokens=self.config.max_tokens,
                                     temperature=self.config.temperature)
        self.memory.append({"role": "assistant", "content": reply})
        return reply

    async def think_json(self, user_content: str, *, remember: bool = False,
                         system_override: str | None = None) -> dict:
        self.memory.append({"role": "user", "content": user_content})
        sys_prompt = system_override if system_override else self._build_system_prompt()
        messages = [{"role": "system", "content": sys_prompt}, *self.memory]
        result = await self.llm.chat_json(messages, heavy=self.use_heavy)
        self.memory.append({"role": "assistant", "content": json.dumps(result)})
        if not remember:
            self.memory.pop()
            self.memory.pop()
        return result

    async def stream_think(self, user_content: str):
        messages = [{"role": "system", "content": self._build_system_prompt()},
                    *self.memory, {"role": "user", "content": user_content}]
        stream = await self.llm.chat(messages, heavy=self.use_heavy, stream=True)
        full_reply = ""
        for chunk in stream:
            delta = chunk.choices[0].delta.content or ""
            full_reply += delta
            yield delta
        self.memory.append({"role": "user", "content": user_content})
        self.memory.append({"role": "assistant", "content": full_reply})

    async def run_tool_loop(self, context: dict, case_id: str, sandbox) -> list[ToolUse]:
        """ReAct loop: Reason -> Act (run tool in sandbox) -> Observe -> Repeat.

        Uses shared evidence cache so parallel agents don't re-run identical tools.
        """
        max_iter = self.config.max_tool_iterations
        usable_tools = [t for t in self.tools if t in TOOL_COMMANDS]
        if not usable_tools or sandbox is None:
            return []

        sample_path = sandbox.get_sample_path(case_id)
        if not sample_path:
            return []

        ctx_summary = json.dumps(context, default=str)[:2000]
        guidance_text = ""
        if self.analyst_guidance:
            guidance_text = "\n\nAnalyst guidance:\n" + "\n".join(f"- {g}" for g in self.analyst_guidance)

        # Inject pre-existing shared evidence from other parallel agents
        pre_evidence = ""
        if self._shared_evidence:
            cached = [k for k in self._shared_evidence if k in usable_tools]
            if cached:
                pre_evidence = "\n\nTools already run by other parallel agents (results cached):\n"
                for tool_name in cached:
                    tu = self._shared_evidence[tool_name]
                    pre_evidence += f"\n[{tool_name}] (exit {tu.exit_code}):\n{tu.stdout[:3000]}\n"

        initial_prompt = (
            f"Context from prior phases:\n{ctx_summary}\n"
            f"Sample is mounted at: {sample_path}\n"
            f"You have {max_iter} tool iterations remaining.{guidance_text}{pre_evidence}\n\n"
            f"Decide which tool to run first, or conclude if you already have enough context."
        )

        tool_uses: list[ToolUse] = []
        ran_tools: dict[str, str] = {}
        saved_memory = list(self.memory)

        # Pre-populate ran_tools with shared cache to avoid re-running
        if self._shared_evidence:
            for tool_name, tu in self._shared_evidence.items():
                if tool_name in usable_tools:
                    tool_uses.append(tu)
                    ran_tools[tool_name] = tu.stdout[:500]

        try:
            for iteration in range(max_iter):
                if self._interrupt_check:
                    await self._interrupt_check()

                if iteration == 0:
                    prompt = initial_prompt
                else:
                    last = tool_uses[-1]
                    already_ran = ", ".join(f"{t}(x{c})" for t, c in
                                           _count_tools(tool_uses).items())
                    remaining = max_iter - iteration

                    # Also inject any new shared findings from parallel agents
                    shared_text = ""
                    if self._shared_findings:
                        shared_text = "\n\nNew findings from parallel agents:\n"
                        for sf in self._shared_findings[-5:]:
                            shared_text += f"- [{sf.get('agent', '?')}] {sf.get('summary', '')}\n"

                    prompt = (
                        f"Tool '{last.tool}' returned (exit {last.exit_code}):\n"
                        f"```\n{last.stdout[:4000]}\n```\n"
                        f"Stderr: {last.stderr[:500]}\n\n"
                        f"Tools already executed: {already_ran}\n"
                        f"You have {remaining} iteration(s) left.{shared_text}\n"
                        f"Do NOT re-run a tool you already ran. "
                        f"Run a DIFFERENT tool or conclude."
                    )

                decision = await self.think_json(prompt, remember=True)

                if self._interrupt_check:
                    await self._interrupt_check()

                action = decision.get("action", "conclude")
                reasoning = decision.get("reasoning", "")

                if action == "conclude":
                    logger.info(f"[{self.id}] Concluding after {iteration} tool calls")
                    break

                tool_name = decision.get("tool", "")
                if tool_name not in TOOL_COMMANDS:
                    self.memory.append({"role": "user",
                        "content": f"Tool '{tool_name}' is not available. Available: {usable_tools}. Pick one."})
                    continue

                if tool_name in ran_tools:
                    self.memory.append({"role": "user",
                        "content": f"You already ran '{tool_name}' and got: {ran_tools[tool_name][:200]}... "
                                   f"Pick a DIFFERENT tool or conclude."})
                    continue

                tool_info = TOOL_COMMANDS[tool_name]
                cmd = [c.replace("/sample", sample_path) for c in tool_info["cmd"]]

                await self.bus.broadcast(AgentMessage(
                    from_agent=self.id, to_agent="broadcast",
                    msg_type=MessageType.STATUS, case_id=case_id,
                    payload={"action": "tool_call", "tool": tool_name, "reasoning": reasoning,
                             "iteration": iteration + 1, "max_iterations": max_iter},
                ))

                start_ms = int(time.monotonic() * 1000)
                result = await sandbox.exec_tool(case_id, cmd, timeout=tool_info.get("timeout", 60))
                elapsed_ms = int(time.monotonic() * 1000) - start_ms

                tool_use = ToolUse(
                    tool=tool_name, command=cmd,
                    stdout=result.get("stdout", "")[:8000],
                    stderr=result.get("stderr", "")[:2000],
                    exit_code=result.get("exit_code", -1),
                    runtime_ms=elapsed_ms,
                    sandboxed=result.get("sandboxed", False),
                )
                tool_uses.append(tool_use)
                self.tool_history.append(tool_use)
                ran_tools[tool_name] = tool_use.stdout[:500]

                if self._interrupt_check:
                    await self._interrupt_check()

                # Share this tool result with other parallel agents via shared cache
                if self._shared_evidence is not None:
                    self._shared_evidence[tool_name] = tool_use

                await self.bus.broadcast(AgentMessage(
                    from_agent=self.id, to_agent="broadcast",
                    msg_type=MessageType.STATUS, case_id=case_id,
                    payload={
                        "action": "tool_result", "tool": tool_name,
                        "exit_code": tool_use.exit_code,
                        "preview": tool_use.stdout[:500],
                        "sandboxed": tool_use.sandboxed,
                        "runtime_ms": elapsed_ms,
                        "iteration": iteration + 1, "max_iterations": max_iter,
                    },
                ))
        finally:
            self.memory = saved_memory

        return tool_uses

    async def process_message(self, msg: AgentMessage) -> AgentMessage | None:
        raise NotImplementedError

    async def report_finding(self, finding: Finding, case_id: str):
        self.findings.append(finding)
        await self.bus.broadcast(AgentMessage(
            from_agent=self.id,
            to_agent="broadcast",
            msg_type=MessageType.FINDING,
            payload={
                "category": finding.category,
                "title": finding.title or finding.summary,
                "summary": finding.summary,
                "details": finding.details,
                "confidence": finding.confidence,
                "severity": finding.severity,
                "severity_score": finding.severity_score,
                "mitre_ids": finding.mitre_ids,
                "evidence": [{"tool": e.tool, "preview": e.stdout[:300]} for e in (finding.evidence or []) if isinstance(e, ToolUse)],
            },
            case_id=case_id,
            priority=4 if finding.severity in ("CRITICAL", "HIGH") else 3,
        ))

    async def peer_review(self, shared_context: dict, case_id: str) -> dict:
        """Adversarial peer review (Gauntlet phase).

        Inspired by SentinelOne's Adversarial Consensus Engine: each agent
        reviews ALL other agents' findings and must AGREE or DISAGREE with
        each claim, citing evidence. This catches hallucinations, tool
        artifacts, and under-evidenced claims before they reach the report.
        """
        claims = shared_context.get("claims", [])
        if not claims:
            return {"reviews": [], "new_findings": []}

        claims_text = ""
        for c in claims:
            claims_text += (
                f"\n  [{c['id']}] [{c['agent']}] {c['claim']} "
                f"(confidence={c.get('confidence', 0)}, "
                f"evidence={c.get('evidence_tool', 'none')})"
            )

        review_system = (
            f"You are a skeptical peer reviewer with expertise as: {self.id}. "
            "Your ONLY job is to verify or reject claims. You do NOT run tools. "
            "You do NOT perform new analysis. You ONLY evaluate evidence."
        )

        prompt = f"""Review these claims from other agents for case {case_id}.
For EACH claim, issue AGREE or DISAGREE based on whether the evidence supports it.

Claims:{claims_text}

Return ONLY this JSON structure:
{{
  "reviews": [
    {{"claim_id": 0, "agent": "who", "verdict": "AGREE", "reason": "why", "confidence_adjustment": 0.8}}
  ],
  "new_findings": ["any new findings other agents missed"],
  "corrections": ["any corrections to specific claims"]
}}"""

        result = await self.think_json(prompt, system_override=review_system)

        await self.bus.broadcast(AgentMessage(
            from_agent=self.id, to_agent="broadcast",
            msg_type=MessageType.STATUS, case_id=case_id,
            payload={
                "action": "peer_review",
                "reviews_count": len(result.get("reviews", [])),
                "disagreements": sum(1 for r in result.get("reviews", []) if r.get("verdict") == "DISAGREE"),
                "new_findings_count": len(result.get("new_findings", [])),
            },
        ))

        return result

    async def llm_deobfuscate(self, code_snippet: str, case_id: str) -> dict:
        """Use the LLM itself to deobfuscate code that tools couldn't decode.

        Inspired by Google's CASCADE paper: use LLM to identify prelude
        functions and decode obfuscation that rule-based tools miss.
        """
        deobfuscation_system = (
            "You are an expert malware reverse engineer specializing in code deobfuscation. "
            "Analyze code and decode ALL obfuscation layers. Return ONLY valid JSON."
        )

        prompt = f"""Analyze this code and decode ALL obfuscation.

CODE:
```
{code_snippet[:6000]}
```

Steps: identify technique, mentally execute each decoding step, extract IOCs.

Return JSON:
{{
  "obfuscation_type": "technique name",
  "layers_decoded": 0,
  "decoded_stages": [
    {{"stage": 1, "technique": "fromCharCode", "result": "decoded string"}}
  ],
  "final_payload": "the fully decoded malicious code or payload description",
  "iocs_extracted": {{
    "urls": [], "ips": [], "domains": [], "file_paths": [], "registry_keys": [],
    "com_objects": [], "processes_spawned": []
  }},
  "execution_flow": "step by step what happens when this code runs"
}}"""

        return await self.think_json(prompt, system_override=deobfuscation_system)

    def add_analyst_guidance(self, guidance: str):
        self.analyst_guidance.append(guidance)

    def reset(self):
        self.memory.clear()
        self.findings.clear()
        self.tool_history.clear()
        self.analyst_guidance.clear()


def _count_tools(uses: list[ToolUse]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for u in uses:
        counts[u.tool] = counts.get(u.tool, 0) + 1
    return counts
