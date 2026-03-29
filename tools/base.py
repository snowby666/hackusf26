import asyncio
import time
import logging
from dataclasses import dataclass, field

logger = logging.getLogger(__name__)

SAMPLE_MOUNT = "/sample"


def _build_tool_commands() -> dict[str, dict]:
    """
    Aggregate all tool definitions from modular sub-packages.
    Each module exports a dict[str, dict] with tool name -> {cmd, timeout, desc}.
    """
    tools: dict[str, dict] = {}

    # Static analysis
    from tools.static.file_analysis import FILE_ANALYSIS_TOOLS
    from tools.static.string_analysis import STRING_TOOLS
    from tools.static.binary_analysis import BINARY_TOOLS
    from tools.static.content_reader import CONTENT_TOOLS

    # Deobfuscation
    from tools.deobfuscation.js_deobfuscator import DEOBFUSCATION_TOOLS
    from tools.deobfuscation.script_deobfuscator import SCRIPT_DEOBFUSCATION_TOOLS
    from tools.deobfuscation.pe_unpacker import PE_UNPACK_TOOLS

    # Dynamic analysis
    from tools.dynamic.syscall_tracer import SYSCALL_TOOLS
    from tools.dynamic.network_monitor import NETWORK_TOOLS
    from tools.dynamic.capability_analyzer import CAPABILITY_TOOLS

    for module_tools in [
        FILE_ANALYSIS_TOOLS,
        STRING_TOOLS,
        BINARY_TOOLS,
        CONTENT_TOOLS,
        DEOBFUSCATION_TOOLS,
        SCRIPT_DEOBFUSCATION_TOOLS,
        PE_UNPACK_TOOLS,
        SYSCALL_TOOLS,
        NETWORK_TOOLS,
        CAPABILITY_TOOLS,
    ]:
        tools.update(module_tools)

    # Legacy tools that were in the original monolith and are still referenced
    # by agents directly (box-js, js_beautify, deobfuscate_js, decode_*)
    _add_legacy_tools(tools)

    return tools


def _add_legacy_tools(tools: dict[str, dict]) -> None:
    """Inline command tools kept for backward compatibility with agent prompts."""

    # fmt: off
    legacy = {
        "decode_base64":    {"cmd": ["python3", "-c",
                             "import base64,re,sys;data=open(sys.argv[1],'r',errors='replace').read();"
                             "blobs=re.findall(r'[A-Za-z0-9+/]{40,}={0,2}',data);"
                             "[print(f'--- blob {i+1} ({len(b)} chars) ---') or "
                             "print(base64.b64decode(b+'==').decode('utf-8','replace')[:500]) "
                             "for i,b in enumerate(blobs[:10])]",
                             SAMPLE_MOUNT], "timeout": 15,
                             "desc": "Find and decode all base64 blobs in the file"},
        "decode_charcode":  {"cmd": ["python3", "-c", """
import re, sys
data = open(sys.argv[1], 'r', errors='replace').read()
fcc = re.findall(r'(?:String\\.)?fromCharCode\\(([\\d,\\s]+)\\)', data)
if fcc:
    print(f"Found {len(fcc)} fromCharCode sequences:")
    for i, seq in enumerate(fcc[:30]):
        try:
            decoded = ''.join(chr(int(c.strip())) for c in seq.split(',') if c.strip().isdigit())
            if len(decoded) > 2:
                print(f"  [{i+1}] {decoded}")
        except: pass
cca = re.findall(r'\\[([\\d,\\s]{10,})\\]', data)
arrs = [a for a in cca if all(c.strip().isdigit() or c in ', ' for c in a)]
for i, arr in enumerate(arrs[:10]):
    try:
        nums = [int(x.strip()) for x in arr.split(',') if x.strip().isdigit()]
        if all(32 <= n < 127 for n in nums[:5]):
            decoded = ''.join(chr(n) for n in nums if 0 < n < 65536)
            if len(decoded) > 5:
                print(f"  [array {i+1}] {decoded[:500]}")
    except: pass
if not fcc and not arrs:
    print("No fromCharCode or numeric arrays found")
""", SAMPLE_MOUNT], "timeout": 20,
                             "desc": "Decode String.fromCharCode() and numeric array obfuscation"},
        "deobfuscate_js":   {"cmd": ["python3", "-c", """
import re, sys, base64, collections
data = open(sys.argv[1], 'r', errors='replace').read()
n = len(data)
lines = data.split('\\n')
total_lines = len(lines)
seen = {}
for i, line in enumerate(lines):
    s = line.strip()
    if not s: continue
    sig = s[:100]
    if sig not in seen: seen[sig] = (i+1, len(s), s)
print(f"=== FILE STRUCTURE ===")
print(f"Size: {n:,} bytes, {total_lines} lines, {len(seen)} unique lines")
if len(seen) < total_lines * 0.1:
    print(f"WARNING: {total_lines - len(seen)} duplicate lines detected")
print(f"\\n=== UNIQUE LINE CONTENT ({len(seen)} lines) ===")
for sig, (lineno, length, content) in sorted(seen.items(), key=lambda x: -x[1][1]):
    code_like = bool(re.search(r'function|var |eval|ActiveX|CreateObject|WScript|http|fromCharCode', content[:1000]))
    limit = 4000 if code_like else 1500
    print(f"\\n--- Line {lineno} ({length:,} chars) {'[CODE]' if code_like else ''} ---")
    print(content[:limit])
evals = re.findall(r'(eval|Function|setTimeout|setInterval|execScript)\\s*\\(', data)
if evals: print(f"\\n=== EXECUTION SINKS ==="); print(collections.Counter(evals))
fcc = re.findall(r'(?:String\\.)?fromCharCode\\(([\\d,\\s]+)\\)', data)
if fcc:
    print(f"\\n=== fromCharCode ({len(fcc)}) ===")
    for seq in fcc[:20]:
        try: d = ''.join(chr(int(c.strip())) for c in seq.split(',') if c.strip().isdigit()); print(f"  {d}") if len(d) > 2 else None
        except: pass
b64 = re.findall(r'[A-Za-z0-9+/]{60,}={0,2}', data)
if b64:
    print(f"\\n=== BASE64 ({len(b64)}) ===")
    for b in b64[:5]:
        try: print(f"  decoded: {base64.b64decode(b + '==').decode('utf-8','replace')[:300]}")
        except: pass
urls = set(re.findall(r'https?://[a-zA-Z0-9./?=_&:%-]+', data))
if urls: print(f"\\n=== URLs ({len(urls)}) ==="); [print(f"  {u}") for u in urls]
com = set(re.findall(r'(?:CreateObject|ActiveXObject)\\s*\\(\\s*["\\'](.*?)["\\'\\)]', data))
if com: print(f"\\n=== COM/ActiveX ==="); [print(f"  {c}") for c in com]
apis = re.findall(r'WScript\\.Shell|FileSystemObject|XMLHTTP|ADODB\\.Stream|cmd\\.exe|powershell|VirtualAlloc|CreateRemoteThread|URLDownloadToFile|ShellExecute', data)
if apis: print(f"\\n=== SUSPICIOUS APIs ==="); print(collections.Counter(apis))
""", SAMPLE_MOUNT], "timeout": 45,
                             "desc": "COMPREHENSIVE deobfuscation: unique lines, COM objects, URLs, APIs, fromCharCode, base64"},
        "boxjs":            {"cmd": ["bash", "-c",
                             "mkdir -p /tmp/boxjs-out && "
                             "timeout 60 box-js --no-shell-error --output-dir /tmp/boxjs-out "
                             "\"$1\" 2>&1; echo ''; echo '=== IOCs ==='; "
                             "cat /tmp/boxjs-out/*.results/IOC.json 2>/dev/null || cat /tmp/boxjs-out/IOC.json 2>/dev/null; "
                             "echo ''; echo '=== URLS ==='; "
                             "cat /tmp/boxjs-out/*.results/urls.json 2>/dev/null || cat /tmp/boxjs-out/active_urls.json 2>/dev/null; "
                             "echo ''; echo '=== SNIPPETS ==='; "
                             "cat /tmp/boxjs-out/*.results/snippets.json 2>/dev/null | head -c 5000; "
                             "echo ''; echo '=== RESOURCES ==='; "
                             "cat /tmp/boxjs-out/*.results/resources.json 2>/dev/null | head -c 3000",
                             "--", SAMPLE_MOUNT], "timeout": 90,
                             "desc": "box-js JS emulator: emulates ActiveX/WScript/COM, captures URLs, IOCs, decoded payloads"},
        "js_beautify":      {"cmd": ["python3", "-c", """
import sys
try:
    import jsbeautifier
    data = open(sys.argv[1], 'r', errors='replace').read()
    if len(data) > 500000:
        lines = data.split('\\n')
        seen = set()
        code = []
        for line in lines:
            s = line.strip(); sig = s[:100]
            if sig not in seen: seen.add(sig); code.append(s)
        data = '\\n'.join(code)
    result = jsbeautifier.beautify(data[:100000])
    print(result[:10000])
except ImportError: print("jsbeautifier not installed")
except Exception as e: print(f"Error: {e}")
""", SAMPLE_MOUNT], "timeout": 30,
                             "desc": "Beautify/format JavaScript code for readability"},
    }
    # fmt: on

    for name, defn in legacy.items():
        if name not in tools:
            tools[name] = defn


TOOL_COMMANDS: dict[str, dict] = _build_tool_commands()


@dataclass
class ToolResult:
    tool_name: str
    args: dict
    stdout: str
    stderr: str
    exit_code: int
    runtime_ms: int
    truncated: bool
    error: str | None


@dataclass
class ToolUse:
    """Record of a single tool invocation for evidence chains."""
    tool: str
    command: list[str]
    stdout: str
    stderr: str
    exit_code: int
    runtime_ms: int
    sandboxed: bool = False


class BaseTool:
    name: str = ""
    description: str = ""
    timeout_seconds: int = 30
    max_output_bytes: int = 1_000_000

    def validate_args(self, args: dict) -> bool:
        return True

    def build_command(self, args: dict) -> list[str]:
        raise NotImplementedError

    def parse_output(self, result: ToolResult) -> str:
        if result.error:
            return f"Error: {result.error}"
        if result.exit_code != 0:
            return f"Tool failed (exit {result.exit_code}): {result.stderr[:500]}"
        return result.stdout[:self.max_output_bytes]

    async def run(self, args: dict) -> ToolResult:
        if not self.validate_args(args):
            return ToolResult(self.name, args, "", "", -1, 0, False, "Invalid arguments")

        cmd = self.build_command(args)
        start = time.monotonic()

        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout_bytes, stderr_bytes = await asyncio.wait_for(
                proc.communicate(), timeout=self.timeout_seconds
            )
            elapsed = int((time.monotonic() - start) * 1000)

            stdout = stdout_bytes.decode("utf-8", errors="replace")
            stderr = stderr_bytes.decode("utf-8", errors="replace")
            truncated = len(stdout_bytes) > self.max_output_bytes

            if truncated:
                stdout = stdout[:self.max_output_bytes]

            return ToolResult(self.name, args, stdout, stderr, proc.returncode or 0, elapsed, truncated, None)

        except asyncio.TimeoutError:
            elapsed = int((time.monotonic() - start) * 1000)
            return ToolResult(self.name, args, "", "", -1, elapsed, False, f"Timeout after {self.timeout_seconds}s")
        except Exception as e:
            elapsed = int((time.monotonic() - start) * 1000)
            return ToolResult(self.name, args, "", "", -1, elapsed, False, str(e))
