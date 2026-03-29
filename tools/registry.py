from tools.base import BaseTool
from tools.runner import register_tool


# ── Static Analysis Tools ──

class FileTypeTool(BaseTool):
    name = "file"
    description = "Detect true file type using magic bytes"
    timeout_seconds = 10

    def build_command(self, args: dict) -> list[str]:
        return ["file", "-b", args.get("path", "")]


class StringsTool(BaseTool):
    name = "strings"
    description = "Extract ASCII/Unicode strings from binary files"
    timeout_seconds = 30

    def build_command(self, args: dict) -> list[str]:
        cmd = ["strings"]
        if args.get("min_length"):
            cmd.extend(["-n", str(args["min_length"])])
        if args.get("encoding"):
            cmd.extend(["-e", args["encoding"]])
        cmd.append(args.get("path", ""))
        return cmd


class EntropyTool(BaseTool):
    name = "entropy_calc"
    description = "Calculate per-section entropy to detect packing/encryption"
    timeout_seconds = 15

    def build_command(self, args: dict) -> list[str]:
        return ["python3", "-c", f"import math,collections;data=open('{args.get('path','')}','rb').read();c=collections.Counter(data);e=-sum(f/len(data)*math.log2(f/len(data)) for f in c.values());print(f'entropy: {{e:.4f}}')"]


class YaraTool(BaseTool):
    name = "yara"
    description = "Run YARA rules against a file"
    timeout_seconds = 30

    def build_command(self, args: dict) -> list[str]:
        return ["yara", "-s", args.get("rules", "/opt/sentinelhive/rules/"), args.get("path", "")]


class HashTool(BaseTool):
    name = "sha256sum"
    description = "Calculate SHA-256 hash"
    timeout_seconds = 10

    def build_command(self, args: dict) -> list[str]:
        return ["sha256sum", args.get("path", "")]


class ExiftoolTool(BaseTool):
    name = "exiftool"
    description = "Extract file metadata"
    timeout_seconds = 15

    def build_command(self, args: dict) -> list[str]:
        return ["exiftool", args.get("path", "")]


# ── Binary / Capability Analysis Tools ──

class CapaTool(BaseTool):
    name = "capa"
    description = "Detect capabilities of PE/ELF files using rule matching (MITRE ATT&CK)"
    timeout_seconds = 120

    def build_command(self, args: dict) -> list[str]:
        return ["capa", "--json", args.get("path", "")]


class FlossTool(BaseTool):
    name = "floss"
    description = "Extract obfuscated strings from executables (decoded, stack, tight strings)"
    timeout_seconds = 120

    def build_command(self, args: dict) -> list[str]:
        return ["floss", "--json", args.get("path", "")]


# ── Dynamic Analysis Tools ──

class StraceTool(BaseTool):
    name = "strace"
    description = "Trace system calls of a process"
    timeout_seconds = 60

    def build_command(self, args: dict) -> list[str]:
        return ["strace", "-f", "-o", "/dev/stdout", args.get("path", "")]


class LtraceTool(BaseTool):
    name = "ltrace"
    description = "Trace library calls of a process"
    timeout_seconds = 60

    def build_command(self, args: dict) -> list[str]:
        return ["ltrace", "-e", "*", "-o", "/dev/stdout", args.get("path", "")]


# ── Deobfuscation Tools ──

class PEAnalysisTool(BaseTool):
    name = "pe_analysis"
    description = "PE section analysis with entropy and import scanning"
    timeout_seconds = 30

    def build_command(self, args: dict) -> list[str]:
        return ["python3", "-c",
                "import pefile,sys;pe=pefile.PE(sys.argv[1]);"
                "[print(f'{s.Name.decode().rstrip(chr(0)):12} entropy={s.get_entropy():.4f} raw={s.SizeOfRawData}') for s in pe.sections]",
                args.get("path", "")]


class LIEFTool(BaseTool):
    name = "lief_parse"
    description = "Parse PE/ELF/Mach-O with LIEF — imports, exports, sections, resources"
    timeout_seconds = 30

    def build_command(self, args: dict) -> list[str]:
        return ["python3", "-c",
                "import lief,sys,json;"
                "b=lief.parse(sys.argv[1]);"
                "print(f'Format: {b.format.name}');"
                "print(f'Sections: {len(list(b.sections))}');"
                "[print(f'  {s.name}: size={s.size} entropy={s.entropy:.4f}') for s in b.sections];"
                "print(f'Imports: {len(list(b.imports)) if hasattr(b,\"imports\") else 0}');"
                "print(f'Exports: {len(list(b.exported_functions)) if hasattr(b,\"exported_functions\") else 0}')",
                args.get("path", "")]


def register_all_tools():
    """Register all OOP-style tool wrappers."""
    for tool_cls in [
        FileTypeTool, StringsTool, EntropyTool, YaraTool, HashTool,
        ExiftoolTool, CapaTool, FlossTool, StraceTool, LtraceTool,
        PEAnalysisTool, LIEFTool,
    ]:
        register_tool(tool_cls())
