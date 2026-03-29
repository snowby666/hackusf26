# SentinelHive — Tool Inventory

All tools run inside the sandboxed Docker container. No tool has internet access unless explicitly routed through the monitored proxy. Every tool invocation is logged with arguments, stdout, stderr, exit code, and runtime duration.

---

## Architecture: Modular Tool Packages

Tools are organized into three modular sub-packages under `tools/`, each containing focused modules:

```
tools/
├── base.py                      # TOOL_COMMANDS aggregator + BaseTool class
├── registry.py                  # OOP tool wrappers (register_all_tools)
├── runner.py                    # Tool execution engine
├── static/                      # Static analysis
│   ├── file_analysis.py         #   file, sha256sum, md5sum, exiftool, stat
│   ├── string_analysis.py       #   strings, grep_* (urls/ips/apis/base64/persistence/crypto/credentials)
│   ├── binary_analysis.py       #   xxd, readelf, yara, entropy, rich_header, detect_packer
│   └── content_reader.py        #   unique_lines, find_payload, head/tail/middle readers
├── deobfuscation/               # Deobfuscation & unpacking
│   ├── js_deobfuscator.py       #   PyJSClear, multi-layer JS deobfuscation, decode_multilayer
│   ├── script_deobfuscator.py   #   PowerShell & VBA/Macro deobfuscation
│   └── pe_unpacker.py           #   UPX, PE sections, ELF analysis, entropy map, overlay extraction
├── dynamic/                     # Dynamic analysis
│   ├── syscall_tracer.py        #   strace_full, ltrace_libs, filesystem_monitor, process_tree
│   ├── network_monitor.py       #   tcpdump_capture, dns_monitor, fakenet_lite
│   └── capability_analyzer.py   #   capa_analysis, floss_strings, import_capability_scan
└── intel/                       # Threat intelligence (see INTEL_SOURCES.md)
    ├── registry.py              #   Source aggregation
    └── <source>.py              #   Per-source implementations
```

`base.py` aggregates all module-level `dict[str, dict]` exports into a single `TOOL_COMMANDS` dictionary used by the sandbox controller.

---

## Static Analysis Tools

### File Identification (`static/file_analysis.py`)

| Tool | Purpose | Agent |
|---|---|---|
| `file` | True file type via magic bytes | Triage |
| `sha256sum` | SHA-256 hash | Triage |
| `md5sum` | MD5 hash | Triage |
| `exiftool` | Metadata (author, timestamps, producer) | Triage |
| `stat` | File size, permissions, timestamps | Triage |

### String & Pattern Extraction (`static/string_analysis.py`)

| Tool | Purpose | Agent |
|---|---|---|
| `strings` | ASCII strings (min 6 chars) | Triage, RE |
| `strings_wide` | UTF-16LE wide strings | RE |
| `grep_urls` | Extract all URLs | RE, Intel |
| `grep_ips` | Extract all IPv4 addresses | RE, Intel |
| `grep_registry` | Windows registry key references | RE |
| `grep_apis` | Suspicious API calls, COM objects, execution methods | RE |
| `grep_base64` | Base64 blobs (40+ chars) | RE |
| `grep_persistence` | Persistence mechanism indicators | RE |
| `grep_crypto` | Cryptographic library refs, keys, certificates | RE |
| `grep_credentials` | Credential/auth references | RE, Intel |

### Binary Structure (`static/binary_analysis.py`)

| Tool | Purpose | Agent |
|---|---|---|
| `xxd` | Hex dump first 256 bytes (magic bytes) | RE |
| `head_bytes` | Hex dump first 1024 bytes | RE |
| `readelf` | ELF header analysis | RE |
| `objdump_headers` | Binary file headers | RE |
| `yara` | YARA signature matching | Triage, Detection |
| `entropy` | Shannon entropy + size + line count | Triage, RE |
| `line_count` | Line and byte count | Triage |
| `rich_header` | PE Rich header, compilation timestamp, PDB path | RE |
| `detect_packer` | Packer/protector detection (UPX, Themida, VMProtect, PyInstaller, .NET Reactor, etc.) | RE |

### Smart Content Readers (`static/content_reader.py`)

| Tool | Purpose | Agent |
|---|---|---|
| `unique_lines` | Extract unique lines from junk-padded files | RE |
| `read_line` | All distinct code lines with 5000-char previews | RE |
| `head_text` | First 8KB as text | RE |
| `tail_text` | Last 8KB (execution logic often at end) | RE |
| `read_middle` | 8KB from file midpoint | RE |
| `find_payload` | Score lines by code patterns vs junk | RE |

---

## Deobfuscation Tools

### JavaScript Deobfuscation (`deobfuscation/js_deobfuscator.py`)

| Tool | Purpose | Agent |
|---|---|---|
| `pyjsclear` | **PyJSClear** multi-pass deobfuscator — JSFuck, JJEncode, AAEncode, eval-packing, string array decoding, control-flow unflattening | RE |
| `js_deobfuscate_multilayer` | Iterative hex/unicode/fromCharCode/base64/percent-encoding decoder (up to 10 layers) with IOC extraction | RE |
| `decode_multilayer` | Automated binary unpacker — base64, gzip, zlib, bz2, lzma, hex (up to 20 nested layers) | RE |
| `deobfuscate_js` | Comprehensive JS analysis: unique lines, COM objects, URLs, APIs, fromCharCode, base64 | RE |
| `boxjs` | box-js JS emulator: ActiveX/WScript/COM emulation, URL/IOC capture | RE |
| `js_beautify` | Code beautification via jsbeautifier | RE |

### Script Deobfuscation (`deobfuscation/script_deobfuscator.py`)

| Tool | Purpose | Agent |
|---|---|---|
| `deobfuscate_powershell` | PowerShell decoder: EncodedCommand, IEX, char arrays, format strings, replace chains + IOC extraction | RE |
| `deobfuscate_vba` | VBA/Macro decoder: Chr(), StrReverse, auto-exec triggers, COM objects + IOC extraction | RE |

### PE/ELF Unpacking (`deobfuscation/pe_unpacker.py`)

| Tool | Purpose | Agent |
|---|---|---|
| `upx_unpack` | UPX unpacking + string extraction from unpacked binary | RE |
| `pe_sections` | PE section entropy analysis, suspicious API flagging, import analysis | RE |
| `elf_analysis` | ELF header, sections, dynamic symbols, linked libraries | RE |
| `section_entropy_map` | Per-chunk entropy heatmap to locate packed/encrypted regions | RE |
| `overlay_extract` | PE overlay analysis — detects embedded archives, executables, steganography | RE |

---

## Dynamic Analysis Tools

### System Call Tracing (`dynamic/syscall_tracer.py`)

| Tool | Purpose | Agent |
|---|---|---|
| `strace_full` | Full strace: file, process, and network syscalls with categorized output | Behavioral |
| `ltrace_libs` | Library call tracing with suspicious API highlighting | Behavioral |
| `filesystem_monitor` | Before/after filesystem snapshot diff — detects file creation, modification, dropped payloads | Behavioral |
| `process_tree` | Parent-child process relationships, spawned commands | Behavioral |

### Network Monitoring (`dynamic/network_monitor.py`)

| Tool | Purpose | Agent |
|---|---|---|
| `tcpdump_capture` | Packet capture during execution — DNS queries, HTTP requests, unique destinations | Behavioral |
| `dns_monitor` | DNS/network syscall tracing — resolved addresses, destination ports | Behavioral |
| `fakenet_lite` | Lightweight FakeNet on ports 80, 443, 8080, 4444, 5555, 1337 — captures C2 beacons | Behavioral |

### Capability Analysis (`dynamic/capability_analyzer.py`)

| Tool | Purpose | Agent |
|---|---|---|
| `capa_analysis` | Capa capability detection — MITRE ATT&CK techniques, grouped by namespace | RE, Triage |
| `floss_strings` | FLOSS obfuscated string extraction — decoded, stack, tight strings | RE |
| `import_capability_scan` | Import-based capability mapping to ATT&CK — injection, hollowing, credential theft, C2, evasion | RE |

---

## OOP Tool Wrappers (`registry.py`)

These tools use the `BaseTool` class interface and are registered via `register_all_tools()`:

| Tool Class | Name | Purpose |
|---|---|---|
| `FileTypeTool` | file | Magic byte detection |
| `StringsTool` | strings | String extraction with encoding options |
| `EntropyTool` | entropy_calc | Section entropy calculation |
| `YaraTool` | yara | YARA rule scanning |
| `HashTool` | sha256sum | SHA-256 hashing |
| `ExiftoolTool` | exiftool | Metadata extraction |
| `CapaTool` | capa | Capability detection (JSON) |
| `FlossTool` | floss | Obfuscated string extraction (JSON) |
| `StraceTool` | strace | System call tracing |
| `LtraceTool` | ltrace | Library call tracing |
| `PEAnalysisTool` | pe_analysis | PE section entropy & imports |
| `LIEFTool` | lief_parse | Cross-platform binary parsing (PE/ELF/Mach-O) |

---

## Integrated Libraries

Libraries installed in the sandbox Docker image:

| Library | Version | Purpose |
|---|---|---|
| **pefile** | 2024.8.26 | PE header parsing, section analysis, import/export tables |
| **oletools** | 0.60.2 | Office document analysis (VBA, OLE streams) |
| **pdfminer.six** | 20231228 | PDF text extraction and analysis |
| **yara-python** | ≥4.5.0 | YARA rule matching from Python |
| **jsbeautifier** | ≥1.15.0 | JavaScript code beautification |
| **PyJSClear** | ≥0.1.5 | Multi-pass JS deobfuscation (JSFuck, JJEncode, AAEncode, eval-packing) |
| **LIEF** | ≥0.15.0 | Cross-platform binary parser (PE/ELF/Mach-O) |
| **Capstone** | ≥5.0.0 | Multi-architecture disassembly framework |
| **box-js** | latest (npm) | JavaScript emulator (ActiveX/WScript/COM) |

---

## Threat Intelligence Tools

See [INTEL_SOURCES.md](INTEL_SOURCES.md) for the full list of integrated threat intelligence sources (VirusTotal, MalwareBazaar, URLhaus, ThreatFox, AbuseIPDB, CIRCL, Check-The-Sum, Shodan, PolySwarm, Filescan.io).

---

## Tool Execution Model

All tools are wrapped in a `ToolRunner` class that:

1. Validates arguments against a schema
2. Enforces a per-tool timeout (default: 30s, max: 300s)
3. Captures stdout, stderr, exit code
4. Logs the invocation to the case audit trail
5. Returns a `ToolResult` object to the requesting agent

```python
@dataclass
class ToolResult:
    tool_name: str
    args: dict
    stdout: str
    stderr: str
    exit_code: int
    runtime_ms: int
    truncated: bool      # True if output was trimmed to max_output_bytes
    error: str | None
```

Agents receive `ToolResult` objects and pass them to the LLM for interpretation. The LLM never receives raw bytes — all binary output is hex-encoded or summarized before being passed to the model.

---

## Adding a New Tool

**Option 1: Command-based tool** (preferred for simple shell commands)

1. Add to the appropriate module in `tools/static/`, `tools/deobfuscation/`, or `tools/dynamic/`
2. Define as a dict entry: `{"cmd": [...], "timeout": N, "desc": "..."}`
3. The tool is automatically picked up by `base.py`'s `_build_tool_commands()`

**Option 2: OOP tool** (for tools needing custom arg validation or output parsing)

1. Create a `BaseTool` subclass in `tools/registry.py`
2. Implement `build_command()` and optionally `validate_args()` / `parse_output()`
3. Add to `register_all_tools()`

```python
class BaseTool:
    name: str
    description: str          # shown to the agent in its tool list
    timeout_seconds: int
    max_output_bytes: int

    def validate_args(self, args: dict) -> bool: ...
    def build_command(self, args: dict) -> list[str]: ...
    def parse_output(self, result: ToolResult) -> str: ...  # format for LLM
```
