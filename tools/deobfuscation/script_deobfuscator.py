"""
Script deobfuscation tools — PowerShell, VBA, and generic script payloads.
"""

from tools.base import SAMPLE_MOUNT

SCRIPT_DEOBFUSCATION_TOOLS = {
    "deobfuscate_powershell": {
        "cmd": ["python3", "-c", """
import re, sys, base64, json

data = open(sys.argv[1], 'r', errors='replace').read()
findings = {"techniques": [], "decoded_commands": [], "iocs": {"urls": [], "ips": [], "file_paths": []}}

# IEX / Invoke-Expression extraction
iex_patterns = [
    r'(?:IEX|Invoke-Expression)\\s*\\((.+?)\\)',
    r'\\|\\s*(?:IEX|Invoke-Expression)',
    r'\\.\\s*Invoke\\s*\\((.+?)\\)',
]
for pat in iex_patterns:
    matches = re.findall(pat, data, re.IGNORECASE | re.DOTALL)
    if matches:
        findings["techniques"].append("IEX/Invoke-Expression")
        break

# -EncodedCommand / -ec
ec_match = re.search(r'(?:-enc(?:odedcommand)?|-ec)\\s+([A-Za-z0-9+/=]+)', data, re.IGNORECASE)
if ec_match:
    try:
        decoded = base64.b64decode(ec_match.group(1)).decode('utf-16-le', errors='replace')
        findings["decoded_commands"].append({"type": "EncodedCommand", "value": decoded[:3000]})
        findings["techniques"].append("EncodedCommand")
    except: pass

# Generic base64 blobs
b64_blobs = re.findall(r'["\\']((?:[A-Za-z0-9+/]{4}){20,}={0,2})["\\'"]', data)
for blob in b64_blobs[:5]:
    try:
        for encoding in ['utf-16-le', 'utf-8', 'ascii']:
            decoded = base64.b64decode(blob).decode(encoding, errors='replace')
            if decoded.isprintable() and len(decoded) > 10:
                findings["decoded_commands"].append({"type": f"base64_{encoding}", "value": decoded[:2000]})
                findings["techniques"].append(f"Base64 ({encoding})")
                break
    except: pass

# String concatenation ("a"+"b" pattern)
concat_pattern = re.findall(r'(?:["\\'](\\w+)["\\'"]\\s*\\+\\s*){3,}', data)
if concat_pattern:
    findings["techniques"].append("String concatenation")

# Char/byte array construction
char_arrays = re.findall(r'\\[char\\]\\s*(\\d+)', data, re.IGNORECASE)
if len(char_arrays) > 5:
    decoded = ''.join(chr(int(c)) for c in char_arrays if 0 < int(c) < 65536)
    findings["decoded_commands"].append({"type": "char_array", "value": decoded[:2000]})
    findings["techniques"].append("Char array construction")

# -Replace / -creplace chains
replace_chains = re.findall(r"-(?:c?replace)\\s+['\"](.+?)['\"]\\s*,\\s*['\"](.+?)['\"]", data, re.IGNORECASE)
if len(replace_chains) > 2:
    findings["techniques"].append(f"Replace chain ({len(replace_chains)} substitutions)")

# Format string obfuscation ("{0}{2}{1}" -f "a","b","c")
fmt_matches = re.findall(r'"([^"]*\\{\\d+\\}[^"]*)"\\s*-f\\s*(.+?)(?:\\n|;|$)', data, re.IGNORECASE)
for fmt, args in fmt_matches[:5]:
    try:
        parts = [a.strip().strip("'\"") for a in args.split(',')]
        result = fmt.format(*parts)
        findings["decoded_commands"].append({"type": "format_string", "value": result[:1000]})
        findings["techniques"].append("Format string obfuscation")
    except: pass

# Reverse strings
rev_match = re.search(r"\\[\\s*(?:(?:'[^']+',?\\s*){5,})\\s*\\]", data)
if rev_match:
    findings["techniques"].append("Array reversal")

# IOC extraction
findings["iocs"]["urls"] = list(set(re.findall(r'https?://[\\w./?=&%-]+', data)))[:20]
findings["iocs"]["ips"] = list(set(re.findall(r'\\b(?:[0-9]{1,3}\\.){3}[0-9]{1,3}\\b', data)))[:20]
findings["iocs"]["file_paths"] = list(set(re.findall(r'[A-Z]:\\\\[\\\\\\w.\\-]+', data)))[:15]

print("=== POWERSHELL DEOBFUSCATION ===")
print(f"Techniques detected: {', '.join(set(findings['techniques'])) or 'None'}")
for cmd in findings["decoded_commands"]:
    print(f"\\n--- Decoded ({cmd['type']}) ---")
    print(cmd["value"])
if any(findings["iocs"].values()):
    print(f"\\n=== IOCs ===")
    print(json.dumps(findings["iocs"], indent=2))
""", SAMPLE_MOUNT],
        "timeout": 30,
        "desc": "PowerShell deobfuscator: decodes EncodedCommand, IEX, char arrays, format strings, replace chains, and extracts IOCs",
    },

    "deobfuscate_vba": {
        "cmd": ["python3", "-c", """
import re, sys, json

data = open(sys.argv[1], 'r', errors='replace').read()
findings = {"techniques": [], "decoded_strings": [], "suspicious_calls": [], "iocs": {}}

# Chr() / ChrW() construction
chr_matches = re.findall(r'(?:Chr[Ww]?)\\s*\\(\\s*(\\d+)\\s*\\)', data, re.IGNORECASE)
if chr_matches:
    decoded = ''.join(chr(int(c)) for c in chr_matches if 0 < int(c) < 65536)
    findings["decoded_strings"].append({"type": "Chr/ChrW", "value": decoded[:3000]})
    findings["techniques"].append(f"Chr() construction ({len(chr_matches)} chars)")

# String concatenation with &
concat_count = data.count(' & "') + data.count(' & Chr')
if concat_count > 10:
    findings["techniques"].append(f"String concatenation ({concat_count} joins)")

# Shell execution
shell_patterns = [
    (r'Shell\\s*\\((.+?)\\)', "Shell()"),
    (r'WScript\\.Shell', "WScript.Shell"),
    (r'Scripting\\.FileSystemObject', "FileSystemObject"),
    (r'ADODB\\.Stream', "ADODB.Stream"),
    (r'MSXML2\\.XMLHTTP', "XMLHTTP"),
    (r'Microsoft\\.XMLHTTP', "XMLHTTP"),
    (r'CreateObject\\s*\\(["\\'](.*?)["\\'"]\\)', "CreateObject"),
    (r'GetObject\\s*\\(["\\'](.*?)["\\'"]\\)', "GetObject"),
    (r'Shell\\.Application', "Shell.Application"),
]
for pat, name in shell_patterns:
    matches = re.findall(pat, data, re.IGNORECASE)
    if matches:
        findings["suspicious_calls"].append({"api": name, "instances": len(matches), "samples": matches[:3]})

# Auto_Open / Document_Open macros
auto_triggers = re.findall(r'(?:Auto_?Open|Document_?Open|Workbook_?Open|Auto_?Close|AutoExec)', data, re.IGNORECASE)
if auto_triggers:
    findings["techniques"].append(f"Auto-execution triggers: {', '.join(set(auto_triggers))}")

# StrReverse
rev = re.findall(r'StrReverse\\s*\\(["\\'](.*?)["\\'"]\\)', data, re.IGNORECASE)
if rev:
    for r_str in rev[:10]:
        findings["decoded_strings"].append({"type": "StrReverse", "value": r_str[::-1]})
    findings["techniques"].append("StrReverse obfuscation")

# Environ() access
env = re.findall(r'Environ\\s*\\(["\\'](.*?)["\\'"]\\)', data, re.IGNORECASE)
if env:
    findings["techniques"].append(f"Environ access: {', '.join(set(env))}")

findings["iocs"]["urls"] = list(set(re.findall(r'https?://[\\w./?=&%-]+', data)))[:20]
findings["iocs"]["file_paths"] = list(set(re.findall(r'[A-Z]:\\\\[\\\\\\w.\\-]+', data)))[:15]

print("=== VBA/MACRO DEOBFUSCATION ===")
print(f"Techniques: {', '.join(findings['techniques']) or 'None'}")
for s in findings["decoded_strings"]:
    print(f"\\n--- Decoded ({s['type']}) ---")
    print(s["value"])
for c in findings["suspicious_calls"]:
    print(f"\\nSuspicious: {c['api']} ({c['instances']}x) — {c['samples']}")
if any(findings["iocs"].values()):
    print(f"\\n=== IOCs ===")
    print(json.dumps(findings["iocs"], indent=2))
""", SAMPLE_MOUNT],
        "timeout": 30,
        "desc": "VBA/Macro deobfuscator: decodes Chr(), StrReverse, string concatenation, detects auto-exec triggers, suspicious COM objects, and extracts IOCs",
    },
}
