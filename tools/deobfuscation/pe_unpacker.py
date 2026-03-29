"""
PE/ELF unpacking and binary deobfuscation tools.

Covers: UPX, section entropy analysis, overlay extraction, import reconstruction.
"""

from tools.base import SAMPLE_MOUNT

PE_UNPACK_TOOLS = {
    "upx_unpack": {
        "cmd": ["bash", "-c",
                "cp \"$1\" /tmp/upx_sample && "
                "upx -d /tmp/upx_sample -o /tmp/upx_unpacked 2>&1; "
                "echo ''; echo '=== UNPACKED FILE ==='; "
                "file -b /tmp/upx_unpacked 2>/dev/null; "
                "echo ''; strings -n 8 /tmp/upx_unpacked 2>/dev/null | head -100",
                "--", SAMPLE_MOUNT],
        "timeout": 30,
        "desc": "Attempt UPX unpacking and extract strings from the unpacked binary",
    },

    "pe_sections": {
        "cmd": ["python3", "-c", """
import sys, math, collections
try:
    import pefile
except ImportError:
    print("pefile not installed"); sys.exit(0)

pe = pefile.PE(sys.argv[1])
print("=== PE SECTIONS ===")
print(f"{'Name':<12} {'VirtAddr':<12} {'VirtSize':<12} {'RawSize':<12} {'Entropy':<10} {'Flags'}")
for s in pe.sections:
    name = s.Name.decode('utf-8', 'replace').rstrip('\\x00')
    entropy = s.get_entropy()
    flags = []
    if s.Characteristics & 0x20000000: flags.append("EXEC")
    if s.Characteristics & 0x40000000: flags.append("READ")
    if s.Characteristics & 0x80000000: flags.append("WRITE")
    packed = " [PACKED?]" if entropy > 7.0 else ""
    print(f"{name:<12} 0x{s.VirtualAddress:08x} 0x{s.Misc_VirtualSize:08x} 0x{s.SizeOfRawData:08x} {entropy:<10.4f} {'+'.join(flags)}{packed}")

print(f"\\n=== PE HEADER ===")
print(f"Machine: 0x{pe.FILE_HEADER.Machine:04x}")
print(f"Timestamp: {pe.FILE_HEADER.TimeDateStamp}")
print(f"Entry point: 0x{pe.OPTIONAL_HEADER.AddressOfEntryPoint:08x}")
print(f"Image base: 0x{pe.OPTIONAL_HEADER.ImageBase:08x}")
print(f"Subsystem: {pe.OPTIONAL_HEADER.Subsystem}")

# Import analysis
if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
    print(f"\\n=== IMPORTS ({len(pe.DIRECTORY_ENTRY_IMPORT)} DLLs) ===")
    suspicious_apis = {
        'VirtualAlloc', 'VirtualProtect', 'WriteProcessMemory', 'CreateRemoteThread',
        'NtUnmapViewOfSection', 'SetWindowsHookEx', 'LoadLibraryA', 'GetProcAddress',
        'CreateProcessA', 'CreateProcessW', 'WinExec', 'ShellExecuteA', 'URLDownloadToFileA',
        'InternetOpenA', 'HttpSendRequestA', 'CryptEncrypt', 'CryptDecrypt',
        'RegSetValueExA', 'NtCreateThreadEx', 'RtlCreateUserThread',
    }
    for entry in pe.DIRECTORY_ENTRY_IMPORT:
        dll = entry.dll.decode('utf-8', 'replace')
        funcs = [imp.name.decode('utf-8', 'replace') for imp in entry.imports if imp.name]
        suspicious = [f for f in funcs if f in suspicious_apis]
        print(f"  {dll}: {len(funcs)} functions" + (f" [SUSPICIOUS: {', '.join(suspicious)}]" if suspicious else ""))
""", SAMPLE_MOUNT],
        "timeout": 30,
        "desc": "PE section analysis: entropy per section (detects packing), imports with suspicious API flagging, header info",
    },

    "elf_analysis": {
        "cmd": ["python3", "-c", """
import sys, subprocess, json

path = sys.argv[1]

# ELF header
print("=== ELF HEADER ===")
result = subprocess.run(["readelf", "-h", path], capture_output=True, text=True, timeout=10)
print(result.stdout)

# Section headers with entropy
print("=== SECTIONS ===")
result = subprocess.run(["readelf", "-S", path], capture_output=True, text=True, timeout=10)
print(result.stdout)

# Dynamic symbols
print("=== DYNAMIC SYMBOLS ===")
result = subprocess.run(["readelf", "--dyn-syms", path], capture_output=True, text=True, timeout=10)
lines = result.stdout.strip().split('\\n')
suspicious = ['exec', 'system', 'popen', 'fork', 'connect', 'socket', 'bind', 'listen',
              'ptrace', 'mprotect', 'mmap', 'dlopen', 'dlsym', 'unlink', 'chmod', 'chown']
for line in lines:
    is_sus = any(s in line.lower() for s in suspicious)
    if is_sus:
        print(f"  [!] {line.strip()}")
    elif 'FUNC' in line:
        print(f"      {line.strip()}")

# Linked libraries
print("\\n=== LINKED LIBRARIES ===")
result = subprocess.run(["readelf", "-d", path], capture_output=True, text=True, timeout=10)
for line in result.stdout.split('\\n'):
    if 'NEEDED' in line:
        print(f"  {line.strip()}")
""", SAMPLE_MOUNT],
        "timeout": 30,
        "desc": "ELF deep analysis: header, sections, dynamic symbols with suspicious API flagging, linked libraries",
    },

    "section_entropy_map": {
        "cmd": ["python3", "-c", """
import sys, math, collections

data = open(sys.argv[1], 'rb').read()
chunk_size = 256
total = len(data)
chunks = total // chunk_size

print(f"=== ENTROPY MAP (file={total:,} bytes, chunk={chunk_size}B) ===")
high_entropy_regions = []
prev_high = False

for i in range(min(chunks, 2000)):
    chunk = data[i*chunk_size:(i+1)*chunk_size]
    c = collections.Counter(chunk)
    n = len(chunk)
    e = -sum(f/n * math.log2(f/n) for f in c.values()) if n else 0
    if e > 7.0:
        if not prev_high:
            high_entropy_regions.append({"start": i * chunk_size, "end": 0})
        high_entropy_regions[-1]["end"] = (i + 1) * chunk_size
        prev_high = True
    else:
        prev_high = False

if high_entropy_regions:
    print(f"High-entropy regions (>7.0, likely packed/encrypted):")
    for r in high_entropy_regions:
        size = r["end"] - r["start"]
        pct = size / total * 100
        print(f"  0x{r['start']:08x} - 0x{r['end']:08x} ({size:,} bytes, {pct:.1f}%)")
    total_high = sum(r["end"] - r["start"] for r in high_entropy_regions)
    print(f"\\nTotal high-entropy: {total_high:,} bytes ({total_high/total*100:.1f}% of file)")
else:
    print("No high-entropy regions detected (file likely not packed)")
""", SAMPLE_MOUNT],
        "timeout": 20,
        "desc": "Entropy heatmap: identifies packed/encrypted regions by mapping per-chunk entropy across the entire file",
    },

    "overlay_extract": {
        "cmd": ["python3", "-c", """
import sys
try:
    import pefile
except ImportError:
    print("pefile not installed"); sys.exit(0)

pe = pefile.PE(sys.argv[1])
overlay_offset = pe.get_overlay_data_start_offset()
if overlay_offset is None:
    print("No overlay data found")
    sys.exit(0)

data = open(sys.argv[1], 'rb').read()
overlay = data[overlay_offset:]
print(f"=== OVERLAY DATA ===")
print(f"Offset: 0x{overlay_offset:08x}")
print(f"Size: {len(overlay):,} bytes ({len(overlay)/len(data)*100:.1f}% of file)")
print(f"First 32 bytes (hex): {overlay[:32].hex()}")
print(f"Magic bytes: {overlay[:8]}")

# Check if overlay is known format
if overlay[:2] == b'PK':
    print("\\n[!] Overlay appears to be a ZIP archive")
elif overlay[:2] == b'MZ':
    print("\\n[!] Overlay contains an embedded PE executable")
elif overlay[:3] == b'Rar':
    print("\\n[!] Overlay appears to be a RAR archive")
elif overlay[:4] == b'\\x89PNG':
    print("\\n[!] Overlay contains a PNG image (possible steganography)")

# Show printable strings from overlay
import re
strings = re.findall(rb'[\\x20-\\x7e]{8,}', overlay[:10000])
if strings:
    print(f"\\n=== OVERLAY STRINGS ({len(strings)} found) ===")
    for s in strings[:30]:
        print(f"  {s.decode()}")
""", SAMPLE_MOUNT],
        "timeout": 20,
        "desc": "Extract and analyze PE overlay data — detects embedded archives, executables, or steganography payloads hidden after PE structure",
    },
}
