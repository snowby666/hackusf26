"""
Binary structure analysis and hex dump tools.
"""

from tools.base import SAMPLE_MOUNT

BINARY_TOOLS = {
    "xxd": {
        "cmd": ["xxd", "-l", "256", SAMPLE_MOUNT],
        "timeout": 10,
        "desc": "Hex dump first 256 bytes (magic bytes, headers)",
    },
    "head_bytes": {
        "cmd": ["xxd", "-l", "1024", SAMPLE_MOUNT],
        "timeout": 10,
        "desc": "Hex dump first 1024 bytes for header analysis",
    },
    "readelf": {
        "cmd": ["readelf", "-h", SAMPLE_MOUNT],
        "timeout": 15,
        "desc": "Read ELF header (Linux binaries)",
    },
    "objdump_headers": {
        "cmd": ["objdump", "-f", SAMPLE_MOUNT],
        "timeout": 15,
        "desc": "Display binary file headers",
    },
    "yara": {
        "cmd": ["yara", "-s", "-r", "/usr/share/yara-rules/", SAMPLE_MOUNT],
        "timeout": 60,
        "desc": "Run YARA rules against the file",
    },
    "entropy": {
        "cmd": ["python3", "-c",
                "import math,collections,sys;data=open(sys.argv[1],'rb').read();"
                "c=collections.Counter(data);n=len(data);"
                "e=-sum(f/n*math.log2(f/n) for f in c.values()) if n else 0;"
                "print(f'entropy: {e:.4f}  size: {n}  lines: {data.count(10)}')",
                SAMPLE_MOUNT],
        "timeout": 15,
        "desc": "Shannon entropy + size + line count — high entropy = packed/encrypted",
    },
    "line_count": {
        "cmd": ["wc", "-l", "-c", SAMPLE_MOUNT],
        "timeout": 5,
        "desc": "Line count and byte count",
    },

    "rich_header": {
        "cmd": ["python3", "-c", """
import sys
try:
    import pefile
except ImportError:
    print("pefile not installed"); sys.exit(0)

pe = pefile.PE(sys.argv[1])
if hasattr(pe, 'RICH_HEADER') and pe.RICH_HEADER:
    print("=== RICH HEADER (compiler/linker fingerprint) ===")
    print(f"Checksum: 0x{pe.RICH_HEADER.checksum:08x}")
    entries = pe.RICH_HEADER.values if hasattr(pe.RICH_HEADER, 'values') else []
    for entry in entries:
        print(f"  Tool: 0x{entry.get('toolid', 0):04x} v{entry.get('version', 0)} x{entry.get('times', 0)}")
else:
    print("No Rich header found (not a MSVC-compiled PE or stripped)")

# Compilation timestamp
import datetime
ts = pe.FILE_HEADER.TimeDateStamp
dt = datetime.datetime.utcfromtimestamp(ts)
print(f"\\nCompilation: {dt.isoformat()} UTC (raw: 0x{ts:08x})")
if dt.year < 2000 or dt.year > 2026:
    print("[!] Suspicious timestamp — likely forged")

# Debug directory
if hasattr(pe, 'DIRECTORY_ENTRY_DEBUG'):
    for dbg in pe.DIRECTORY_ENTRY_DEBUG:
        if hasattr(dbg, 'entry') and hasattr(dbg.entry, 'PdbFileName'):
            pdb = dbg.entry.PdbFileName.decode('utf-8', 'replace').rstrip('\\x00')
            print(f"PDB path: {pdb}")
""", SAMPLE_MOUNT],
        "timeout": 20,
        "desc": "PE Rich header & debug info: compiler fingerprinting, timestamp validation, PDB path extraction — reveals build environment and potential forgery",
    },

    "detect_packer": {
        "cmd": ["python3", "-c", """
import sys, re

data = open(sys.argv[1], 'rb').read()
text = data.decode('utf-8', 'replace')

PACKER_SIGNATURES = {
    "UPX": [b'UPX0', b'UPX1', b'UPX!'],
    "ASPack": [b'.aspack', b'ASPack'],
    "PECompact": [b'PEC2', b'PECompact2'],
    "Themida/WinLicense": [b'.themida', b'Themida'],
    "VMProtect": [b'.vmp0', b'.vmp1', b'VMProtect'],
    "Enigma Protector": [b'.enigma'],
    "MPRESS": [b'.MPRESS1', b'.MPRESS2'],
    "Petite": [b'.petite', b'Petite'],
    "NSPack": [b'.nsp0', b'.nsp1'],
    "FSG": [b'FSG!'],
    "MEW": [b'MEW'],
    "NsPack": [b'NsPack'],
    "PESpin": [b'.PESpin'],
    "EPACK": [b'.EPACK'],
    "PyInstaller": [b'MEI\\x0c', b'PYZ-00', b'_MEIPASS'],
    "Nuitka": [b'__nuitka_'],
    ".NET Reactor": [b'__EncryptedMethod__', b'NecroBit'],
    "ConfuserEx": [b'ConfuserEx'],
    "Costura.Fody": [b'costura.'],
}

found = []
for name, sigs in PACKER_SIGNATURES.items():
    for sig in sigs:
        if sig in data:
            found.append(name)
            break

print("=== PACKER/PROTECTOR DETECTION ===")
if found:
    for p in found:
        print(f"  [!] {p}")
else:
    print("  No known packer signatures detected")

# Entropy-based detection
import math, collections
c = collections.Counter(data)
n = len(data)
e = -sum(f/n * math.log2(f/n) for f in c.values()) if n else 0
print(f"\\nOverall entropy: {e:.4f}")
if e > 7.2:
    print("[!] Very high entropy — likely packed or encrypted")
elif e > 6.5:
    print("[~] Elevated entropy — possibly compressed or partially packed")
""", SAMPLE_MOUNT],
        "timeout": 15,
        "desc": "Packer/protector detector: signature-based detection for UPX, Themida, VMProtect, PyInstaller, Nuitka, .NET Reactor, ConfuserEx + entropy analysis",
    },
}
