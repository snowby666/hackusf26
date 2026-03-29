"""
Smart content reading tools — handles junk-padded, obfuscated,
and multi-megabyte files intelligently.
"""

from tools.base import SAMPLE_MOUNT

CONTENT_TOOLS = {
    "unique_lines": {
        "cmd": ["python3", "-c", """
import sys
data = open(sys.argv[1], 'r', errors='replace').read()
lines = data.split('\\n')
seen = set()
unique = []
for i, line in enumerate(lines):
    stripped = line.strip()
    if not stripped:
        continue
    sig = stripped[:80]
    if sig not in seen:
        seen.add(sig)
        unique.append((i+1, len(line), stripped))
print(f"Total lines: {len(lines)}, Unique lines: {len(unique)}")
print()
for lineno, length, content in unique[:30]:
    preview = content[:2000]
    print(f"--- Line {lineno} ({length} chars) ---")
    print(preview)
    print()
""", SAMPLE_MOUNT],
        "timeout": 30,
        "desc": "CRITICAL: Extract only UNIQUE lines from the file — instantly reveals real code hidden in junk padding. Use this FIRST on obfuscated files.",
    },
    "read_line": {
        "cmd": ["python3", "-c", """
import sys
lineno = 1
data = open(sys.argv[1], 'r', errors='replace').read()
lines = data.split('\\n')
for i, line in enumerate(lines):
    stripped = line.strip()
    if stripped and len(stripped) > 20:
        if stripped[:80] != (lines[max(0,i-1)].strip()[:80] if i > 0 else ''):
            print(f"=== Line {i+1} ({len(line)} chars) ===")
            print(stripped[:5000])
            print()
""", SAMPLE_MOUNT],
        "timeout": 30,
        "desc": "Read all distinct code lines with up to 5000 chars each — reveals full payload code",
    },
    "head_text": {
        "cmd": ["head", "-c", "8000", SAMPLE_MOUNT],
        "timeout": 10,
        "desc": "Read first 8KB of file as text",
    },
    "tail_text": {
        "cmd": ["tail", "-c", "8000", SAMPLE_MOUNT],
        "timeout": 10,
        "desc": "Read last 8KB of file — execution logic often at end",
    },
    "read_middle": {
        "cmd": ["python3", "-c",
                "import sys;f=open(sys.argv[1],'rb');d=f.read();n=len(d);"
                "mid=max(0,n//2-4000);print(d[mid:mid+8000].decode('utf-8','replace'))",
                SAMPLE_MOUNT],
        "timeout": 15,
        "desc": "Read 8KB from the middle of the file",
    },
    "find_payload": {
        "cmd": ["python3", "-c", """
import sys, re, collections
data = open(sys.argv[1], 'r', errors='replace').read()
lines = data.split('\\n')
total = len(lines)

code_patterns = re.compile(
    r'function |var |eval|ActiveXObject|CreateObject|WScript|'
    r'fromCharCode|String\\.fromCharCode|new Array|prototype|'
    r'document\\.|window\\.|http|ADODB|Shell|FileSystem|'
    r'\\bif\\s*\\(|\\bfor\\s*\\(|\\bwhile\\s*\\(|return |try\\s*{|catch',
    re.IGNORECASE
)
junk_chars = set('IMLRHNEGARimlrhnegar\u279f\u0167\u230b\u3010\u13ab\u31e0\u01b6\u1ee7\U0001f363 +=";\\.\\t\\n\\r')

scored = []
seen_sigs = set()
for i, line in enumerate(lines):
    s = line.strip()
    if not s or len(s) < 20:
        continue
    sig = s[:100]
    if sig in seen_sigs:
        continue
    seen_sigs.add(sig)
    code_hits = len(code_patterns.findall(s))
    ascii_ratio = sum(1 for c in s[:500] if c.isascii() and c.isalnum()) / min(len(s), 500)
    junk_ratio = sum(1 for c in s[:500] if c in junk_chars) / min(len(s), 500)
    score = code_hits * 10 + ascii_ratio * 5 - junk_ratio * 8
    scored.append((score, i+1, len(s), s))

scored.sort(reverse=True)
print(f"File: {total} lines, {len(seen_sigs)} unique")
print()
for score, lineno, length, content in scored[:10]:
    print(f"--- Line {lineno} (score={score:.1f}, {length} chars) ---")
    print(content[:3000])
    print()
""", SAMPLE_MOUNT],
        "timeout": 30,
        "desc": "SMART payload finder: scores each unique line by code patterns vs junk to find the real malicious code",
    },
}
