"""
JavaScript deobfuscation tools — pure-Python implementations that run
inside the Docker sandbox via the TOOL_COMMANDS registry.

Covers: JSFuck, JJEncode, AAEncode, eval-packing, string array rotation,
fromCharCode, base64 blobs, multi-layer encoding chains.
"""

from tools.base import SAMPLE_MOUNT

DEOBFUSCATION_TOOLS = {
    "pyjsclear": {
        "cmd": ["python3", "-c", """
import sys
try:
    from pyjsclear import deobfuscate
    code = open(sys.argv[1], 'r', errors='replace').read()
    if len(code) > 500_000:
        lines = code.split('\\n')
        seen = set()
        unique = []
        for line in lines:
            sig = line.strip()[:100]
            if sig and sig not in seen:
                seen.add(sig)
                unique.append(line.strip())
        code = '\\n'.join(unique)
    result = deobfuscate(code[:200_000], max_passes=30)
    print(result[:15000])
except ImportError:
    print("pyjsclear not installed — run: pip install pyjsclear")
except Exception as e:
    print(f"PyJSClear error: {e}")
""", SAMPLE_MOUNT],
        "timeout": 60,
        "desc": "PyJSClear: multi-pass JS deobfuscator — handles JSFuck, JJEncode, AAEncode, eval-packing, string array decoding, control-flow unflattening",
    },

    "js_deobfuscate_multilayer": {
        "cmd": ["python3", "-c", """
import re, sys, base64, json, collections

data = open(sys.argv[1], 'r', errors='replace').read()
results = {"layers": [], "iocs": {"urls": [], "ips": [], "domains": [], "file_paths": [], "registry_keys": []}}

current = data
for layer_num in range(10):
    changed = False

    # Layer: hex escape sequences (\\x41\\x42 -> AB)
    hex_matches = re.findall(r'(?:\\\\x[0-9a-fA-F]{2}){4,}', current)
    if hex_matches:
        for hm in hex_matches:
            try:
                decoded = bytes.fromhex(hm.replace('\\\\x', '')).decode('utf-8', 'replace')
                current = current.replace(hm, decoded)
                changed = True
            except: pass
        if changed:
            results["layers"].append({"layer": layer_num + 1, "technique": "hex_escape", "count": len(hex_matches)})

    # Layer: unicode escapes (\\u0041 -> A)
    uni_matches = re.findall(r'(?:\\\\u[0-9a-fA-F]{4}){4,}', current)
    if uni_matches:
        for um in uni_matches:
            try:
                decoded = um.encode().decode('unicode_escape')
                current = current.replace(um, decoded)
                changed = True
            except: pass
        if changed:
            results["layers"].append({"layer": layer_num + 1, "technique": "unicode_escape", "count": len(uni_matches)})

    # Layer: String.fromCharCode
    fcc = re.findall(r'(?:String\\.)?fromCharCode\\(([\\d,\\s]+)\\)', current)
    if fcc:
        for seq in fcc:
            try:
                decoded = ''.join(chr(int(c.strip())) for c in seq.split(',') if c.strip().isdigit())
                current = current.replace(f'fromCharCode({seq})', f'"{decoded}"')
                changed = True
            except: pass
        if changed:
            results["layers"].append({"layer": layer_num + 1, "technique": "fromCharCode", "count": len(fcc)})

    # Layer: base64
    b64 = re.findall(r'["\\']((?:[A-Za-z0-9+/]{4}){10,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?)["\\'"]', current)
    if b64:
        for blob in b64:
            try:
                decoded = base64.b64decode(blob).decode('utf-8', 'replace')
                if len(decoded) > 10 and decoded.isprintable():
                    current = current.replace(blob, decoded)
                    changed = True
            except: pass
        if changed:
            results["layers"].append({"layer": layer_num + 1, "technique": "base64", "count": len(b64)})

    # Layer: percent-encoded strings
    pct = re.findall(r'(?:%[0-9A-Fa-f]{2}){5,}', current)
    if pct:
        from urllib.parse import unquote
        for p in pct:
            try:
                decoded = unquote(p)
                current = current.replace(p, decoded)
                changed = True
            except: pass
        if changed:
            results["layers"].append({"layer": layer_num + 1, "technique": "percent_encoding", "count": len(pct)})

    if not changed:
        break

# Extract IOCs from decoded content
results["iocs"]["urls"] = list(set(re.findall(r'https?://[a-zA-Z0-9./?=_&:%-]+', current)))[:20]
results["iocs"]["ips"] = list(set(re.findall(r'\\b(?:[0-9]{1,3}\\.){3}[0-9]{1,3}\\b', current)))[:20]
results["iocs"]["file_paths"] = list(set(re.findall(r'[A-Z]:\\\\[\\\\\\w.\\-]+', current)))[:20]
results["iocs"]["registry_keys"] = list(set(re.findall(r'(?:HKLM|HKCU|HKCR)[\\\\][^"\\' ]+', current)))[:20]

print(f"=== MULTI-LAYER DEOBFUSCATION ({len(results['layers'])} layers decoded) ===")
for layer in results["layers"]:
    print(f"  Layer {layer['layer']}: {layer['technique']} ({layer['count']} instances)")

print(f"\\n=== DECODED OUTPUT ({len(current)} chars) ===")
print(current[:10000])

if any(results["iocs"].values()):
    print(f"\\n=== EXTRACTED IOCs ===")
    print(json.dumps(results["iocs"], indent=2))
""", SAMPLE_MOUNT],
        "timeout": 45,
        "desc": "Multi-layer JS deobfuscator: iteratively strips hex escapes, unicode, fromCharCode, base64, percent-encoding up to 10 layers deep, then extracts IOCs",
    },

    "decode_multilayer": {
        "cmd": ["python3", "-c", """
import sys, base64, gzip, zlib, bz2, lzma, binascii, json

data = open(sys.argv[1], 'rb').read()
text_data = data.decode('utf-8', errors='replace')
layers = []

current = data
for attempt in range(20):
    decoded = None
    technique = None

    # Try base64
    try:
        stripped = current.strip()
        if all(c in b'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=\\n\\r ' for c in stripped):
            d = base64.b64decode(stripped)
            if len(d) > 10:
                decoded, technique = d, "base64"
    except: pass

    # Try gzip
    if not decoded:
        try:
            if current[:2] == b'\\x1f\\x8b':
                decoded, technique = gzip.decompress(current), "gzip"
        except: pass

    # Try zlib
    if not decoded:
        try:
            decoded, technique = zlib.decompress(current), "zlib"
        except:
            try:
                decoded, technique = zlib.decompress(current, -15), "raw_deflate"
            except: pass

    # Try bz2
    if not decoded:
        try:
            if current[:2] == b'BZ':
                decoded, technique = bz2.decompress(current), "bz2"
        except: pass

    # Try lzma/xz
    if not decoded:
        try:
            decoded, technique = lzma.decompress(current), "lzma"
        except: pass

    # Try hex
    if not decoded:
        try:
            stripped = current.strip().replace(b' ', b'').replace(b'\\n', b'')
            if all(c in b'0123456789abcdefABCDEF' for c in stripped) and len(stripped) > 20:
                decoded, technique = binascii.unhexlify(stripped), "hex"
        except: pass

    if decoded:
        layers.append({"layer": attempt + 1, "technique": technique, "size": len(decoded)})
        current = decoded
    else:
        break

print(f"=== MULTI-LAYER DECODE ({len(layers)} layers) ===")
for l in layers:
    print(f"  Layer {l['layer']}: {l['technique']} -> {l['size']} bytes")
print(f"\\n=== FINAL OUTPUT ===")
try:
    output = current.decode('utf-8', errors='replace')
except:
    output = repr(current[:5000])
print(output[:10000])
""", SAMPLE_MOUNT],
        "timeout": 30,
        "desc": "Automated multi-layer unpacker: iteratively decodes base64, gzip, zlib, bz2, lzma, hex — handles up to 20 nested encoding layers",
    },
}
