"""
Capability analysis tools — capa, FLOSS, and import/string-based
capability detection.
"""

from tools.base import SAMPLE_MOUNT

CAPABILITY_TOOLS = {
    "capa_analysis": {
        "cmd": ["bash", "-c",
                "capa --json \"$1\" 2>/dev/null | python3 -c \""
                "import sys,json;"
                "d=json.load(sys.stdin);"
                "rules=d.get('rules',{});"
                "print(f'=== CAPA: {len(rules)} capabilities detected ===');"
                "by_ns={};"
                "[by_ns.setdefault(v.get('meta',{}).get('namespace','other'),[]).append(k) for k,v in rules.items()];"
                "[print(f'\\n--- {ns} ({len(caps)}) ---') or [print(f'  - {c}') for c in caps] for ns,caps in sorted(by_ns.items())];"
                "atk=[v.get('meta',{}).get('att&ck',[]) for v in rules.values()];"
                "flat=[t.get('id','') for sub in atk for t in (sub if isinstance(sub,list) else [sub]) if isinstance(t,dict)];"
                "print(f'\\n=== MITRE ATT&CK: {len(set(flat))} techniques ===');"
                "[print(f'  {t}') for t in sorted(set(flat))]"
                "\" || echo 'capa not available or unsupported file format'",
                "--", SAMPLE_MOUNT],
        "timeout": 120,
        "desc": "Capa capability detection: identifies ATT&CK techniques, malware behaviors, and capabilities from PE/ELF binaries — groups by namespace",
    },

    "floss_strings": {
        "cmd": ["bash", "-c",
                "floss --json \"$1\" 2>/dev/null | python3 -c \""
                "import sys,json;"
                "d=json.load(sys.stdin);"
                "static=d.get('strings',{}).get('static_strings',[]);"
                "decoded=d.get('strings',{}).get('decoded_strings',[]);"
                "stack=d.get('strings',{}).get('stack_strings',[]);"
                "tight=d.get('strings',{}).get('tight_strings',[]);"
                "print(f'=== FLOSS RESULTS ===');"
                "print(f'Static: {len(static)}, Decoded: {len(decoded)}, Stack: {len(stack)}, Tight: {len(tight)}');"
                "print('\\n--- DECODED (obfuscated strings recovered) ---');"
                "[print(f'  {s}') for s in decoded[:50]];"
                "print('\\n--- STACK STRINGS ---');"
                "[print(f'  {s}') for s in stack[:30]];"
                "print('\\n--- TIGHT STRINGS ---');"
                "[print(f'  {s}') for s in tight[:30]]"
                "\" || echo 'floss not available or unsupported file format'",
                "--", SAMPLE_MOUNT],
        "timeout": 120,
        "desc": "FLOSS obfuscated string extraction: recovers decoded, stack-constructed, and tight strings from executables — reveals hidden C2 URLs, API names, and config data",
    },

    "import_capability_scan": {
        "cmd": ["python3", "-c", """
import sys, json

CAPABILITY_MAP = {
    "Process Injection": ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread",
                          "NtCreateThreadEx", "RtlCreateUserThread", "QueueUserAPC",
                          "NtMapViewOfSection", "NtUnmapViewOfSection", "SetWindowsHookEx"],
    "Process Hollowing": ["NtUnmapViewOfSection", "NtWriteVirtualMemory", "NtResumeThread",
                          "NtSetContextThread", "CreateProcessW"],
    "Credential Theft": ["CredEnumerateA", "CryptUnprotectData", "LsaCallAuthenticationPackage",
                         "SamQueryInformationUser", "NetUserEnum"],
    "Persistence": ["RegSetValueExA", "RegSetValueExW", "CreateServiceA", "CreateServiceW",
                    "SchRpcRegisterTask", "SetWindowsHookExA"],
    "Defense Evasion": ["NtSetInformationThread", "IsDebuggerPresent", "CheckRemoteDebuggerPresent",
                        "NtQueryInformationProcess", "SetThreadContext", "SuspendThread"],
    "C2 Communication": ["InternetOpenA", "InternetConnectA", "HttpOpenRequestA",
                         "HttpSendRequestA", "URLDownloadToFileA", "WinHttpOpen",
                         "WSAStartup", "connect", "send", "recv"],
    "File Operations": ["CreateFileA", "WriteFile", "DeleteFileA", "MoveFileA",
                        "CopyFileA", "FindFirstFileA"],
    "Encryption": ["CryptEncrypt", "CryptDecrypt", "CryptGenKey", "CryptImportKey",
                   "BCryptEncrypt", "BCryptDecrypt"],
    "Privilege Escalation": ["AdjustTokenPrivileges", "OpenProcessToken", "LookupPrivilegeValueA",
                             "ImpersonateLoggedOnUser", "DuplicateTokenEx"],
    "Anti-Analysis": ["Sleep", "GetTickCount", "QueryPerformanceCounter",
                      "NtDelayExecution", "OutputDebugStringA", "SetUnhandledExceptionFilter"],
}

path = sys.argv[1]
data = open(path, 'rb').read()
text = data.decode('utf-8', 'replace')

results = {}
for capability, apis in CAPABILITY_MAP.items():
    found = [api for api in apis if api.encode() in data or api in text]
    if found:
        results[capability] = found

mitre_map = {
    "Process Injection": "T1055",
    "Process Hollowing": "T1055.012",
    "Credential Theft": "T1003",
    "Persistence": "T1547",
    "Defense Evasion": "T1562",
    "C2 Communication": "T1071",
    "Encryption": "T1573",
    "Privilege Escalation": "T1134",
    "Anti-Analysis": "T1497",
}

print("=== CAPABILITY SCAN ===")
if results:
    for cap, apis in sorted(results.items()):
        technique = mitre_map.get(cap, "")
        print(f"\\n[{cap}] {f'({technique})' if technique else ''}")
        for api in apis:
            print(f"  - {api}")
    print(f"\\n=== THREAT LEVEL ===")
    high_risk = {"Process Injection", "Process Hollowing", "Credential Theft", "Privilege Escalation"}
    found_high = high_risk & set(results.keys())
    if found_high:
        print(f"HIGH RISK — found: {', '.join(found_high)}")
    elif len(results) > 3:
        print(f"MEDIUM RISK — {len(results)} capabilities detected")
    else:
        print(f"LOW RISK — {len(results)} capabilities detected")
else:
    print("No suspicious capabilities detected via import analysis")
""", SAMPLE_MOUNT],
        "timeout": 20,
        "desc": "Import-based capability scan: maps Windows API imports to ATT&CK techniques — detects injection, hollowing, credential theft, C2, evasion, and persistence",
    },
}
