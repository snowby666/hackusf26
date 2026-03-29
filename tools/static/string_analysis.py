"""
String extraction and pattern matching tools.
"""

from tools.base import SAMPLE_MOUNT

STRING_TOOLS = {
    "strings": {
        "cmd": ["strings", "-n", "6", SAMPLE_MOUNT],
        "timeout": 30,
        "desc": "Extract ASCII strings (min 6 chars)",
    },
    "strings_wide": {
        "cmd": ["strings", "-e", "l", SAMPLE_MOUNT],
        "timeout": 30,
        "desc": "Extract wide UTF-16LE strings",
    },
    "grep_urls": {
        "cmd": ["grep", "-oiE", "https?://[a-zA-Z0-9./?=_&%-]+", SAMPLE_MOUNT],
        "timeout": 15,
        "desc": "Extract all URLs from the file",
    },
    "grep_ips": {
        "cmd": ["grep", "-oE", r"[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}", SAMPLE_MOUNT],
        "timeout": 15,
        "desc": "Extract all IPv4 addresses",
    },
    "grep_registry": {
        "cmd": ["grep", "-ioE", r"HKLM\\[^ \"']+|HKCU\\[^ \"']+|HKCR\\[^ \"']+", SAMPLE_MOUNT],
        "timeout": 15,
        "desc": "Extract Windows registry key references",
    },
    "grep_apis": {
        "cmd": ["grep", "-oiE",
                "WScript\\.Shell|Scripting\\.FileSystemObject|MSXML2\\."
                "XMLHTTP|ADODB\\.Stream|WinHttp|ActiveXObject|"
                "CreateObject|eval\\(|Function\\(|fromCharCode|"
                "cmd\\.exe|powershell|regsvr32|rundll32|schtasks|"
                "VirtualAlloc|WriteProcessMemory|CreateRemoteThread|"
                "URLDownloadToFile|ShellExecute",
                SAMPLE_MOUNT],
        "timeout": 15,
        "desc": "Find suspicious API calls, COM objects, and execution methods",
    },
    "grep_base64": {
        "cmd": ["grep", "-oE", "[A-Za-z0-9+/]{40,}={0,2}", SAMPLE_MOUNT],
        "timeout": 15,
        "desc": "Extract base64-encoded blobs (40+ chars)",
    },
    "grep_persistence": {
        "cmd": ["grep", "-ioE",
                r"CurrentVersion\\Run|Scheduled|schtasks|OnLogon|"
                r"Startup|autorun|HKCU.*Run|AppInit_DLLs",
                SAMPLE_MOUNT],
        "timeout": 15,
        "desc": "Find persistence mechanism indicators",
    },
    "grep_crypto": {
        "cmd": ["grep", "-ioE",
                r"AES|RSA|RC4|DES|Blowfish|Rijndael|CryptEncrypt|CryptDecrypt|"
                r"BCrypt|CryptoAPI|CNG|OpenSSL|mbedtls|wolfSSL|"
                r"-----BEGIN .* KEY-----|-----BEGIN CERTIFICATE-----",
                SAMPLE_MOUNT],
        "timeout": 15,
        "desc": "Find cryptographic library references, keys, and certificates",
    },
    "grep_credentials": {
        "cmd": ["grep", "-ioE",
                r"password|passwd|secret|token|api_key|apikey|auth|credential|"
                r"login|username|user_?name|ssh_key|private.?key|access.?key",
                SAMPLE_MOUNT],
        "timeout": 15,
        "desc": "Find credential and authentication references",
    },
}
