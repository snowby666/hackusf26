"""
File identification and metadata extraction tools.
"""

from tools.base import SAMPLE_MOUNT

FILE_ANALYSIS_TOOLS = {
    "file": {
        "cmd": ["file", "-b", SAMPLE_MOUNT],
        "timeout": 10,
        "desc": "Detect true file type using magic bytes",
    },
    "sha256sum": {
        "cmd": ["sha256sum", SAMPLE_MOUNT],
        "timeout": 10,
        "desc": "Calculate SHA-256 hash",
    },
    "md5sum": {
        "cmd": ["md5sum", SAMPLE_MOUNT],
        "timeout": 10,
        "desc": "Calculate MD5 hash",
    },
    "exiftool": {
        "cmd": ["exiftool", SAMPLE_MOUNT],
        "timeout": 15,
        "desc": "Extract file metadata (author, timestamps, producer)",
    },
    "stat": {
        "cmd": ["stat", SAMPLE_MOUNT],
        "timeout": 5,
        "desc": "File size, permissions, timestamps",
    },
}
