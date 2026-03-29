"""
Dynamic analysis tools — system call tracing, process monitoring, and
filesystem change detection. All run inside the Docker sandbox.
"""

from tools.base import SAMPLE_MOUNT

SYSCALL_TOOLS = {
    "strace_full": {
        "cmd": ["bash", "-c",
                "timeout 30 strace -f -e trace=file,process,network -o /tmp/strace.log "
                "\"$1\" 2>&1 || true; "
                "echo '=== FILE OPERATIONS ==='; "
                "grep -E 'open|creat|unlink|rename|mkdir|chmod|chown' /tmp/strace.log 2>/dev/null | head -50; "
                "echo ''; echo '=== PROCESS OPERATIONS ==='; "
                "grep -E 'execve|clone|fork|kill|ptrace' /tmp/strace.log 2>/dev/null | head -30; "
                "echo ''; echo '=== NETWORK OPERATIONS ==='; "
                "grep -E 'connect|bind|listen|sendto|recvfrom|socket' /tmp/strace.log 2>/dev/null | head -30; "
                "echo ''; echo '=== SUMMARY ==='; "
                "wc -l /tmp/strace.log 2>/dev/null",
                "--", SAMPLE_MOUNT],
        "timeout": 45,
        "desc": "Full strace: traces file, process, and network syscalls with categorized output",
    },

    "ltrace_libs": {
        "cmd": ["bash", "-c",
                "timeout 30 ltrace -e '*' -o /tmp/ltrace.log "
                "\"$1\" 2>&1 || true; "
                "echo '=== LIBRARY CALLS ==='; "
                "head -100 /tmp/ltrace.log 2>/dev/null; "
                "echo ''; echo '=== SUSPICIOUS CALLS ==='; "
                "grep -iE 'system|exec|popen|dlopen|connect|socket|fopen|unlink|chmod' "
                "/tmp/ltrace.log 2>/dev/null | head -30",
                "--", SAMPLE_MOUNT],
        "timeout": 45,
        "desc": "ltrace: trace library calls with suspicious API highlighting (system, exec, connect, dlopen)",
    },

    "filesystem_monitor": {
        "cmd": ["bash", "-c", """
# Snapshot filesystem before execution
find /tmp /var/tmp /home /root -type f 2>/dev/null | sort > /tmp/fs_before.txt
ls -la /tmp/ /var/tmp/ 2>/dev/null > /tmp/ls_before.txt

# Run sample with timeout
timeout 15 "$1" 2>&1 || true

# Snapshot after
find /tmp /var/tmp /home /root -type f 2>/dev/null | sort > /tmp/fs_after.txt
ls -la /tmp/ /var/tmp/ 2>/dev/null > /tmp/ls_after.txt

echo "=== NEW FILES CREATED ==="
diff /tmp/fs_before.txt /tmp/fs_after.txt 2>/dev/null | grep '^>' | head -30

echo ""
echo "=== MODIFIED FILES ==="
diff /tmp/ls_before.txt /tmp/ls_after.txt 2>/dev/null | grep '^[<>]' | head -20

echo ""
echo "=== FILE CONTENTS (new files) ==="
for f in $(diff /tmp/fs_before.txt /tmp/fs_after.txt 2>/dev/null | grep '^>' | sed 's/^> //'); do
    if [ -f "$f" ] && [ $(stat -c%s "$f" 2>/dev/null || echo 0) -lt 10000 ]; then
        echo "--- $f ---"
        file -b "$f"
        head -c 2000 "$f" 2>/dev/null
        echo ""
    fi
done
""", "--", SAMPLE_MOUNT],
        "timeout": 30,
        "desc": "Filesystem change tracker: snapshots before/after execution to detect file creation, modification, and dropped payloads",
    },

    "process_tree": {
        "cmd": ["bash", "-c",
                "timeout 15 strace -f -e trace=process -o /tmp/proctree.log "
                "\"$1\" 2>&1 || true; "
                "echo '=== PROCESS TREE ==='; "
                "grep -E 'execve|clone|fork|vfork' /tmp/proctree.log 2>/dev/null | "
                "sed 's/^\\[pid \\([0-9]*\\)\\]/PID \\1:/' | head -40; "
                "echo ''; echo '=== EXECUTED COMMANDS ==='; "
                "grep 'execve(' /tmp/proctree.log 2>/dev/null | "
                "grep -oP 'execve\\(\"[^\"]+\"' | sed 's/execve(\"//' | sort -u",
                "--", SAMPLE_MOUNT],
        "timeout": 30,
        "desc": "Process tree analysis: maps parent-child process relationships, identifies spawned commands and shell invocations",
    },
}
