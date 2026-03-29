# 🐳 SentinelHive — Sandbox Security Model

## Design Goals

The sandbox exists to answer one question: **can we safely analyze malware without getting infected?**

The answer is yes, if and only if:
1. The malware cannot escape the container
2. The malware cannot reach the internet (no C2 check-in, no exfiltration)
3. The malware cannot persist between runs
4. We can observe everything the malware tries to do

---

## Container Security Layers

### Layer 1 — Docker Isolation
```dockerfile
FROM kalilinux/kali-rolling:latest

# Install analysis tools
RUN apt-get update && apt-get install -y \
    binutils file strings floss yara capa \
    strace ltrace tcpdump inotify-tools \
    python3 python3-pip nodejs npm \
    ghidra radare2 volatility3 \
    && rm -rf /var/lib/apt/lists/*

# Non-root analysis user
RUN useradd -m -u 1000 -s /bin/bash analyst
USER analyst
WORKDIR /home/analyst
```

### Layer 2 — Runtime Hardening
```bash
docker run \
  --rm \                              # ephemeral — destroyed on exit
  --name "analysis-${CASE_ID}" \
  --network none \                    # NO network access
  --memory 2g \                       # memory cap
  --memory-swap 2g \                  # no swap
  --cpus 2.0 \                        # CPU cap
  --pids-limit 256 \                  # process count cap
  --read-only \                       # immutable root FS
  --tmpfs /tmp:size=256m,exec \       # execution scratch space
  --tmpfs /home/analyst:size=1g \     # working directory
  --security-opt no-new-privileges \  # no privilege escalation
  --security-opt seccomp=./seccomp-analysis.json \  # custom seccomp
  --cap-drop ALL \                    # drop all capabilities
  --cap-add SYS_PTRACE \              # re-add: needed for strace
  --ulimit nofile=1024 \              # file descriptor limit
  --ulimit nproc=256 \                # process limit
  -v "${SAMPLE_PATH}:/sample:ro" \    # sample: read-only
  -v "${OUTPUT_PATH}:/output" \       # results: write-only from outside
  sentinelhive/sandbox:latest
```

### Layer 3 — Custom Seccomp Profile
We use a restrictive seccomp profile that allows only the syscalls needed for analysis tools, blocking socket creation, mount operations, and kernel module loading.

```json
{
  "defaultAction": "SCMP_ACT_ERRNO",
  "syscalls": [
    {
      "names": ["read", "write", "open", "close", "stat", "fstat",
                "mmap", "mprotect", "munmap", "brk", "execve",
                "clone", "fork", "wait4", "exit", "exit_group",
                "ptrace", "getpid", "getppid", "getcwd", "chdir",
                "openat", "newfstatat", "readlink", "readlinkat",
                "getdents64", "lstat", "access", "faccessat",
                "pipe", "pipe2", "dup", "dup2", "dup3",
                "select", "pselect6", "poll", "ppoll",
                "kill", "tkill", "tgkill",
                "madvise", "futex", "set_robust_list",
                "arch_prctl", "set_tid_address",
                "rt_sigaction", "rt_sigprocmask", "rt_sigreturn"],
      "action": "SCMP_ACT_ALLOW"
    }
  ]
}
```

Key **blocked** syscalls:
- `socket`, `bind`, `connect`, `listen`, `accept` → no network
- `mount`, `umount2` → no filesystem mounting
- `init_module`, `finit_module` → no kernel modules
- `ptrace` on processes outside the container (limited by namespaces)
- `setuid`, `setgid`, `capset` → no privilege changes

### Layer 4 — Namespace Isolation
Docker provides:
- **PID namespace** — container sees its own PID tree, isolated from host
- **Network namespace** — `--network none` creates a network namespace with no interfaces (except loopback)
- **Mount namespace** — container filesystem is independent
- **UTS namespace** — custom hostname, isolated from host
- **IPC namespace** — isolated inter-process communication

---

## Network Isolation

By default, all network is blocked (`--network none`).

For samples that require network simulation (e.g., to observe C2 behavior), we optionally enable `fakenet-ng` mode:

```bash
# Optional: enable simulated network
docker network create \
  --driver bridge \
  --internal \              # no external routing
  --subnet 10.0.0.0/24 \
  "analysis-net-${CASE_ID}"
```

In this mode:
- FakeNet-NG runs inside the container simulating HTTP, DNS, SMTP servers
- All connections are logged but never actually routed externally
- Malware thinks it's connecting to real C2 — we capture the data
- The network is destroyed with the container

---

## File System Monitoring

We use `inotifywait` to monitor all file system events during analysis:

```python
# sandbox/monitor.py
INOTIFY_EVENTS = [
    "CREATE", "MODIFY", "DELETE", "MOVE",
    "OPEN", "CLOSE_WRITE", "ATTRIB"
]

def start_fs_monitor(watch_paths: list[str]) -> subprocess.Popen:
    return subprocess.Popen([
        "inotifywait",
        "--monitor",
        "--recursive",
        "--format", "%T %e %w%f",
        "--timefmt", "%s",
        "--event", ",".join(INOTIFY_EVENTS),
        *watch_paths
    ], stdout=subprocess.PIPE)
```

Events are parsed and fed to the Behavioral Agent in real-time.

**Before/After Snapshot:**
```python
def snapshot_filesystem(path: str) -> dict:
    """Hash every file in path, return {filepath: sha256}"""
    snapshot = {}
    for root, dirs, files in os.walk(path):
        for f in files:
            fp = os.path.join(root, f)
            snapshot[fp] = sha256_file(fp)
    return snapshot

def diff_snapshots(before: dict, after: dict) -> dict:
    return {
        "created":  set(after.keys()) - set(before.keys()),
        "deleted":  set(before.keys()) - set(after.keys()),
        "modified": {k for k in before if k in after and before[k] != after[k]},
    }
```

---

## Container Lifecycle

```
Job received
     │
     ▼
Pull/verify sandbox image (cached, pinned digest)
     │
     ▼
Copy sample to staging dir (temp, will be mounted read-only)
     │
     ▼
Start fs monitor on output dir
     │
     ▼
docker run [hardened flags] sentinelhive/sandbox
     │
     ├─ Container starts
     ├─ Agent swarm initializes
     ├─ Analysis runs (max 10 minutes)
     ├─ Results written to /output mount
     └─ Agent swarm exits cleanly (or timeout)
     │
     ▼
Sandbox controller reads /output
     │
     ▼
docker rm --force (container already gone if --rm worked)
     │
     ▼
Verify container is destroyed (docker ps check)
     │
     ▼
Archive results to PostgreSQL
     │
     ▼
Purge staging dir (shred -u sample file)
```

**Timeout enforcement:**
```python
try:
    container.wait(timeout=600)  # 10 minute hard limit
except docker.errors.APIError:
    container.kill()
    container.remove(force=True)
    mark_job_as_timeout(case_id)
```

---

## Image Security

The sandbox base image is:
- Built from official `kalilinux/kali-rolling` pinned by digest
- All tools installed at build time (no runtime package installs)
- Scanned with Trivy for known CVEs before deployment
- Rebuilt weekly with updated tool versions
- Never pushed with embedded API keys or credentials

```dockerfile
# Pin to specific digest for reproducibility
FROM kalilinux/kali-rolling@sha256:<pinned_digest>
```

---

## What Malware Cannot Do

| Attempt | Prevention |
|---|---|
| Connect to C2 / phone home | `--network none` — zero network interfaces |
| Escape container via kernel exploit | Seccomp profile + capability drop |
| Persist on host filesystem | Read-only rootfs + ephemeral tmpfs |
| Exhaust host resources | Memory/CPU/PID limits |
| Infect other containers | PID + network namespace isolation |
| Detect it's sandboxed | Custom hostname, fake /proc values |
| Survive container destruction | `--rm` + force-kill on timeout |
| Write to host paths | No host mounts (except read-only sample) |

---

## Multi-Instance Scaling

For parallel analyses, each gets a completely independent container:

```python
def spawn_analysis_container(case_id: str, sample_path: str) -> Container:
    return docker_client.containers.run(
        image="sentinelhive/sandbox:latest",
        name=f"analysis-{case_id}",
        detach=True,
        **HARDENED_RUN_FLAGS,
        environment={
            "CASE_ID": case_id,
            "ANTHROPIC_API_KEY": get_api_key_for_case(case_id),
        },
        volumes={
            sample_path: {"bind": "/sample", "mode": "ro"},
            get_output_path(case_id): {"bind": "/output", "mode": "rw"},
        }
    )
```

The sandbox controller manages a pool of pre-warmed containers (image already pulled, container ready to start) to minimize spin-up latency. Target: **< 3 seconds** from job pick-up to first tool execution.
