import os
import asyncio
import logging
import time
from dataclasses import dataclass

logger = logging.getLogger(__name__)

SAMPLE_MOUNT = "/sample"
OUTPUT_MOUNT = "/output"


@dataclass
class SandboxConfig:
    image: str = "sentinelhive/sandbox:latest"
    memory_limit: str = "2g"
    cpu_limit: float = 2.0
    timeout_seconds: int = 600
    network_mode: str = "none"
    output_dir: str = "/tmp/sentinelhive-outputs"


class SandboxController:
    def __init__(self, config: SandboxConfig | None = None):
        self.config = config or SandboxConfig()
        self.config.timeout_seconds = int(os.environ.get("SANDBOX_TIMEOUT_SECONDS", "600"))
        self.config.memory_limit = os.environ.get("SANDBOX_MEMORY_LIMIT", "2g")
        self.config.output_dir = os.environ.get("SANDBOX_OUTPUT_DIR", "/tmp/sentinelhive-outputs")
        self._active_containers: dict[str, str] = {}
        self._sample_overrides: dict[str, str] = {}
        self._max_concurrent = int(os.environ.get("MAX_CONCURRENT_SANDBOXES", "4"))
        self._docker_available: bool | None = None

    @property
    def active_count(self) -> int:
        return len(self._active_containers)

    def _check_docker(self) -> bool:
        if self._docker_available is not None:
            return self._docker_available
        try:
            import docker
            client = docker.from_env()
            client.ping()
            self._docker_available = True
        except Exception:
            self._docker_available = False
        return self._docker_available

    @property
    def is_sandboxed(self) -> bool:
        return self._docker_available is True

    async def spawn_analysis(self, case_id: str, sample_path: str) -> dict:
        if self.active_count >= self._max_concurrent:
            raise RuntimeError(f"Max concurrent sandboxes ({self._max_concurrent}) reached")

        output_path = os.path.join(self.config.output_dir, case_id)
        os.makedirs(output_path, exist_ok=True)

        container_name = f"sh-sandbox-{case_id.replace(' ', '-')}"
        logger.info(f"Spawning sandbox {container_name} for {sample_path}")

        if not self._check_docker():
            logger.warning("Docker not available — tools will run on the host (UNSAFE for malware)")
            return await self._fallback_in_process(case_id, sample_path, output_path)

        try:
            import docker
            client = docker.from_env()

            for old in client.containers.list(all=True, filters={"name": container_name}):
                old.remove(force=True)

            container = client.containers.run(
                self.config.image,
                name=container_name,
                detach=True,
                network_mode=self.config.network_mode,
                mem_limit=self.config.memory_limit,
                nano_cpus=int(self.config.cpu_limit * 1e9),
                security_opt=["no-new-privileges"],
                cap_drop=["ALL"],
                cap_add=["SYS_PTRACE"],
                pids_limit=256,
                volumes={
                    os.path.abspath(sample_path): {"bind": SAMPLE_MOUNT, "mode": "ro"},
                    os.path.abspath(output_path): {"bind": OUTPUT_MOUNT, "mode": "rw"},
                },
                environment={"CASE_ID": case_id},
            )

            self._active_containers[case_id] = container.id

            await asyncio.sleep(0.5)
            container.reload()
            if container.status != "running":
                logger.error(f"Sandbox {container_name} exited immediately (status: {container.status})")
                return await self._fallback_in_process(case_id, sample_path, output_path)

            logger.info(f"Sandbox {container_name} started (id: {container.short_id}, status: {container.status})")

            return {
                "container_id": container.id,
                "container_name": container_name,
                "output_path": output_path,
                "status": "running",
                "sandboxed": True,
            }

        except Exception as e:
            logger.error(f"Failed to spawn sandbox: {e}", exc_info=True)
            return await self._fallback_in_process(case_id, sample_path, output_path)

    async def exec_tool(self, case_id: str, command: list[str], timeout: int = 120) -> dict:
        """Execute a command inside the sandbox container and return stdout/stderr."""
        override = self._sample_overrides.get(case_id)
        if override:
            command = [arg.replace(SAMPLE_MOUNT, override) if SAMPLE_MOUNT in arg else arg for arg in command]

        container_id = self._active_containers.get(case_id)
        cmd_preview = " ".join(command[:4])

        if not container_id or container_id == "in-process":
            logger.info(f"[{case_id}] EXEC HOST (no sandbox): {cmd_preview}")
            return await self._exec_host(command, timeout)

        try:
            import docker
            client = docker.from_env()
            container = client.containers.get(container_id)

            logger.info(f"[{case_id}] EXEC DOCKER ({container_id[:12]}): {cmd_preview}")

            exec_result = await asyncio.to_thread(
                container.exec_run,
                command,
                user="analyst",
                workdir="/home/analyst",
                demux=True,
            )

            stdout_raw = exec_result.output[0] if exec_result.output[0] else b""
            stderr_raw = exec_result.output[1] if exec_result.output[1] else b""

            stdout = stdout_raw.decode("utf-8", errors="replace")[:500_000]
            stderr = stderr_raw.decode("utf-8", errors="replace")[:50_000]

            logger.info(f"[{case_id}] DOCKER RESULT: exit={exec_result.exit_code} "
                        f"stdout={len(stdout)}B stderr={len(stderr)}B")

            return {
                "exit_code": exec_result.exit_code,
                "stdout": stdout,
                "stderr": stderr,
                "sandboxed": True,
            }

        except Exception as e:
            logger.warning(f"[{case_id}] Sandbox exec failed, falling back to host: {e}")
            return await self._exec_host(command, timeout)

    async def _exec_host(self, command: list[str], timeout: int = 120) -> dict:
        """Fallback: run a tool directly on the host (no isolation)."""
        try:
            proc = await asyncio.create_subprocess_exec(
                *command,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout_bytes, stderr_bytes = await asyncio.wait_for(
                proc.communicate(), timeout=timeout
            )
            return {
                "exit_code": proc.returncode or 0,
                "stdout": stdout_bytes.decode("utf-8", errors="replace")[:500_000],
                "stderr": stderr_bytes.decode("utf-8", errors="replace")[:50_000],
                "sandboxed": False,
            }
        except asyncio.TimeoutError:
            return {"exit_code": -1, "stdout": "", "stderr": f"Timeout after {timeout}s", "sandboxed": False}
        except FileNotFoundError:
            return {"exit_code": -1, "stdout": "", "stderr": f"Command not found: {command[0]}", "sandboxed": False}
        except Exception as e:
            return {"exit_code": -1, "stdout": "", "stderr": str(e), "sandboxed": False}

    async def _fallback_in_process(self, case_id: str, sample_path: str, output_path: str) -> dict:
        self._active_containers[case_id] = "in-process"
        return {
            "container_id": "in-process",
            "container_name": f"analysis-{case_id}",
            "output_path": output_path,
            "status": "running_in_process",
            "sandboxed": False,
        }

    async def destroy(self, case_id: str):
        self._sample_overrides.pop(case_id, None)
        container_id = self._active_containers.pop(case_id, None)
        if not container_id or container_id == "in-process":
            return

        try:
            import docker
            client = docker.from_env()
            container = client.containers.get(container_id)
            container.kill()
            container.remove(force=True)
            logger.info(f"Sandbox {case_id} destroyed")
        except Exception as e:
            logger.debug(f"Error destroying sandbox {case_id}: {e}")

    def get_sample_path(self, case_id: str) -> str:
        """Return the path to the sample inside the sandbox (or the host path for in-process)."""
        container_id = self._active_containers.get(case_id)
        if container_id and container_id != "in-process":
            return SAMPLE_MOUNT
        return ""

    async def _python_zip_extract(self, case_id: str, extract_dir: str, password: str | None = None) -> dict | None:
        """Fallback zip extraction using Python's zipfile module.
        Works on any OS without external tools. Returns a fake exec_tool
        result dict on success, or None on failure."""
        import zipfile
        container_id = self._active_containers.get(case_id)
        # Resolve the actual sample path on the host
        if container_id and container_id != "in-process":
            # Docker — we can't use Python zipfile inside the container easily,
            # but we can try running a python3 one-liner inside the container
            pwd_repr = repr(password) if password else "None"
            py_cmd = (
                f"import zipfile,sys; "
                f"z=zipfile.ZipFile('/sample'); "
                f"z.setpassword({pwd_repr}.encode() if {pwd_repr} else None); "
                f"z.extractall({repr(extract_dir)})"
            )
            result = await self.exec_tool(case_id, ["python3", "-c", py_cmd], timeout=60)
            if result.get("exit_code", 0) == 0:
                return result
            logger.debug(f"[{case_id}] Python zip fallback in container failed: {result.get('stderr', '')[:200]}")
            return None
        else:
            # In-process mode — use zipfile directly on the host
            override = self._sample_overrides.get(case_id)
            sample_path = override or ""
            if not sample_path or not os.path.exists(sample_path):
                return None
            try:
                def _do_extract():
                    os.makedirs(extract_dir, exist_ok=True)
                    with zipfile.ZipFile(sample_path, 'r') as zf:
                        pwd_bytes = password.encode() if password else None
                        zf.extractall(extract_dir, pwd=pwd_bytes)
                await asyncio.to_thread(_do_extract)
                return {"exit_code": 0, "stdout": "", "stderr": ""}
            except (RuntimeError, zipfile.BadZipFile) as e:
                err = str(e).lower()
                if "password" in err or "bad password" in err:
                    return None
                logger.debug(f"[{case_id}] Python zip fallback on host failed: {e}")
                return None
            except Exception as e:
                logger.debug(f"[{case_id}] Python zip fallback on host failed: {e}")
                return None

    async def extract_archive(self, case_id: str, filename: str, password: str | None = None) -> dict:
        """Extract a password-protected archive inside the sandbox.

        Extracts the archive mounted at /sample into /home/analyst/extracted/,
        then copies the first extracted file to /sample_extracted so agents
        can analyze the inner payload.

        Returns dict with extracted file info or error.
        """
        container_id = self._active_containers.get(case_id)
        lower = filename.lower()

        extract_dir = "/home/analyst/extracted"
        setup_result = await self.exec_tool(case_id, ["mkdir", "-p", extract_dir])

        if lower.endswith(".zip"):
            # Use 7z for zip — handles AES-256 encryption that standard unzip cannot
            cmd = ["7z", "x", f"-o{extract_dir}", "-y"]
            if password:
                cmd += [f"-p{password}"]
            cmd += [SAMPLE_MOUNT]
        elif lower.endswith(".rar"):
            cmd = ["unrar", "x", "-y"]
            if password:
                cmd += [f"-p{password}"]
            else:
                cmd += ["-p-"]
            cmd += [SAMPLE_MOUNT, extract_dir + "/"]
        elif lower.endswith(".7z"):
            cmd = ["7z", "x", f"-o{extract_dir}", "-y"]
            if password:
                cmd += [f"-p{password}"]
            cmd += [SAMPLE_MOUNT]
        elif lower.endswith((".tar.gz", ".tgz")):
            cmd = ["tar", "xzf", SAMPLE_MOUNT, "-C", extract_dir]
        elif lower.endswith(".gz"):
            cmd = ["sh", "-c", f"cp {SAMPLE_MOUNT} {extract_dir}/archive.gz && gunzip -f {extract_dir}/archive.gz"]
        elif lower.endswith(".tar"):
            cmd = ["tar", "xf", SAMPLE_MOUNT, "-C", extract_dir]
        elif lower.endswith(".bz2"):
            cmd = ["sh", "-c", f"cp {SAMPLE_MOUNT} {extract_dir}/archive.bz2 && bunzip2 -f {extract_dir}/archive.bz2"]
        else:
            return {"success": False, "error": f"Unsupported archive format: {filename}"}

        logger.info(f"[{case_id}] Extracting archive {filename}" + (" (password-protected)" if password else ""))
        result = await self.exec_tool(case_id, cmd, timeout=60)

        if result.get("exit_code", -1) != 0:
            stderr = result.get("stderr", "")
            stdout = result.get("stdout", "")
            combined = (stderr or stdout).lower()
            if "wrong password" in combined or "incorrect password" in combined or "bad password" in combined:
                return {"success": False, "error": "Wrong archive password", "needs_password": True}

            # Fallback: try Python zipfile for .zip when shell tools fail
            if lower.endswith(".zip"):
                logger.info(f"[{case_id}] Shell extraction failed, trying Python zipfile fallback")
                py_result = await self._python_zip_extract(case_id, extract_dir, password)
                if py_result is not None:
                    result = py_result  # override with successful result
                else:
                    detail = (stderr or stdout)[:300].strip()
                    return {"success": False, "error": f"Extraction failed{': ' + detail if detail else ''}"}
            else:
                detail = (stderr or stdout)[:300].strip()
                return {"success": False, "error": f"Extraction failed{': ' + detail if detail else ''}"}

        ls_result = await self.exec_tool(case_id, [
            "find", extract_dir, "-type", "f", "-maxdepth", "3",
        ])
        files = [f.strip() for f in ls_result.get("stdout", "").split("\n") if f.strip()]

        if not files:
            return {"success": False, "error": "Archive appears empty after extraction"}

        inner_sample = files[0]
        if len(files) > 1:
            biggest = await self.exec_tool(case_id, [
                "sh", "-c",
                f"find {extract_dir} -type f -maxdepth 3 -exec ls -lS {{}} + | head -1 | awk '{{print $NF}}'",
            ])
            candidate = biggest.get("stdout", "").strip()
            if candidate:
                inner_sample = candidate

        copy_result = await self.exec_tool(case_id, [
            "cp", inner_sample, "/home/analyst/sample_extracted",
        ])

        self._sample_overrides[case_id] = "/home/analyst/sample_extracted"
        logger.info(f"[{case_id}] Extracted {len(files)} file(s) from archive, primary: {os.path.basename(inner_sample)}")

        return {
            "success": True,
            "extracted_files": files[:20],
            "primary_sample": "/home/analyst/sample_extracted",
            "primary_name": os.path.basename(inner_sample),
            "total_files": len(files),
        }
