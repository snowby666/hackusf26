import os
import sys
import pytest
from unittest.mock import patch, AsyncMock, MagicMock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("MONGODB_URI", "mongodb://localhost:27017/sentinelhive_test")
os.environ.setdefault("MONGODB_DB_NAME", "sentinelhive_test")
os.environ.setdefault("ELECTRONHUB_API_KEY", "test-key")


class TestHealthEndpoint:
    def test_health(self):
        from fastapi.testclient import TestClient
        from api.main import app
        client = TestClient(app)
        response = client.get("/health")
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "ok"
        assert data["service"] == "sentinelhive-api"


class TestAnalyzeEndpoint:
    def test_analyze_rejects_large_file(self):
        from fastapi.testclient import TestClient
        from api.main import app
        client = TestClient(app)
        large_content = b"x" * (51 * 1024 * 1024)
        response = client.post(
            "/api/v1/analyze",
            files={"file": ("test.exe", large_content)},
            data={"priority": "normal"},
        )
        assert response.status_code == 413


class TestMessageBus:
    def test_register_and_send(self):
        import asyncio
        from agents.message_bus import MessageBus, AgentMessage, MessageType

        async def _test():
            bus = MessageBus()
            bus.register_agent("test_agent")
            bus.register_agent("receiver")

            msg = AgentMessage(
                from_agent="test_agent",
                to_agent="receiver",
                msg_type=MessageType.TASK,
                payload={"task": "analyze"},
                case_id="TEST-001",
            )
            await bus.send(msg)

            received = await bus.receive("receiver", timeout=1.0)
            assert len(received) == 1
            assert received[0].payload["task"] == "analyze"
            assert received[0].case_id == "TEST-001"

        asyncio.run(_test())

    def test_broadcast(self):
        import asyncio
        from agents.message_bus import MessageBus, AgentMessage, MessageType

        async def _test():
            bus = MessageBus()
            bus.register_agent("sender")
            bus.register_agent("agent_a")
            bus.register_agent("agent_b")

            msg = AgentMessage(
                from_agent="sender",
                to_agent="broadcast",
                msg_type=MessageType.FINDING,
                payload={"finding": "test"},
                case_id="TEST-002",
            )
            await bus.broadcast(msg)

            a_msgs = await bus.receive("agent_a", timeout=1.0)
            b_msgs = await bus.receive("agent_b", timeout=1.0)
            sender_msgs = await bus.receive("sender", timeout=0.1)

            assert len(a_msgs) == 1
            assert len(b_msgs) == 1
            assert len(sender_msgs) == 0

        asyncio.run(_test())


class TestIntelBase:
    def test_intel_result_creation(self):
        from tools.intel.base import IntelResult
        result = IntelResult(source="test", queried=True, found=True, data={"key": "val"})
        assert result.source == "test"
        assert result.queried is True
        assert result.found is True
        assert result.error is None

    def test_source_disabled_without_key(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("VIRUSTOTAL_API_KEY", None)
            from tools.intel.virustotal import VirusTotalSource
            source = VirusTotalSource()
            assert source.enabled is False


class TestToolRunner:
    def test_register_and_list(self):
        from tools.base import BaseTool
        from tools.runner import register_tool, list_tools, get_tool

        class DummyTool(BaseTool):
            name = "dummy_test"
            description = "test tool"
            def build_command(self, args):
                return ["echo", "hello"]

        register_tool(DummyTool())
        assert "dummy_test" in list_tools()
        assert get_tool("dummy_test") is not None
        assert get_tool("nonexistent") is None

    def test_run_unknown_tool(self):
        import asyncio
        from tools.runner import run_tool

        async def _test():
            result = await run_tool("totally_fake_tool", {})
            assert result.error is not None
            assert "Unknown tool" in result.error

        asyncio.run(_test())


class TestSandboxMonitor:
    def test_snapshot_and_diff(self):
        import tempfile
        from sandbox.monitor import snapshot_filesystem, diff_snapshots

        with tempfile.TemporaryDirectory() as tmpdir:
            with open(os.path.join(tmpdir, "file1.txt"), "w") as f:
                f.write("hello")
            before = snapshot_filesystem(tmpdir)
            assert len(before) == 1

            with open(os.path.join(tmpdir, "file2.txt"), "w") as f:
                f.write("world")
            with open(os.path.join(tmpdir, "file1.txt"), "w") as f:
                f.write("modified")
            after = snapshot_filesystem(tmpdir)

            diff = diff_snapshots(before, after)
            assert len(diff["created"]) == 1
            assert len(diff["modified"]) == 1
            assert len(diff["deleted"]) == 0


class TestStixExport:
    def test_build_stix_bundle(self):
        from api.routes.exports import _build_stix_bundle

        case = {
            "_id": "SH-TEST-001",
            "verdict": {"family": "TestMalware", "severity": "HIGH", "category": "trojan"},
            "file": {"sha256": "abc123def456", "original_name": "test.exe", "size_bytes": 1024},
            "iocs": {"ips": ["1.2.3.4"], "domains": ["evil.com"]},
            "mitre_techniques": [{"id": "T1059.001", "name": "PowerShell", "tactic": "Execution", "confidence": 0.95}],
        }
        bundle = _build_stix_bundle(case)
        assert bundle["type"] == "bundle"
        assert len(bundle["objects"]) > 0
        malware_obj = next(o for o in bundle["objects"] if o["type"] == "malware")
        assert malware_obj["name"] == "TestMalware"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
