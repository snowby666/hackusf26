# 🤖 SentinelHive — AI Provider: ElectronHub

## Overview

SentinelHive uses **ElectronHub** as its unified AI provider. ElectronHub exposes an **OpenAI-compatible REST API**, meaning any code written against the standard OpenAI SDK works without modification — just swap the `base_url` and `api_key`.

**Base URL:** `https://api.electronhub.ai/v1`  
**Auth header:** `Authorization: Bearer ek-your-key-here`  
**Protocol:** Identical to OpenAI Chat Completions API

---

## Model Routing Strategy

SentinelHive uses a two-tier model selection system to balance quality and cost:

| Tier | Model ID | Used for | Why |
|---|---|---|---|
| **Heavy** | `claude-opus-4-6` | Director orchestration, RE deobfuscation, final report synthesis | Complex multi-step reasoning, long context, highest accuracy |
| **Light** | `claude-sonnet-4-6` | Triage classification, IOC lookups, rule formatting, simple Q&A | Fast, cost-efficient for high-frequency lightweight calls |

### Per-Agent Model Assignment

```python
AGENT_MODEL_MAP = {
    "director":    "claude-opus-4-6",   # heavy — orchestrates everything
    "re":          "claude-opus-4-6",   # heavy — deep deobfuscation
    "triage":      "claude-sonnet-4-6", # light — fast initial pass
    "behavioral":  "claude-sonnet-4-6", # light — pattern matching
    "intel":       "claude-sonnet-4-6", # light — structured lookups
    "detection":   "claude-sonnet-4-6", # light — rule templating
    "remediation": "claude-sonnet-4-6", # light — structured output
}
```

The Director may **escalate** an agent from sonnet → opus at runtime when it detects unusual complexity (e.g., novel obfuscation technique, unknown malware family, conflicting agent findings).

---

## Python Client

All LLM calls use **streaming by default** to avoid Cloudflare proxy timeouts. The client collects streamed chunks into a complete string internally — callers get back a single string (same interface as non-streaming).

```python
# agents/llm_client.py
import os, json, asyncio, logging
from collections import deque
from openai import OpenAI

class ElectronHubClient:
    """
    Drop-in OpenAI-compatible client for ElectronHub.
    All calls stream internally to keep the connection alive
    and avoid Cloudflare idle timeouts (100s).
    """
    def __init__(self):
        self._client = OpenAI(
            api_key=os.environ.get("ELECTRONHUB_API_KEY", ""),
            base_url=os.environ.get("ELECTRONHUB_BASE_URL", "https://api.electronhub.ai/v1"),
            timeout=300.0,  # long timeout for streaming connections
        )
        self.model_heavy = os.environ.get("AI_MODEL_HEAVY", "claude-opus-4-6")
        self.model_light = os.environ.get("AI_MODEL_LIGHT", "claude-sonnet-4-6")

    def _sync_stream_collect(self, messages, *, heavy=False,
                             temperature=0.2, max_tokens=32000) -> str:
        """Stream the response, collect all chunks into a single string."""
        model = self.model_heavy if heavy else self.model_light
        stream = self._client.chat.completions.create(
            model=model, messages=messages, temperature=temperature,
            max_tokens=max_tokens, stream=True,
        )
        parts = []
        for chunk in stream:
            if chunk.choices and chunk.choices[0].delta.content:
                parts.append(chunk.choices[0].delta.content)
        return "".join(parts)

    async def chat(self, messages, *, heavy=False, temperature=0.2,
                   max_tokens=32000, stream=False) -> str | object:
        """Async chat — streams internally, returns complete string."""
        await self._throttle(heavy)
        if stream:
            return await asyncio.to_thread(
                self._sync_stream_raw, messages, heavy=heavy,
                temperature=temperature, max_tokens=max_tokens)
        return await asyncio.to_thread(
            self._sync_stream_collect, messages, heavy=heavy,
            temperature=temperature, max_tokens=max_tokens)

    async def chat_json(self, messages, *, heavy=False, max_tokens=32000) -> dict:
        """Request JSON output. Includes truncated-JSON repair for robustness."""
        # Appends JSON instruction to system prompt
        # Parses response, strips markdown fences, repairs truncated JSON
        raw = await self.chat(messages, heavy=heavy, temperature=0.1, max_tokens=max_tokens)
        return self._parse_json_response(raw)
```

**Key design decisions:**
- **Streaming by default** — Every `chat()` call uses `stream=True` under the hood, collecting chunks. This keeps the connection alive and avoids Cloudflare's 100-second idle timeout.
- **`max_tokens=32000`** — Increased from 4096 to prevent response truncation on verbose agent outputs.
- **Truncated JSON repair** — If the LLM response is cut off mid-JSON, `_repair_truncated_json()` attempts to close unclosed braces/brackets so partial results are usable.
- **Async with `asyncio.to_thread`** — The blocking OpenAI SDK call runs in a thread to avoid blocking the event loop.
- **300s client timeout** — Streaming connections are long-lived; the timeout covers the full generation.

---

## Usage in Agent Base Class

```python
# agents/base.py
from agents.llm_client import ElectronHubClient
from dataclasses import dataclass

@dataclass
class AgentConfig:
    agent_id: str
    system_prompt: str
    use_heavy_model: bool   # True for director + RE, False for rest
    tools: list
    max_tokens: int = 32000
    temperature: float = 0.2

class BaseAgent:
    def __init__(self, config: AgentConfig):
        self.id = config.agent_id
        self.system_prompt = config.system_prompt
        self.use_heavy = config.use_heavy_model
        self.tools = config.tools
        self.llm = ElectronHubClient()
        self.memory = []

    async def think(self, user_content: str) -> str:
        """Single LLM call — all calls are async and stream internally."""
        self.memory.append({"role": "user", "content": user_content})
        messages = [
            {"role": "system", "content": self.system_prompt},
            *self.memory,
        ]
        reply = await self.llm.chat(messages, heavy=self.use_heavy)
        self.memory.append({"role": "assistant", "content": reply})
        return reply

    async def think_json(self, user_content: str) -> dict:
        """LLM call expecting structured JSON output."""
        messages = [
            {"role": "system", "content": self.system_prompt},
            *self.memory,
            {"role": "user", "content": user_content},
        ]
        return await self.llm.chat_json(messages, heavy=self.use_heavy)

    async def stream_think(self, user_content: str):
        """Streaming LLM call — yields text chunks for live feed UI."""
        messages = [
            {"role": "system", "content": self.system_prompt},
            *self.memory,
            {"role": "user", "content": user_content},
        ]
        stream = await self.llm.chat(
            messages, heavy=self.use_heavy, stream=True
        )
        full_reply = ""
        for chunk in stream:
            delta = chunk.choices[0].delta.content or ""
            full_reply += delta
            yield delta

        self.memory.append({"role": "user",      "content": user_content})
        self.memory.append({"role": "assistant",  "content": full_reply})
```

---

## Agent Instantiation Examples

```python
# agents/director/agent.py
from agents.base import BaseAgent, AgentConfig
from agents.director.prompt import DIRECTOR_SYSTEM_PROMPT

director = BaseAgent(AgentConfig(
    agent_id="director",
    system_prompt=DIRECTOR_SYSTEM_PROMPT,
    use_heavy_model=True,    # claude-opus-4-6
    tools=[],                # director reads tool outputs, doesn't call tools directly
))

# agents/triage/agent.py
from agents.base import BaseAgent, AgentConfig
from agents.triage.prompt import TRIAGE_SYSTEM_PROMPT

triage = BaseAgent(AgentConfig(
    agent_id="triage",
    system_prompt=TRIAGE_SYSTEM_PROMPT,
    use_heavy_model=False,   # claude-sonnet-4-6
    tools=["file", "yara", "entropy_calc", "strings", "ssdeep"],
))
```

---

## Model Escalation at Runtime

The Director can escalate any agent to the heavy model mid-analysis:

```python
# agents/director/agent.py  (simplified)
async def maybe_escalate(self, agent: BaseAgent, reason: str):
    """
    Temporarily switch an agent to the heavy model when complexity demands it.
    Escalation is logged and included in the final report metadata.
    """
    if not agent.use_heavy:
        agent.use_heavy = True
        self.escalations.append({
            "agent": agent.id,
            "reason": reason,
            "timestamp": time.time(),
        })
        await self.bus.send(AgentMessage(
            from_agent=self.id,
            to_agent=agent.id,
            msg_type="DIRECTIVE",
            payload={"directive": f"Escalated to heavy model: {reason}"},
        ))
```

Escalation triggers (configured in `agents/director/config.yaml`):
- Unknown malware family with < 0.6 confidence after Phase 4
- Novel obfuscation technique not matching any known pattern
- Agent disagreement not resolved after 2 rounds of debate
- Sample entropy > 7.5 (likely encrypted/packed custom packer)

---

## Rate Limiting & Cost Management

Rate limiting is built directly into `ElectronHubClient` (no separate wrapper class). Per-model RPM throttling runs automatically before every `chat()` call.

```python
# Built into ElectronHubClient.__init__
self._heavy_window: deque = deque()
self._light_window: deque = deque()
self._heavy_rpm = int(os.environ.get("ELECTRONHUB_HEAVY_RPM", "20"))
self._light_rpm = int(os.environ.get("ELECTRONHUB_LIGHT_RPM", "60"))

async def _throttle(self, heavy: bool):
    window = self._heavy_window if heavy else self._light_window
    limit  = self._heavy_rpm   if heavy else self._light_rpm
    now = asyncio.get_event_loop().time()
    while window and window[0] < now - 60:
        window.popleft()
    if len(window) >= limit:
        wait = 60 - (now - window[0])
        await asyncio.sleep(wait)
    window.append(now)
```

The `RateLimitedClient` subclass from the original design has been merged into `ElectronHubClient` for simplicity.

---

## Environment Variables Reference

```env
# Required
ELECTRONHUB_API_KEY=ek-your-key-here
ELECTRONHUB_BASE_URL=https://api.electronhub.ai/v1

# Model IDs
AI_MODEL_HEAVY=claude-opus-4-6
AI_MODEL_LIGHT=claude-sonnet-4-6

# Optional rate limit controls
ELECTRONHUB_HEAVY_RPM=20
ELECTRONHUB_LIGHT_RPM=60
```

---

## Switching AI Providers

Because ElectronHub is OpenAI-compatible, switching to another provider requires changing only two `.env` values:

```env
# To use OpenAI directly:
ELECTRONHUB_BASE_URL=https://api.openai.com/v1
ELECTRONHUB_API_KEY=sk-your-openai-key
AI_MODEL_HEAVY=gpt-4o
AI_MODEL_LIGHT=gpt-4o-mini

# To use Anthropic directly:
ELECTRONHUB_BASE_URL=https://api.anthropic.com/v1
ELECTRONHUB_API_KEY=sk-ant-your-key
AI_MODEL_HEAVY=claude-opus-4-6
AI_MODEL_LIGHT=claude-sonnet-4-6
```

Zero code changes required.
