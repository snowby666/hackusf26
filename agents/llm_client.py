import os
import json
import asyncio
import logging
from collections import deque
from openai import OpenAI

logger = logging.getLogger(__name__)

MAX_RETRIES = 3
RETRY_BASE_DELAY = 1.5


class ElectronHubClient:
    def __init__(self):
        self._client = OpenAI(
            api_key=os.environ.get("ELECTRONHUB_API_KEY", ""),
            base_url=os.environ.get("ELECTRONHUB_BASE_URL", "https://api.electronhub.ai/v1"),
            timeout=300.0,
        )
        self.model_heavy = os.environ.get("AI_MODEL_HEAVY", "claude-opus-4-6")
        self.model_light = os.environ.get("AI_MODEL_LIGHT", "claude-sonnet-4-6")
        self.model_fallback = os.environ.get("AI_MODEL_FALLBACK", "gpt-4.1")
        self._heavy_window: deque = deque()
        self._light_window: deque = deque()
        self._heavy_rpm = int(os.environ.get("ELECTRONHUB_HEAVY_RPM", "20"))
        self._light_rpm = int(os.environ.get("ELECTRONHUB_LIGHT_RPM", "60"))

    def _sync_stream_collect(self, messages: list[dict], *, heavy: bool = False,
                             temperature: float = 0.2, max_tokens: int = 32000,
                             model_override: str | None = None) -> str:
        model = model_override or (self.model_heavy if heavy else self.model_light)
        stream = self._client.chat.completions.create(
            model=model,
            messages=messages,
            temperature=temperature,
            max_tokens=max_tokens,
            stream=True,
        )
        parts = []
        for chunk in stream:
            if chunk.choices and chunk.choices[0].delta.content:
                parts.append(chunk.choices[0].delta.content)
        return "".join(parts)

    def _sync_stream_raw(self, messages: list[dict], *, heavy: bool = False,
                         temperature: float = 0.2, max_tokens: int = 32000,
                         model_override: str | None = None):
        model = model_override or (self.model_heavy if heavy else self.model_light)
        return self._client.chat.completions.create(
            model=model,
            messages=messages,
            temperature=temperature,
            max_tokens=max_tokens,
            stream=True,
        )

    async def _throttle(self, heavy: bool):
        window = self._heavy_window if heavy else self._light_window
        limit = self._heavy_rpm if heavy else self._light_rpm
        now = asyncio.get_event_loop().time()
        while window and window[0] < now - 60:
            window.popleft()
        if len(window) >= limit:
            wait = 60 - (now - window[0])
            logger.debug(f"Rate limit hit ({'heavy' if heavy else 'light'}), waiting {wait:.1f}s")
            await asyncio.sleep(wait)
        window.append(now)

    async def chat(self, messages: list[dict], *, heavy: bool = False,
                   temperature: float = 0.2, max_tokens: int = 32000,
                   stream: bool = False,
                   model_override: str | None = None) -> str | object:
        await self._throttle(heavy)
        if stream:
            return await asyncio.to_thread(
                self._sync_stream_raw, messages, heavy=heavy,
                temperature=temperature, max_tokens=max_tokens,
                model_override=model_override,
            )
        return await asyncio.to_thread(
            self._sync_stream_collect, messages, heavy=heavy,
            temperature=temperature, max_tokens=max_tokens,
            model_override=model_override,
        )

    async def chat_json(self, messages: list[dict], *, heavy: bool = False,
                        max_tokens: int = 32000) -> dict:
        system_idx = next((i for i, m in enumerate(messages) if m["role"] == "system"), None)
        if system_idx is not None:
            messages = [m.copy() for m in messages]
            messages[system_idx]["content"] += (
                "\n\nIMPORTANT: Respond ONLY with valid JSON. "
                "No prose, no markdown fences, no explanation. "
                "Keep your response concise to fit within token limits."
            )

        last_error = None
        for attempt in range(1, MAX_RETRIES + 1):
            raw = await self.chat(messages, heavy=heavy, temperature=0.1,
                                  max_tokens=max_tokens)
            result = self._parse_json_response(raw)

            if "error" not in result:
                return result

            err_type = result.get("error", "")
            delay = RETRY_BASE_DELAY * (2 ** (attempt - 1))
            if err_type == "empty_response":
                logger.warning(f"Empty LLM response (attempt {attempt}/{MAX_RETRIES}), retrying in {delay:.1f}s...")
                last_error = result
                if attempt < MAX_RETRIES:
                    await asyncio.sleep(delay)
                continue
            elif err_type == "json_parse_failed":
                logger.warning(f"JSON parse failed (attempt {attempt}/{MAX_RETRIES}), retrying in {delay:.1f}s...")
                last_error = result
                if attempt < MAX_RETRIES:
                    await asyncio.sleep(delay)
                continue
            else:
                return result

        logger.warning(f"All {MAX_RETRIES} retries exhausted on primary model, falling back to {self.model_fallback}")
        for fb_attempt in range(1, 4):
            try:
                raw = await self.chat(messages, heavy=heavy, temperature=0.1,
                                      max_tokens=max_tokens,
                                      model_override=self.model_fallback)
                result = self._parse_json_response(raw)
                if "error" not in result:
                    logger.info(f"Fallback model succeeded on attempt {fb_attempt}")
                    return result
                logger.warning(f"Fallback attempt {fb_attempt}/3 failed: {result.get('error')}")
                if fb_attempt < 3:
                    await asyncio.sleep(RETRY_BASE_DELAY * fb_attempt)
            except Exception as e:
                logger.error(f"Fallback model error: {e}")
                if fb_attempt < 3:
                    await asyncio.sleep(RETRY_BASE_DELAY * fb_attempt)

        logger.error(f"All retries exhausted including fallback model")
        return last_error or {"error": "max_retries_exceeded"}

    def _parse_json_response(self, raw: str) -> dict:
        if not raw or not raw.strip():
            return {"error": "empty_response", "action": "conclude", "reasoning": "LLM returned empty"}

        cleaned = raw.strip()
        for prefix in ("```json", "```"):
            if cleaned.startswith(prefix):
                cleaned = cleaned[len(prefix):]
        if cleaned.endswith("```"):
            cleaned = cleaned[:-3]
        cleaned = cleaned.strip()

        try:
            return json.loads(cleaned)
        except json.JSONDecodeError:
            pass

        first_obj = self._extract_first_json_object(cleaned)
        if first_obj is not None:
            return first_obj

        # Try extracting from the raw response too (LLM may prefix JSON with prose)
        if cleaned != raw.strip():
            first_obj = self._extract_first_json_object(raw.strip())
            if first_obj is not None:
                return first_obj

        repaired = self._repair_truncated_json(cleaned)
        if repaired is not None:
            logger.warning("Repaired truncated JSON from LLM response")
            return repaired

        logger.error(f"Failed to parse JSON from LLM: {raw[:300]}")
        return {"error": "json_parse_failed", "raw": raw[:500]}

    @staticmethod
    def _extract_first_json_object(s: str) -> dict | None:
        if not s:
            return None
        start = s.find('{')
        if start == -1:
            return None
        depth = 0
        in_string = False
        escape = False
        for i in range(start, len(s)):
            ch = s[i]
            if escape:
                escape = False
                continue
            if ch == '\\' and in_string:
                escape = True
                continue
            if ch == '"' and not escape:
                in_string = not in_string
                continue
            if in_string:
                continue
            if ch == '{':
                depth += 1
            elif ch == '}':
                depth -= 1
                if depth == 0:
                    try:
                        return json.loads(s[start:i + 1])
                    except json.JSONDecodeError:
                        return None
        return None

    @staticmethod
    def _repair_truncated_json(s: str) -> dict | None:
        if not s:
            return None
        start = s.find('{')
        if start == -1:
            return None
        s = s[start:]
        open_braces = 0
        open_brackets = 0
        in_string = False
        escape = False
        for ch in s:
            if escape:
                escape = False
                continue
            if ch == '\\' and in_string:
                escape = True
                continue
            if ch == '"' and not escape:
                in_string = not in_string
                continue
            if in_string:
                continue
            if ch == '{':
                open_braces += 1
            elif ch == '}':
                open_braces -= 1
            elif ch == '[':
                open_brackets += 1
            elif ch == ']':
                open_brackets -= 1
        if open_braces <= 0 and open_brackets <= 0:
            return None
        truncated = s.rstrip()
        while truncated and truncated[-1] not in ('{', '[', ',', ':', '}', ']', '"'):
            truncated = truncated[:-1]
        if truncated and truncated[-1] in (',', ':'):
            truncated = truncated[:-1]
        if truncated.count('"') % 2 == 1:
            truncated += '"'
        open_braces = 0
        open_brackets = 0
        in_string = False
        escape = False
        for ch in truncated:
            if escape:
                escape = False
                continue
            if ch == '\\' and in_string:
                escape = True
                continue
            if ch == '"' and not escape:
                in_string = not in_string
                continue
            if in_string:
                continue
            if ch == '{': open_braces += 1
            elif ch == '}': open_braces -= 1
            elif ch == '[': open_brackets += 1
            elif ch == ']': open_brackets -= 1
        truncated += ']' * max(0, open_brackets)
        truncated += '}' * max(0, open_braces)
        try:
            return json.loads(truncated)
        except json.JSONDecodeError:
            return None
