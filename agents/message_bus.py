import asyncio
import uuid
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class MessageType(str, Enum):
    TASK = "TASK"
    FINDING = "FINDING"
    CHALLENGE = "CHALLENGE"
    REVIEW = "REVIEW"
    ESCALATE = "ESCALATE"
    DIRECTIVE = "DIRECTIVE"
    ACK = "ACK"
    STATUS = "STATUS"


@dataclass
class AgentMessage:
    from_agent: str
    to_agent: str
    msg_type: MessageType
    payload: dict
    case_id: str = ""
    msg_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    timestamp: float = field(default_factory=time.time)
    priority: int = 3
    requires_ack: bool = False


class MessageBus:
    def __init__(self):
        self._queues: dict[str, asyncio.Queue] = {}
        self._broadcast_queue: asyncio.Queue = asyncio.Queue()
        self._history: list[AgentMessage] = []
        self._listeners: list[callable] = []

    def register_agent(self, agent_id: str):
        if agent_id not in self._queues:
            self._queues[agent_id] = asyncio.Queue()

    def add_listener(self, callback):
        self._listeners.append(callback)

    async def send(self, message: AgentMessage):
        self._history.append(message)
        for listener in self._listeners:
            try:
                result = listener(message)
                if asyncio.iscoroutine(result) or asyncio.isfuture(result):
                    await result
            except Exception as e:
                import logging
                logging.getLogger(__name__).warning(f"Bus listener error: {e}")
        if message.to_agent == "broadcast":
            for agent_id, queue in self._queues.items():
                if agent_id != message.from_agent:
                    await queue.put(message)
        elif message.to_agent in self._queues:
            await self._queues[message.to_agent].put(message)

    async def broadcast(self, message: AgentMessage):
        message.to_agent = "broadcast"
        await self.send(message)

    async def receive(self, agent_id: str, timeout: float = 0.1) -> list[AgentMessage]:
        if agent_id not in self._queues:
            return []
        messages = []
        try:
            while True:
                msg = self._queues[agent_id].get_nowait()
                messages.append(msg)
        except asyncio.QueueEmpty:
            pass
        if not messages:
            try:
                msg = await asyncio.wait_for(self._queues[agent_id].get(), timeout=timeout)
                messages.append(msg)
            except asyncio.TimeoutError:
                pass
        return messages

    def get_history(self, case_id: str = None) -> list[AgentMessage]:
        if case_id:
            return [m for m in self._history if m.case_id == case_id]
        return self._history.copy()
