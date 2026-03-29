import os
import asyncio
import httpx
from abc import ABC, abstractmethod
from dataclasses import dataclass, field


@dataclass
class IntelResult:
    source: str
    queried: bool
    found: bool | None
    data: dict
    error: str | None = None


class BaseIntelSource(ABC):
    name: str = ""
    base_url: str = ""
    env_key: str = ""

    def __init__(self):
        self.api_key = os.environ.get(self.env_key)
        self.enabled = self.api_key is not None or not self.requires_key

    @property
    def requires_key(self) -> bool:
        return True

    @abstractmethod
    async def query_hash(self, sha256: str) -> IntelResult:
        ...

    async def query_ip(self, ip: str) -> IntelResult:
        return IntelResult(self.name, False, None, {}, "not_supported")

    async def query_domain(self, domain: str) -> IntelResult:
        return IntelResult(self.name, False, None, {}, "not_supported")
