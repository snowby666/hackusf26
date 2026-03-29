import httpx
from tools.intel.base import BaseIntelSource, IntelResult


class MaltiverseSource(BaseIntelSource):
    name = "maltiverse"
    base_url = "https://api.maltiverse.com"
    env_key = "MALTIVERSE_API_KEY"

    async def query_hash(self, sha256: str) -> IntelResult:
        try:
            async with httpx.AsyncClient(follow_redirects=True) as client:
                r = await client.get(
                    f"{self.base_url}/sample/{sha256}",
                    headers={"Authorization": f"Bearer {self.api_key}"},
                    timeout=10,
                )
            if r.status_code == 404:
                return IntelResult(self.name, True, False, {})
            if r.status_code != 200:
                return IntelResult(self.name, True, None, {}, f"HTTP {r.status_code}")
            data = r.json()
            return IntelResult(self.name, True, True, {
                "classification": data.get("classification"),
                "threat_level": data.get("threat_level"),
                "tags": data.get("tag", []),
                "blacklist": data.get("blacklist", []),
                "creation_time": data.get("creation_time"),
            })
        except Exception as e:
            return IntelResult(self.name, False, None, {}, str(e))
