import httpx
from tools.intel.base import BaseIntelSource, IntelResult


class InQuestSource(BaseIntelSource):
    name = "inquest"
    base_url = "https://labs.inquest.net/api"
    env_key = "INQUEST_API_KEY"

    async def query_hash(self, sha256: str) -> IntelResult:
        try:
            async with httpx.AsyncClient(follow_redirects=True) as client:
                r = await client.get(
                    f"{self.base_url}/dfi/search/hash/sha256",
                    params={"hash": sha256},
                    headers={"Authorization": f"Basic {self.api_key}"},
                    timeout=10,
                )
            if r.status_code != 200:
                return IntelResult(self.name, True, None, {}, f"HTTP {r.status_code}")
            data = r.json()
            results = data.get("data", [])
            if not results:
                return IntelResult(self.name, True, False, {})
            top = results[0]
            return IntelResult(self.name, True, True, {
                "classification": top.get("classification"),
                "file_type": top.get("file_type"),
                "mime_type": top.get("mime_type"),
                "first_seen": top.get("first_seen"),
                "last_inquest_featext": top.get("last_inquest_featext"),
            })
        except Exception as e:
            return IntelResult(self.name, False, None, {}, str(e))
