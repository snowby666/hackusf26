import httpx
from tools.intel.base import BaseIntelSource, IntelResult


class TriageSource(BaseIntelSource):
    name = "triage"
    base_url = "https://api.tria.ge/v0"
    env_key = "TRIAGE_API_KEY"

    async def query_hash(self, sha256: str) -> IntelResult:
        try:
            async with httpx.AsyncClient(follow_redirects=True) as client:
                r = await client.get(
                    f"{self.base_url}/search",
                    params={"query": f"sha256:{sha256}"},
                    headers={"Authorization": f"Bearer {self.api_key}"},
                    timeout=15,
                )
            if r.status_code != 200:
                return IntelResult(self.name, True, None, {}, f"HTTP {r.status_code}")
            data = r.json()
            samples = data.get("data", [])
            if not samples:
                return IntelResult(self.name, True, False, {})
            top = samples[0]
            return IntelResult(self.name, True, True, {
                "score": top.get("score"),
                "family": top.get("family"),
                "tags": top.get("tags", []),
                "completed": top.get("completed"),
            })
        except Exception as e:
            return IntelResult(self.name, False, None, {}, str(e))
