import httpx
from tools.intel.base import BaseIntelSource, IntelResult


class FilescanSource(BaseIntelSource):
    name = "filescan"
    base_url = "https://www.filescan.io/api/v2"
    env_key = "FILESCAN_API_KEY"

    async def query_hash(self, sha256: str) -> IntelResult:
        try:
            async with httpx.AsyncClient(follow_redirects=True) as client:
                r = await client.get(
                    f"{self.base_url}/reports/search",
                    params={"query": sha256},
                    headers={"X-Api-Key": self.api_key},
                    timeout=15,
                )
            if r.status_code != 200:
                return IntelResult(self.name, True, None, {}, f"HTTP {r.status_code}")
            data = r.json()
            items = data.get("items", [])
            if not items:
                return IntelResult(self.name, True, False, {})
            top = items[0]
            return IntelResult(self.name, True, True, {
                "verdict": top.get("verdict"),
                "threat_level": top.get("threat_level"),
                "tags": top.get("tags", []),
                "report_id": top.get("report_id"),
            })
        except Exception as e:
            return IntelResult(self.name, False, None, {}, str(e))
