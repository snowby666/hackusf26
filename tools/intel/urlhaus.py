import httpx
from tools.intel.base import BaseIntelSource, IntelResult


class URLhausSource(BaseIntelSource):
    name = "urlhaus"
    base_url = "https://urlhaus-api.abuse.ch/v1"
    env_key = "URLHAUS_API_KEY"

    @property
    def requires_key(self):
        return False

    async def query_hash(self, sha256: str) -> IntelResult:
        try:
            async with httpx.AsyncClient(follow_redirects=True) as client:
                r = await client.post(
                    f"{self.base_url}/payload/",
                    data={"sha256_hash": sha256},
                    timeout=10,
                )
            data = r.json()
            status = data.get("query_status", "")
            if status != "ok" or not data.get("urls"):
                return IntelResult(self.name, True, False, {})
            return IntelResult(self.name, True, True, {
                "urls": [u["url"] for u in data.get("urls", [])[:5]],
                "tags": data.get("tags", []),
                "file_type": data.get("file_type"),
                "signature": data.get("signature"),
            })
        except Exception as e:
            return IntelResult(self.name, False, None, {}, str(e))
