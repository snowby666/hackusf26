import httpx
from tools.intel.base import BaseIntelSource, IntelResult


class JoeSandboxSource(BaseIntelSource):
    name = "joesandbox"
    base_url = "https://www.joesandbox.com/api/v2"
    env_key = "JOESANDBOX_API_KEY"

    async def query_hash(self, sha256: str) -> IntelResult:
        try:
            async with httpx.AsyncClient(follow_redirects=True) as client:
                r = await client.post(
                    f"{self.base_url}/analysis/search",
                    data={"q": sha256, "apikey": self.api_key},
                    timeout=15,
                )
            if r.status_code != 200:
                return IntelResult(self.name, True, None, {}, f"HTTP {r.status_code}")
            results = r.json()
            if not results:
                return IntelResult(self.name, True, False, {})
            top = results[0] if isinstance(results, list) else results
            return IntelResult(self.name, True, True, {
                "detection": top.get("detection"),
                "score": top.get("threatscore"),
                "family": top.get("familyname"),
                "report_url": top.get("reporturl"),
            })
        except Exception as e:
            return IntelResult(self.name, False, None, {}, str(e))
