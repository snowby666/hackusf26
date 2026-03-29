import httpx
from tools.intel.base import BaseIntelSource, IntelResult


class MalshareSource(BaseIntelSource):
    name = "malshare"
    base_url = "https://malshare.com/api.php"
    env_key = "MALSHARE_API_KEY"

    async def query_hash(self, sha256: str) -> IntelResult:
        try:
            async with httpx.AsyncClient(follow_redirects=True) as client:
                r = await client.get(
                    self.base_url,
                    params={
                        "api_key": self.api_key,
                        "action": "details",
                        "hash": sha256,
                    },
                    timeout=10,
                )
            if r.status_code == 404:
                return IntelResult(self.name, True, False, {})
            if r.status_code != 200:
                return IntelResult(self.name, True, None, {}, f"HTTP {r.status_code}")
            data = r.json()
            if "ERROR" in data:
                return IntelResult(self.name, True, False, {})
            return IntelResult(self.name, True, True, {
                "md5": data.get("MD5"),
                "sha1": data.get("SHA1"),
                "sha256": data.get("SHA256"),
                "file_type": data.get("F_TYPE"),
                "sources": data.get("SOURCES", []),
            })
        except Exception as e:
            return IntelResult(self.name, False, None, {}, str(e))
