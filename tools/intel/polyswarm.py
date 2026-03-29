import httpx
from tools.intel.base import BaseIntelSource, IntelResult


class PolySwarmSource(BaseIntelSource):
    name = "polyswarm"
    base_url = "https://api.polyswarm.network/v3"
    env_key = "POLYSWARM_API_KEY"

    async def query_hash(self, sha256: str) -> IntelResult:
        try:
            async with httpx.AsyncClient(follow_redirects=True) as client:
                r = await client.get(
                    f"{self.base_url}/search/hash/sha256/{sha256}",
                    headers={"Authorization": self.api_key},
                    timeout=15,
                )
            if r.status_code == 404:
                return IntelResult(self.name, True, False, {})
            if r.status_code != 200:
                return IntelResult(self.name, True, None, {}, f"HTTP {r.status_code}")
            data = r.json().get("result", {})
            assertions = data.get("assertions", [])
            if not assertions:
                return IntelResult(self.name, True, False, {})
            malicious = [a for a in assertions if a.get("verdict") is True]
            return IntelResult(self.name, True, len(malicious) > 0, {
                "detections": len(malicious),
                "total_engines": len(assertions),
                "first_seen": data.get("first_seen"),
                "tags": data.get("tags", []),
            })
        except Exception as e:
            return IntelResult(self.name, False, None, {}, str(e))
