import httpx
from tools.intel.base import BaseIntelSource, IntelResult


class ShodanSource(BaseIntelSource):
    name = "shodan"
    base_url = "https://api.shodan.io"
    env_key = "SHODAN_API_KEY"

    async def query_hash(self, sha256: str) -> IntelResult:
        return IntelResult(self.name, False, None, {}, "hash_not_supported")

    async def query_ip(self, ip: str) -> IntelResult:
        try:
            async with httpx.AsyncClient(follow_redirects=True) as client:
                r = await client.get(
                    f"{self.base_url}/shodan/host/{ip}",
                    params={"key": self.api_key},
                    timeout=10,
                )
            if r.status_code == 404:
                return IntelResult(self.name, True, False, {})
            if r.status_code != 200:
                return IntelResult(self.name, True, None, {}, f"HTTP {r.status_code}")
            data = r.json()
            return IntelResult(self.name, True, True, {
                "ports": data.get("ports", []),
                "hostnames": data.get("hostnames", []),
                "country": data.get("country_code"),
                "org": data.get("org"),
                "os": data.get("os"),
                "vulns": data.get("vulns", []),
            })
        except Exception as e:
            return IntelResult(self.name, False, None, {}, str(e))
