import httpx
from tools.intel.base import BaseIntelSource, IntelResult


class OTXSource(BaseIntelSource):
    name = "otx"
    base_url = "https://otx.alienvault.com/api/v1"
    env_key = "OTX_API_KEY"

    async def query_hash(self, sha256: str) -> IntelResult:
        try:
            async with httpx.AsyncClient(follow_redirects=True) as client:
                r = await client.get(
                    f"{self.base_url}/indicators/file/{sha256}/general",
                    headers={"X-OTX-API-KEY": self.api_key},
                    timeout=10,
                )
            if r.status_code == 404:
                return IntelResult(self.name, True, False, {})
            if r.status_code != 200:
                return IntelResult(self.name, True, None, {}, f"HTTP {r.status_code}")
            data = r.json()
            return IntelResult(self.name, True, True, {
                "pulse_count": data.get("pulse_info", {}).get("count", 0),
                "pulses": [p["name"] for p in data.get("pulse_info", {}).get("pulses", [])[:5]],
                "malware_families": data.get("malware_families", []),
            })
        except Exception as e:
            return IntelResult(self.name, False, None, {}, str(e))
