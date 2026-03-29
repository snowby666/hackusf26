import httpx
from tools.intel.base import BaseIntelSource, IntelResult


class AbuseIPDBSource(BaseIntelSource):
    name = "abuseipdb"
    base_url = "https://api.abuseipdb.com/api/v2"
    env_key = "ABUSEIPDB_API_KEY"

    async def query_hash(self, sha256: str) -> IntelResult:
        return IntelResult(self.name, False, None, {}, "hash_not_supported")

    async def query_ip(self, ip: str) -> IntelResult:
        try:
            async with httpx.AsyncClient(follow_redirects=True) as client:
                r = await client.get(
                    f"{self.base_url}/check",
                    params={"ipAddress": ip, "maxAgeInDays": 90},
                    headers={"Key": self.api_key, "Accept": "application/json"},
                    timeout=10,
                )
            if r.status_code != 200:
                return IntelResult(self.name, True, None, {}, f"HTTP {r.status_code}")
            d = r.json()["data"]
            return IntelResult(self.name, True, True, {
                "abuse_score": d.get("abuseConfidenceScore"),
                "total_reports": d.get("totalReports"),
                "country": d.get("countryCode"),
                "isp": d.get("isp"),
                "is_tor": d.get("isTor"),
            })
        except Exception as e:
            return IntelResult(self.name, False, None, {}, str(e))
