import httpx
from tools.intel.base import BaseIntelSource, IntelResult


class VirusTotalSource(BaseIntelSource):
    name = "virustotal"
    base_url = "https://www.virustotal.com/api/v3"
    env_key = "VIRUSTOTAL_API_KEY"

    async def query_hash(self, sha256: str) -> IntelResult:
        try:
            async with httpx.AsyncClient(follow_redirects=True) as client:
                r = await client.get(
                    f"{self.base_url}/files/{sha256}",
                    headers={"x-apikey": self.api_key},
                    timeout=15,
                )
            if r.status_code == 404:
                return IntelResult(self.name, True, False, {})
            if r.status_code != 200:
                return IntelResult(self.name, True, None, {}, f"HTTP {r.status_code}")
            data = r.json()["data"]["attributes"]
            stats = data.get("last_analysis_stats", {})
            return IntelResult(self.name, True, True, {
                "detections": stats.get("malicious", 0),
                "total_engines": sum(stats.values()),
                "family": data.get("popular_threat_name", "unknown"),
                "tags": data.get("tags", []),
                "first_seen": data.get("first_submission_date"),
            })
        except Exception as e:
            return IntelResult(self.name, False, None, {}, str(e))

    async def query_ip(self, ip: str) -> IntelResult:
        try:
            async with httpx.AsyncClient(follow_redirects=True) as client:
                r = await client.get(
                    f"{self.base_url}/ip_addresses/{ip}",
                    headers={"x-apikey": self.api_key},
                    timeout=10,
                )
            if r.status_code != 200:
                return IntelResult(self.name, True, None, {}, f"HTTP {r.status_code}")
            data = r.json()["data"]["attributes"]
            stats = data.get("last_analysis_stats", {})
            return IntelResult(self.name, True, True, {
                "malicious": stats.get("malicious", 0),
                "country": data.get("country"),
                "asn": data.get("asn"),
                "owner": data.get("as_owner"),
            })
        except Exception as e:
            return IntelResult(self.name, False, None, {}, str(e))
