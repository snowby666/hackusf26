import httpx
from tools.intel.base import BaseIntelSource, IntelResult


class ThreatFoxSource(BaseIntelSource):
    name = "threatfox"
    base_url = "https://threatfox-api.abuse.ch/api/v1/"
    env_key = "THREATFOX_API_KEY"

    @property
    def requires_key(self):
        return False

    async def query_hash(self, sha256: str) -> IntelResult:
        try:
            async with httpx.AsyncClient(follow_redirects=True) as client:
                r = await client.post(
                    self.base_url,
                    json={"query": "search_ioc", "search_term": sha256},
                    timeout=10,
                )
            data = r.json()
            if data.get("query_status") == "no_result":
                return IntelResult(self.name, True, False, {})
            iocs = data.get("data", [])
            return IntelResult(self.name, True, True, {
                "ioc_matches": len(iocs),
                "malware": iocs[0].get("malware") if iocs else None,
                "confidence": iocs[0].get("confidence_level") if iocs else None,
                "tags": iocs[0].get("tags", []) if iocs else [],
            })
        except Exception as e:
            return IntelResult(self.name, False, None, {}, str(e))
