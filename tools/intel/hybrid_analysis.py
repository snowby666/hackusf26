import httpx
from tools.intel.base import BaseIntelSource, IntelResult


class HybridAnalysisSource(BaseIntelSource):
    name = "hybrid_analysis"
    base_url = "https://www.hybrid-analysis.com/api/v2"
    env_key = "HYBRID_ANALYSIS_API_KEY"

    async def query_hash(self, sha256: str) -> IntelResult:
        try:
            async with httpx.AsyncClient(follow_redirects=True) as client:
                r = await client.post(
                    f"{self.base_url}/search/hash",
                    data={"hash": sha256},
                    headers={
                        "api-key": self.api_key,
                        "User-Agent": "SentinelHive/1.0",
                    },
                    timeout=15,
                )
            if r.status_code != 200:
                return IntelResult(self.name, True, None, {}, f"HTTP {r.status_code}")
            results = r.json()
            if not results:
                return IntelResult(self.name, True, False, {})
            top = results[0]
            return IntelResult(self.name, True, True, {
                "verdict": top.get("verdict"),
                "threat_score": top.get("threat_score"),
                "family": top.get("vx_family"),
                "mitre": [m["attck_id"] for m in top.get("mitre_attcks", [])],
            })
        except Exception as e:
            return IntelResult(self.name, False, None, {}, str(e))
