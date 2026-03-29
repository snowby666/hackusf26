import httpx
from tools.intel.base import BaseIntelSource, IntelResult


class AnyRunSource(BaseIntelSource):
    name = "anyrun"
    base_url = "https://api.any.run/v1"
    env_key = "ANYRUN_API_KEY"

    async def query_hash(self, sha256: str) -> IntelResult:
        try:
            async with httpx.AsyncClient(follow_redirects=True) as client:
                r = await client.get(
                    f"{self.base_url}/analysis",
                    params={"hash": sha256},
                    headers={"Authorization": f"API-Key {self.api_key}"},
                    timeout=15,
                )
            if r.status_code != 200:
                return IntelResult(self.name, True, None, {}, f"HTTP {r.status_code}")
            data = r.json().get("data", {})
            tasks = data.get("tasks", [])
            if not tasks:
                return IntelResult(self.name, True, False, {})
            latest = tasks[0]
            return IntelResult(self.name, True, True, {
                "verdict": latest.get("verdict"),
                "threat_name": latest.get("threatName"),
                "mitre": [t["id"] for t in latest.get("mitre", [])],
                "report_url": f"https://app.any.run/tasks/{latest.get('taskid')}",
            })
        except Exception as e:
            return IntelResult(self.name, False, None, {}, str(e))
