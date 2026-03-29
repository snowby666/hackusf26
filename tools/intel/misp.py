import os
import httpx
from tools.intel.base import BaseIntelSource, IntelResult


class MISPSource(BaseIntelSource):
    name = "misp"
    base_url = ""
    env_key = "MISP_API_KEY"

    def __init__(self):
        self.base_url = os.environ.get("MISP_URL", "")
        super().__init__()
        if not self.base_url:
            self.enabled = False

    async def query_hash(self, sha256: str) -> IntelResult:
        try:
            async with httpx.AsyncClient(verify=False, follow_redirects=True) as client:
                r = await client.post(
                    f"{self.base_url}/attributes/restSearch",
                    json={"value": sha256, "type": "sha256"},
                    headers={
                        "Authorization": self.api_key,
                        "Accept": "application/json",
                        "Content-Type": "application/json",
                    },
                    timeout=15,
                )
            if r.status_code != 200:
                return IntelResult(self.name, True, None, {}, f"HTTP {r.status_code}")
            data = r.json()
            attributes = data.get("response", {}).get("Attribute", [])
            if not attributes:
                return IntelResult(self.name, True, False, {})
            events = list({a.get("event_id") for a in attributes})
            return IntelResult(self.name, True, True, {
                "event_count": len(events),
                "event_ids": events[:10],
                "categories": list({a.get("category") for a in attributes}),
                "tags": list({t.get("name") for a in attributes for t in a.get("Tag", [])}),
            })
        except Exception as e:
            return IntelResult(self.name, False, None, {}, str(e))
