import httpx
from tools.intel.base import BaseIntelSource, IntelResult


class CheckTheSumSource(BaseIntelSource):
    """Check-The-Sum: free honeypot-based CTI feeds, no auth required."""
    name = "checkthesum"
    base_url = "https://www.check-the-sum.fr/api"
    env_key = ""

    @property
    def requires_key(self):
        return False

    def __init__(self):
        super().__init__()
        self.api_key = None
        self.enabled = True

    async def query_hash(self, sha256: str) -> IntelResult:
        try:
            async with httpx.AsyncClient(follow_redirects=True) as client:
                r = await client.get(
                    f"{self.base_url}/ioc/hash/{sha256}",
                    timeout=10,
                )
            if r.status_code == 404:
                return IntelResult(self.name, True, False, {})
            if r.status_code != 200:
                return IntelResult(self.name, True, None, {}, f"HTTP {r.status_code}")
            data = r.json()
            if not data or data.get("status") == "not_found":
                return IntelResult(self.name, True, False, {})
            return IntelResult(self.name, True, True, {
                "threat_type": data.get("threat_type"),
                "tags": data.get("tags", []),
                "first_seen": data.get("first_seen"),
                "source": "honeypot",
            })
        except Exception as e:
            return IntelResult(self.name, False, None, {}, str(e))

    async def query_ip(self, ip: str) -> IntelResult:
        try:
            async with httpx.AsyncClient(follow_redirects=True) as client:
                r = await client.get(
                    f"{self.base_url}/ioc/ip/{ip}",
                    timeout=10,
                )
            if r.status_code == 404:
                return IntelResult(self.name, True, False, {})
            if r.status_code != 200:
                return IntelResult(self.name, True, None, {}, f"HTTP {r.status_code}")
            data = r.json()
            if not data or data.get("status") == "not_found":
                return IntelResult(self.name, True, False, {})
            return IntelResult(self.name, True, True, {
                "attack_count": data.get("count", 0),
                "protocols": data.get("protocols", []),
                "first_seen": data.get("first_seen"),
                "last_seen": data.get("last_seen"),
                "source": "honeypot",
            })
        except Exception as e:
            return IntelResult(self.name, False, None, {}, str(e))
