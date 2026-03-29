import httpx
from tools.intel.base import BaseIntelSource, IntelResult


class CIRCLSource(BaseIntelSource):
    """CIRCL (Computer Incident Response Center Luxembourg) — free hash lookup, no auth."""
    name = "circl"
    base_url = "https://hashlookup.circl.lu"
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
                    f"{self.base_url}/lookup/sha256/{sha256}",
                    headers={"Accept": "application/json"},
                    timeout=10,
                )
            if r.status_code == 404:
                return IntelResult(self.name, True, False, {
                    "known_legitimate": False,
                })
            if r.status_code != 200:
                return IntelResult(self.name, True, None, {}, f"HTTP {r.status_code}")
            data = r.json()
            return IntelResult(self.name, True, True, {
                "known_legitimate": True,
                "file_name": data.get("FileName"),
                "product_name": data.get("ProductName"),
                "vendor": data.get("CompanyName"),
                "file_version": data.get("FileVersion"),
                "known_source": data.get("KnownMalicious", data.get("source", "NSRL")),
            })
        except Exception as e:
            return IntelResult(self.name, False, None, {}, str(e))
