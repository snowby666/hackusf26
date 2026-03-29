# Threat Intelligence Sources

SentinelHive queries **10 threat intelligence sources** in parallel for every analysis. Sources are queried concurrently using `asyncio.gather()` — the slowest source doesn't block the others. If a key is missing from `.env`, that source is gracefully skipped.

Only sources that are **free or have real API keys configured** are active. Paid-only sources with placeholder keys have been removed to eliminate noise from failed auth requests.

---

## Active Sources

| # | Source | Auth Required | Key in `.env` | Query Type | Best for |
|---|---|---|---|---|---|
| 1 | MalwareBazaar | No | none needed | Hash | Sample DB (family, tags, first-seen) |
| 2 | URLhaus | No | none needed | Hash | Malicious URL matching for payloads |
| 3 | ThreatFox | No (key optional) | `THREATFOX_API_KEY` | Hash | IOC cross-reference, malware family |
| 4 | Check-The-Sum | No | none needed | Hash + IP | Honeypot-based CTI feeds |
| 5 | CIRCL Hashlookup | No | none needed | Hash | Known-good identification (NSRL) |
| 6 | VirusTotal | Free tier | `VIRUSTOTAL_API_KEY` | Hash | Multi-AV (70+ engines), detection % |
| 7 | AbuseIPDB | Free tier | `ABUSEIPDB_API_KEY` | **IP only** | IP reputation & abuse reports |
| 8 | Shodan | Free tier | `SHODAN_API_KEY` | **IP only** | C2 infrastructure recon |
| 9 | PolySwarm | Free tier | `POLYSWARM_API_KEY` | Hash | Decentralised multi-engine AV |
| 10 | Filescan.io | Free tier | `FILESCAN_API_KEY` | Hash | OPSWAT multi-engine scanning |

> **Note:** Sources 7-8 (AbuseIPDB, Shodan) only activate when IPs are extracted during triage. If a sample doesn't contain embedded IPs (e.g., a standalone PE binary), these sources show "N/A (IP-only)" in the report — this is expected, not an error.

---

## Source Categories

### Free, No Authentication Required

**MalwareBazaar** (Abuse.ch) — Community malware sample database. Queries by hash to find known family, tags, file type, and first-seen date.

**URLhaus** (Abuse.ch) — Malicious URL database. Queries by payload SHA256 to find associated distribution URLs and signatures.

**ThreatFox** (Abuse.ch) — IOC sharing platform. Queries by hash to find associated malware family, confidence level, and tags. An API key can be provided for higher rate limits but is not required.

**Check-The-Sum** — Honeypot-based CTI feeds updated hourly from globally distributed honeypots. Supports both hash and IP lookups with no authentication required.

**CIRCL Hashlookup** — Luxembourg CERT's hash lookup service backed by the NSRL (National Software Reference Library). Identifies whether a file is a known legitimate binary. A "found" result means the file is known-good; "not found" means it's unknown (not necessarily malicious). Useful for reducing false positives.

### Free Tier (API Key Required)

**VirusTotal** — Multi-AV scan results, detection stats, family classification. Free tier: 4 requests/minute.

**AbuseIPDB** — IP reputation database with community-sourced abuse reports. Checks IP addresses against a database of reported malicious activity. Provides confidence score, abuse categories, ISP info, and country of origin. Free tier: 1,000 checks/day.

**Shodan** — Infrastructure intelligence for IP addresses. Ports, hostnames, ASN, vulnerabilities. Free tier available.

**PolySwarm** — Decentralized threat intelligence marketplace with multiple detection engines.

**Filescan.io** — OPSWAT-backed multi-engine file scanning with verdicts and threat levels.

---

## Architecture

```python
# tools/intel/base.py
class BaseIntelSource(ABC):
    name: str
    base_url: str
    env_key: str

    def __init__(self):
        self.api_key = os.environ.get(self.env_key)
        self.enabled = self.api_key is not None or not self.requires_key

    @property
    def requires_key(self) -> bool:
        return True

    @abstractmethod
    async def query_hash(self, sha256: str) -> IntelResult: ...

    async def query_ip(self, ip: str) -> IntelResult: ...
    async def query_domain(self, domain: str) -> IntelResult: ...
```

```python
# tools/intel/registry.py
ALL_SOURCES = [
    MalwareBazaarSource(),   # free, no key
    URLhausSource(),         # free, no key
    ThreatFoxSource(),       # free, no key
    CheckTheSumSource(),     # free, no key (honeypot feeds)
    CIRCLSource(),           # free, no key (NSRL lookup)
    VirusTotalSource(),      # free tier
    AbuseIPDBSource(),       # free tier (IP reputation)
    ShodanSource(),          # free tier
    PolySwarmSource(),       # free tier
    FilescanSource(),        # free tier
]
```

---

## Adding a New Intel Source

1. Create `tools/intel/<source_name>.py` extending `BaseIntelSource`
2. Implement `query_hash()` (and optionally `query_ip()`, `query_domain()`)
3. Override `requires_key` property to return `False` for no-auth sources
4. Add the `.env` key (if any) to `.env` and `.env.example`
5. Register in `tools/intel/registry.py`
6. Add to the source table in this document

The platform auto-detects enabled sources at startup based on which `.env` keys are present.
