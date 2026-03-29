import asyncio
import logging
from tools.intel.base import IntelResult

logger = logging.getLogger(__name__)


async def enrich_case(sha256: str, ips: list[str] = None, domains: list[str] = None) -> dict:
    from tools.intel.registry import ALL_SOURCES
    enabled = [s for s in ALL_SOURCES if s.enabled]

    hash_tasks = [(s.name, "hash", s.query_hash(sha256)) for s in enabled]
    ip_tasks = [(s.name, "ip", s.query_ip(ip)) for s in enabled for ip in (ips or [])]
    domain_tasks = [(s.name, "domain", s.query_domain(d)) for s in enabled for d in (domains or [])]

    all_items = hash_tasks + ip_tasks + domain_tasks
    coros = [item[2] for item in all_items]
    results = await asyncio.gather(*coros, return_exceptions=True)

    output: dict[str, dict] = {}
    for (source_name, query_type, _), r in zip(all_items, results):
        if isinstance(r, Exception):
            logger.warning(f"Intel source error ({source_name}/{query_type}): {r}")
            continue
        if not isinstance(r, IntelResult):
            continue

        existing = output.get(r.source)

        if not r.queried:
            if existing is None:
                output[r.source] = {
                    "queried": False,
                    "found": None,
                    "data": {},
                    "error": r.error,
                    "query_type": query_type,
                    "source_type": _classify_source(r.source),
                }
            continue

        if existing is None or not existing.get("queried"):
            output[r.source] = {
                "queried": True,
                "found": r.found,
                "data": r.data,
                "error": r.error,
                "query_type": query_type,
                "source_type": _classify_source(r.source),
            }
        else:
            merged_data = {**existing.get("data", {}), **r.data}
            output[r.source] = {
                "queried": True,
                "found": existing.get("found") or r.found,
                "data": merged_data,
                "error": r.error if r.error else existing.get("error"),
                "query_type": f"{existing.get('query_type', '')},{query_type}",
                "source_type": _classify_source(r.source),
            }

    for s in enabled:
        if s.name not in output:
            output[s.name] = {
                "queried": False,
                "found": None,
                "data": {},
                "error": "no_applicable_query",
                "source_type": _classify_source(s.name),
            }

    return output


_IP_ONLY_SOURCES = {"shodan", "abuseipdb"}
_HASH_ONLY_SOURCES = {"malwarebazaar", "urlhaus", "threatfox", "virustotal",
                       "polyswarm", "filescan", "checkthesum", "circl"}


def _classify_source(name: str) -> str:
    if name in _IP_ONLY_SOURCES:
        return "ip"
    if name in _HASH_ONLY_SOURCES:
        return "hash"
    return "multi"
