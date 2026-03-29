"""
ChromaDB-backed knowledge base for cross-submission context retrieval.

Techniques applied from recent research:
- Multi-chunk ingestion: each report is split into semantic chunks (summary,
  IOCs, MITRE, behavior, remediation) so retrieval is granular (MalGTA, 2025)
- Hybrid retrieval: BM25 keyword scoring fused with cosine similarity to
  catch exact IOC matches that embeddings miss (Malvecdb, 2025)
- Query expansion: the original query is augmented with domain-specific
  synonyms and MITRE tactic names for broader recall (RAG-LLM, arxiv 2603.18196)
- Reciprocal Rank Fusion (RRF): merges ranked lists from semantic + keyword
  retrieval into a single ranking (hybrid search best practice)
- Iterative context building: pipeline can call multiple retrieval passes
  narrowing by severity/family (CyberRAG iterative retrieve-and-reason)
"""

import os
import re
import asyncio
import logging
import hashlib
import math
from typing import Optional
from collections import Counter

logger = logging.getLogger(__name__)

_client = None
_collection = None
_embedder = None

# ════════════════════════════════════════════════════════════════
# Embedding
# ════════════════════════════════════════════════════════════════

def _get_embedder():
    global _embedder
    if _embedder is not None:
        return _embedder
    try:
        from sentence_transformers import SentenceTransformer
        _embedder = SentenceTransformer("all-MiniLM-L6-v2")
        logger.info("Loaded sentence-transformers embedding model (all-MiniLM-L6-v2)")
        return _embedder
    except Exception as e:
        logger.warning(f"sentence-transformers unavailable ({e}), using hash embeddings")
        _embedder = _HashEmbedder()
        return _embedder


class _HashEmbedder:
    """Fallback: character n-gram hashing -> 384-dim L2-normalized vectors."""
    DIM = 384
    def encode(self, texts: list[str], **_kwargs) -> list[list[float]]:
        return [self._embed_one(t) for t in texts]
    def _embed_one(self, text: str) -> list[float]:
        vec = [0.0] * self.DIM
        for w in text.lower().split():
            for ng_size in (2, 3, 4):
                for i in range(len(w) - ng_size + 1):
                    h = int(hashlib.md5(w[i:i+ng_size].encode()).hexdigest(), 16)
                    vec[h % self.DIM] += 1.0 if (h >> 16) & 1 else -1.0
        norm = math.sqrt(sum(v * v for v in vec)) or 1.0
        return [v / norm for v in vec]


def _embed_texts(texts: list[str]) -> list[list[float]]:
    result = _get_embedder().encode(texts, show_progress_bar=False)
    return result.tolist() if hasattr(result, "tolist") else [list(r) for r in result]


# ════════════════════════════════════════════════════════════════
# BM25 keyword scoring (lightweight, no external deps)
# ════════════════════════════════════════════════════════════════

def _tokenize(text: str) -> list[str]:
    return re.findall(r'[a-z0-9]{2,}', text.lower())

def _bm25_score(query_tokens: list[str], doc_tokens: list[str],
                avg_dl: float, k1: float = 1.5, b: float = 0.75) -> float:
    tf = Counter(doc_tokens)
    dl = len(doc_tokens)
    score = 0.0
    for qt in query_tokens:
        f = tf.get(qt, 0)
        if f == 0:
            continue
        numer = f * (k1 + 1)
        denom = f + k1 * (1 - b + b * (dl / max(avg_dl, 1)))
        score += numer / denom
    return score


# ════════════════════════════════════════════════════════════════
# ChromaDB connection
# ════════════════════════════════════════════════════════════════

def _get_client():
    global _client
    if _client is not None:
        return _client
    try:
        import chromadb
        host = os.environ.get("CHROMADB_HOST", "localhost")
        port = int(os.environ.get("CHROMADB_PORT", "8100"))
        _client = chromadb.HttpClient(host=host, port=port)
        _client.heartbeat()
        logger.info(f"ChromaDB connected at {host}:{port}")
        return _client
    except Exception as e:
        logger.warning(f"ChromaDB unavailable ({e}), knowledge base disabled")
        return None


def _get_collection():
    global _collection
    if _collection is not None:
        return _collection
    client = _get_client()
    if client is None:
        return None
    try:
        _collection = client.get_or_create_collection(
            name="sentinelhive_reports",
            metadata={"hnsw:space": "cosine"},
        )
        return _collection
    except (KeyError, TypeError):
        logger.debug("get_or_create_collection failed, using HTTP fallback")
    except Exception as e:
        logger.warning(f"Failed to get/create collection: {e}")
        return None

    try:
        import httpx
        host = os.environ.get("CHROMADB_HOST", "localhost")
        port = int(os.environ.get("CHROMADB_PORT", "8100"))
        base = f"http://{host}:{port}/api/v2"
        httpx.post(
            f"{base}/tenants/default_tenant/databases/default_database/collections",
            json={"name": "sentinelhive_reports", "metadata": {"hnsw:space": "cosine"}},
            timeout=10,
        )
    except Exception:
        pass

    try:
        _collection = client.get_collection(name="sentinelhive_reports")
        return _collection
    except (KeyError, TypeError):
        logger.info("Using raw HTTP wrapper for ChromaDB (client version mismatch)")
        _collection = _RawHttpCollection(
            os.environ.get("CHROMADB_HOST", "localhost"),
            int(os.environ.get("CHROMADB_PORT", "8100")),
        )
        return _collection
    except Exception:
        return None


class _RawHttpCollection:
    """Thin HTTP wrapper when ChromaDB client has version mismatch."""

    def __init__(self, host: str, port: int):
        self._base = f"http://{host}:{port}/api/v2"
        self._tenant = "default_tenant"
        self._db = "default_database"
        self._name = "sentinelhive_reports"
        self._col_id: str | None = None
        self._resolve_id()

    def _resolve_id(self):
        import httpx
        try:
            r = httpx.get(f"{self._base}/tenants/{self._tenant}/databases/{self._db}/collections", timeout=10)
            for col in r.json():
                if isinstance(col, dict) and col.get("name") == self._name:
                    self._col_id = col["id"]
                    return
        except Exception:
            pass

    def _url(self, path: str = "") -> str:
        return f"{self._base}/tenants/{self._tenant}/databases/{self._db}/collections/{self._col_id}{path}"

    def count(self) -> int:
        import httpx
        if not self._col_id:
            return 0
        r = httpx.get(self._url("/count"), timeout=10)
        return r.json() if r.status_code == 200 else 0

    def upsert(self, ids: list, documents: list, metadatas: list, **_kw):
        import httpx
        if not self._col_id:
            return
        embeddings = _embed_texts(documents)
        r = httpx.post(self._url("/upsert"), json={
            "ids": ids, "documents": documents, "metadatas": metadatas,
            "embeddings": embeddings,
        }, timeout=30)
        if r.status_code not in (200, 201):
            logger.warning(f"ChromaDB upsert returned {r.status_code}: {r.text[:200]}")
        else:
            logger.info(f"ChromaDB upsert OK for {len(ids)} document(s)")

    def get(self, limit: int = 10, include: list | None = None) -> dict:
        import httpx
        if not self._col_id:
            return {"ids": [], "documents": [], "metadatas": []}
        body: dict = {"limit": limit, "include": include or ["documents", "metadatas"]}
        r = httpx.post(self._url("/get"), json=body, timeout=15)
        if r.status_code == 200:
            return r.json()
        return {"ids": [], "documents": [], "metadatas": []}

    def delete(self, ids: list):
        import httpx
        if not self._col_id or not ids:
            return
        r = httpx.post(self._url("/delete"), json={"ids": ids}, timeout=30)
        if r.status_code not in (200, 201):
            logger.warning(f"ChromaDB delete returned {r.status_code}: {r.text[:200]}")

    def query(self, query_texts: list = None, n_results: int = 5,
              where: dict | None = None, query_embeddings: list = None,
              include: list | None = None, **_kw) -> dict:
        import httpx
        if not self._col_id:
            return {"ids": [[]], "documents": [[]], "metadatas": [[]], "distances": [[]]}
        if query_embeddings is None and query_texts:
            query_embeddings = _embed_texts(query_texts)
        body: dict = {
            "query_embeddings": query_embeddings,
            "n_results": n_results,
            "include": include or ["documents", "metadatas", "distances"],
        }
        if where:
            body["where"] = where
        r = httpx.post(self._url("/query"), json=body, timeout=30)
        if r.status_code == 200:
            return r.json()
        logger.warning(f"ChromaDB query returned {r.status_code}: {r.text[:200]}")
        return {"ids": [[]], "documents": [[]], "metadatas": [[]], "distances": [[]]}


# ════════════════════════════════════════════════════════════════
# Multi-chunk ingestion (MalGTA-inspired)
# ════════════════════════════════════════════════════════════════

CHUNK_TYPES = ["summary", "iocs", "mitre", "behavior", "remediation", "full"]

def _build_chunks(report: dict) -> list[tuple[str, str, dict]]:
    """Split a report into typed chunks. Returns [(chunk_type, text, metadata)]."""
    case_id = str(report.get("_id", ""))
    base_meta = _build_metadata(report)
    chunks = []

    verdict = report.get("verdict", {}) or {}
    file_info = report.get("file", {}) or {}

    # Summary chunk
    summary_parts = []
    if verdict.get("executive_summary"):
        summary_parts.append(verdict["executive_summary"])
    summary_parts.append(f"Severity: {verdict.get('severity', 'UNKNOWN')}")
    summary_parts.append(f"Family: {verdict.get('family', 'unknown')}")
    if file_info.get("original_name"):
        summary_parts.append(f"File: {file_info['original_name']}")
    if file_info.get("true_type"):
        summary_parts.append(f"Type: {file_info['true_type']}")
    chain = report.get("infection_chain", [])
    if chain:
        chain_desc = " -> ".join(
            s.get("description", s.get("step", str(s))) if isinstance(s, dict) else str(s)
            for s in chain[:10]
        )
        summary_parts.append(f"Infection chain: {chain_desc}")
    if summary_parts:
        chunks.append(("summary", "\n".join(summary_parts), {**base_meta, "chunk_type": "summary"}))

    # IOC chunk — exact strings matter, so this benefits most from BM25 hybrid
    iocs = report.get("iocs", {})
    if isinstance(iocs, dict):
        ioc_parts = []
        for ioc_type, values in iocs.items():
            if isinstance(values, list) and values:
                filtered = [str(v) for v in values if v and not str(v).lower().startswith("pending")]
                if filtered:
                    ioc_parts.append(f"{ioc_type}: {', '.join(filtered[:20])}")
        if ioc_parts:
            chunks.append(("iocs", "\n".join(ioc_parts), {**base_meta, "chunk_type": "iocs"}))

    # MITRE chunk
    mitre = report.get("mitre_techniques", [])
    if mitre:
        mitre_lines = []
        for t in mitre[:20]:
            if isinstance(t, dict):
                mitre_lines.append(f"{t.get('id', '')} {t.get('name', '')} ({t.get('tactic', '')})")
            else:
                mitre_lines.append(str(t))
        chunks.append(("mitre", "\n".join(mitre_lines), {**base_meta, "chunk_type": "mitre"}))

    # Behavior chunk (obfuscation + agent behavioral results)
    behavior_parts = []
    obfuscation = report.get("obfuscation", {})
    if isinstance(obfuscation, dict) and obfuscation:
        behavior_parts.append(f"Obfuscation layers: {obfuscation.get('layers', 0)}")
        techs = obfuscation.get("techniques", [])
        if techs:
            behavior_parts.append(f"Obfuscation techniques: {', '.join(str(t) for t in techs[:5])}")
        decoded = obfuscation.get("decoded_strings", [])
        if decoded:
            for ds in decoded[:10]:
                if isinstance(ds, dict):
                    behavior_parts.append(f"Decoded: {ds.get('variable', '?')} = {ds.get('value', '?')}")
    phase_results = report.get("phase_results", {})
    if isinstance(phase_results, dict):
        for agent_key in ("behavioral", "re"):
            agent_data = phase_results.get(agent_key, {})
            if isinstance(agent_data, dict):
                for k in ("summary", "behavioral_summary", "capabilities"):
                    val = agent_data.get(k)
                    if val:
                        behavior_parts.append(f"{agent_key} {k}: {str(val)[:500]}")
    if behavior_parts:
        chunks.append(("behavior", "\n".join(behavior_parts), {**base_meta, "chunk_type": "behavior"}))

    # Remediation chunk
    remediation = report.get("remediation", {})
    if isinstance(remediation, dict):
        rem_parts = []
        for key in ("immediate", "containment", "eradication", "recovery", "hardening"):
            items = remediation.get(key, [])
            if items:
                rem_parts.append(f"{key}: {'; '.join(str(i) for i in items[:5])}")
        if rem_parts:
            chunks.append(("remediation", "\n".join(rem_parts), {**base_meta, "chunk_type": "remediation"}))

    # Full document chunk (for broad semantic queries)
    full_text = _build_report_text(report)
    if len(full_text) >= 20:
        chunks.append(("full", full_text, {**base_meta, "chunk_type": "full"}))

    return chunks


def _build_report_text(report: dict) -> str:
    """Flatten a completed report into a single searchable text document."""
    parts = []
    verdict = report.get("verdict", {})
    if isinstance(verdict, dict):
        parts.append(f"Severity: {verdict.get('severity', 'UNKNOWN')}")
        parts.append(f"Family: {verdict.get('family', 'unknown')}")
        if verdict.get("executive_summary"):
            parts.append(f"Summary: {verdict['executive_summary']}")
    file_info = report.get("file", {})
    if isinstance(file_info, dict):
        parts.append(f"File: {file_info.get('original_name', '')}")
        parts.append(f"SHA256: {file_info.get('sha256', '')}")
        if file_info.get("true_type"):
            parts.append(f"Type: {file_info['true_type']}")
    chain = report.get("infection_chain", [])
    if chain:
        parts.append(f"Infection chain: {' -> '.join(s.get('description', str(s)) if isinstance(s, dict) else str(s) for s in chain[:10])}")
    mitre = report.get("mitre_techniques", [])
    if mitre:
        parts.append(f"MITRE: {', '.join(t.get('id', '') + ' ' + t.get('name', '') if isinstance(t, dict) else str(t) for t in mitre[:15])}")
    iocs = report.get("iocs", {})
    if isinstance(iocs, dict):
        for ioc_type, values in iocs.items():
            if isinstance(values, list) and values:
                parts.append(f"IOCs ({ioc_type}): {', '.join(str(v) for v in values[:10])}")
    obfuscation = report.get("obfuscation", {})
    if isinstance(obfuscation, dict) and obfuscation:
        parts.append(f"Obfuscation: {obfuscation.get('layers', 0)} layers, techniques: {', '.join(str(t) for t in obfuscation.get('techniques', [])[:5])}")
    remediation = report.get("remediation", {})
    if isinstance(remediation, dict):
        for key in ("immediate", "containment", "eradication"):
            items = remediation.get(key, [])
            if items:
                parts.append(f"Remediation ({key}): {'; '.join(str(i) for i in items[:5])}")
    return "\n".join(parts)


def _build_metadata(report: dict) -> dict:
    verdict = report.get("verdict", {}) or {}
    file_info = report.get("file", {}) or {}
    return {
        "case_id": str(report.get("_id", "")),
        "severity": str(verdict.get("severity", "UNKNOWN")),
        "family": str(verdict.get("family", "unknown")),
        "sha256": str(file_info.get("sha256", "")),
        "file_type": str(file_info.get("true_type", "")),
        "status": str(report.get("status", "")),
    }


# ════════════════════════════════════════════════════════════════
# Query expansion (domain-aware)
# ════════════════════════════════════════════════════════════════

MITRE_TACTIC_ALIASES = {
    "persistence": "Registry Run key startup folder scheduled task service",
    "execution": "PowerShell cmd WScript WMI CreateProcess ShellExecute",
    "defense evasion": "obfuscation packing UPX encoding Base64 process injection",
    "credential access": "LSASS mimikatz keylogger password dump",
    "discovery": "systeminfo whoami ipconfig net view",
    "lateral movement": "PsExec RDP WMI remote service SMB",
    "collection": "clipboard keylog screenshot archive staging",
    "exfiltration": "HTTP POST DNS tunnel FTP upload C2 exfil",
    "command and control": "C2 beacon callback domain generation algorithm DGA",
    "impact": "ransomware encrypt wipe destroy MBR",
}

def _expand_query(query: str) -> str:
    """Augment query with domain-specific synonyms for broader recall."""
    expanded = query
    lower = query.lower()

    # Expand MITRE tactic references
    for tactic, keywords in MITRE_TACTIC_ALIASES.items():
        if tactic in lower:
            expanded += f" {keywords}"

    # Expand common malware family aliases
    family_map = {
        "emotet": "Emotet Epoch banker trojan dropper spam",
        "trickbot": "TrickBot banker worm lateral movement",
        "cobalt strike": "CobaltStrike beacon C2 post-exploitation",
        "redline": "RedLine stealer infostealer credential harvester",
        "lumma": "Lumma stealer MaaS credential browser",
    }
    for family, expansion in family_map.items():
        if family in lower:
            expanded += f" {expansion}"

    return expanded


# ════════════════════════════════════════════════════════════════
# Reciprocal Rank Fusion (RRF) for hybrid retrieval
# ════════════════════════════════════════════════════════════════

def _rrf_fuse(ranked_lists: list[list[tuple[str, float]]], k: int = 60) -> list[tuple[str, float]]:
    """Merge multiple ranked lists using Reciprocal Rank Fusion.
    Each input list is [(doc_id, score)] ordered by relevance (best first).
    Returns fused list sorted by combined RRF score (highest first)."""
    scores: dict[str, float] = {}
    for ranked in ranked_lists:
        for rank, (doc_id, _original_score) in enumerate(ranked):
            scores[doc_id] = scores.get(doc_id, 0.0) + 1.0 / (k + rank + 1)
    return sorted(scores.items(), key=lambda x: x[1], reverse=True)


# ════════════════════════════════════════════════════════════════
# Ingestion
# ════════════════════════════════════════════════════════════════

async def ingest_report(report: dict) -> bool:
    """Store a completed analysis report as multiple semantic chunks."""
    collection = _get_collection()
    if collection is None:
        return False

    case_id = str(report.get("_id", ""))
    if not case_id:
        return False

    chunks = _build_chunks(report)
    if not chunks:
        logger.debug(f"Report {case_id} produced no chunks")
        return False

    try:
        ids, docs, metas = [], [], []
        for chunk_type, text, meta in chunks:
            if len(text) < 10:
                continue
            chunk_id = hashlib.sha256(f"{case_id}:{chunk_type}".encode()).hexdigest()[:16]
            ids.append(chunk_id)
            docs.append(text)
            metas.append(meta)

        if not ids:
            return False

        embeddings = await asyncio.to_thread(_embed_texts, docs)

        if hasattr(collection, 'upsert'):
            try:
                await asyncio.to_thread(
                    collection.upsert, ids=ids, documents=docs,
                    metadatas=metas, embeddings=embeddings,
                )
            except TypeError:
                await asyncio.to_thread(
                    collection.upsert, ids=ids, documents=docs, metadatas=metas,
                )

        logger.info(f"Ingested report {case_id}: {len(ids)} chunks ({', '.join(c[0] for c in chunks)})")

        try:
            await _prune_old_reports(collection)
        except Exception as prune_err:
            logger.debug(f"Pruning check failed (non-fatal): {prune_err}")

        return True
    except Exception as e:
        logger.warning(f"Failed to ingest report {case_id}: {e}")
        return False


MAX_STORED_CHUNKS = 6000  # ~1000 reports × ~6 chunks each

async def _prune_old_reports(collection):
    """Keep at most MAX_STORED_CHUNKS in the collection by removing the oldest."""
    try:
        def _count():
            if isinstance(collection, _RawHttpCollection):
                return collection.count()
            return collection.count()
        total = await asyncio.to_thread(_count)
        if total <= MAX_STORED_CHUNKS:
            return

        excess = total - MAX_STORED_CHUNKS
        to_remove = excess + 600  # remove a batch so we don't prune on every ingest

        def _get_oldest():
            if isinstance(collection, _RawHttpCollection):
                data = collection.get(limit=to_remove, include=["metadatas"])
            else:
                data = collection.get(limit=to_remove, include=["metadatas"])
            return data.get("ids", [])

        old_ids = await asyncio.to_thread(_get_oldest)
        if old_ids:
            def _delete():
                if isinstance(collection, _RawHttpCollection):
                    collection.delete(ids=old_ids)
                else:
                    collection.delete(ids=old_ids)
            await asyncio.to_thread(_delete)
            logger.info(f"Pruned {len(old_ids)} oldest chunks from knowledge base (was {total})")
    except Exception as e:
        logger.debug(f"Prune failed: {e}")


# ════════════════════════════════════════════════════════════════
# Hybrid retrieval: semantic + BM25 keyword, fused with RRF
# ════════════════════════════════════════════════════════════════

async def query_similar(
    query_text: str,
    n_results: int = 5,
    severity_filter: Optional[str] = None,
    family_filter: Optional[str] = None,
) -> list[dict]:
    """Hybrid retrieval: semantic embedding search + BM25 keyword scoring,
    fused via Reciprocal Rank Fusion for better recall on both conceptual
    queries and exact IOC/hash lookups."""
    collection = _get_collection()
    if collection is None:
        return []

    where = {}
    if severity_filter:
        where["severity"] = severity_filter
    if family_filter:
        where["family"] = family_filter

    expanded = _expand_query(query_text)
    fetch_n = min(n_results * 4, 20)  # over-fetch for reranking

    try:
        # Pass 1: semantic search on expanded query
        query_embeddings = await asyncio.to_thread(_embed_texts, [expanded])
        try:
            results = await asyncio.to_thread(
                collection.query,
                query_embeddings=query_embeddings,
                n_results=fetch_n,
                where=where if where else None,
                include=["documents", "metadatas", "distances"],
            )
        except TypeError:
            results = await asyncio.to_thread(
                collection.query,
                query_texts=[expanded],
                n_results=fetch_n,
                where=where if where else None,
            )

        if not results or not results.get("ids") or not results["ids"][0]:
            return []

        # Build a lookup of all retrieved docs
        doc_map: dict[str, dict] = {}
        semantic_ranked: list[tuple[str, float]] = []

        for i, doc_id in enumerate(results["ids"][0]):
            meta = results["metadatas"][0][i] if results.get("metadatas") else {}
            distance = results["distances"][0][i] if results.get("distances") else 1.0
            document = results["documents"][0][i] if results.get("documents") else ""
            doc_map[doc_id] = {
                "case_id": meta.get("case_id", ""),
                "severity": meta.get("severity", ""),
                "family": meta.get("family", ""),
                "sha256": meta.get("sha256", ""),
                "chunk_type": meta.get("chunk_type", "full"),
                "document": document,
                "distance": distance,
            }
            semantic_ranked.append((doc_id, 1.0 - distance))

        # Pass 2: BM25 keyword scoring over the retrieved documents
        query_tokens = _tokenize(query_text)
        if query_tokens:
            all_doc_tokens = {did: _tokenize(d["document"]) for did, d in doc_map.items()}
            avg_dl = sum(len(t) for t in all_doc_tokens.values()) / max(len(all_doc_tokens), 1)
            bm25_ranked = [
                (did, _bm25_score(query_tokens, tokens, avg_dl))
                for did, tokens in all_doc_tokens.items()
            ]
            bm25_ranked.sort(key=lambda x: x[1], reverse=True)
        else:
            bm25_ranked = semantic_ranked

        # Fuse rankings with RRF
        fused = _rrf_fuse([semantic_ranked, bm25_ranked])

        # Deduplicate by case_id, keeping the highest-ranked chunk per case
        seen_cases: set[str] = set()
        output = []
        for doc_id, rrf_score in fused:
            info = doc_map.get(doc_id)
            if not info:
                continue
            cid = info["case_id"]
            if cid in seen_cases:
                continue
            seen_cases.add(cid)
            output.append({
                "case_id": cid,
                "severity": info["severity"],
                "family": info["family"],
                "sha256": info["sha256"],
                "document": info["document"][:2000],
                "distance": round(info["distance"], 4),
                "chunk_type": info["chunk_type"],
                "rrf_score": round(rrf_score, 4),
            })
            if len(output) >= n_results:
                break

        return output
    except Exception as e:
        logger.warning(f"Knowledge base query failed: {e}")
        return []


# ════════════════════════════════════════════════════════════════
# Pipeline context building (iterative, multi-pass)
# ════════════════════════════════════════════════════════════════

async def get_context_for_analysis(
    file_hash: str,
    file_name: str = "",
    file_type: str = "",
) -> str:
    """Build context from similar past analyses for agent prompts.

    Uses a two-pass iterative strategy (CyberRAG-inspired):
    1. Broad query by file metadata to find related samples
    2. If the first pass finds a family, do a targeted second pass
       for that family to surface additional TTPs and IOCs
    """
    # Pass 1: metadata-based broad retrieval
    query = f"SHA256: {file_hash}"
    if file_name:
        query += f" File: {file_name}"
    if file_type:
        query += f" Type: {file_type}"

    pass1 = await query_similar(query, n_results=3)
    if not pass1:
        return ""

    # Check if we found a family — if so, do a second focused pass
    families = [m["family"] for m in pass1 if m.get("family") and m["family"] != "unknown"]
    pass2 = []
    if families:
        top_family = families[0]
        pass2 = await query_similar(
            f"{top_family} malware behavior IOCs MITRE techniques",
            n_results=2,
            family_filter=top_family,
        )

    # Merge results (deduplicate by case_id)
    seen = set()
    all_matches = []
    for m in pass1 + pass2:
        if m["case_id"] not in seen and m["distance"] <= 0.85:
            seen.add(m["case_id"])
            all_matches.append(m)

    if not all_matches:
        return ""

    context_parts = ["=== SIMILAR PAST ANALYSES (from knowledge base) ==="]
    for i, match in enumerate(all_matches[:5], 1):
        similarity = 1 - match["distance"]
        context_parts.append(
            f"\n--- Past Analysis #{i} (similarity: {similarity:.0%}, chunk: {match.get('chunk_type', 'full')}) ---\n"
            f"Case: {match['case_id']} | Family: {match['family']} | Severity: {match['severity']}\n"
            f"{match['document'][:1000]}"
        )

    return "\n".join(context_parts)


# ════════════════════════════════════════════════════════════════
# Stats & recent reports
# ════════════════════════════════════════════════════════════════

async def get_stats() -> dict:
    collection = _get_collection()
    if collection is None:
        return {"status": "unavailable", "count": 0}
    try:
        count = await asyncio.to_thread(collection.count)
        return {"status": "connected", "count": count}
    except Exception as e:
        return {"status": f"error: {e}", "count": 0}


async def get_recent_reports(limit: int = 10) -> list[dict]:
    collection = _get_collection()
    if collection is None:
        return []
    try:
        def _fetch():
            if isinstance(collection, _RawHttpCollection):
                return collection.get(limit=limit, include=["documents", "metadatas"])
            try:
                return collection.get(limit=limit, include=["documents", "metadatas"])
            except TypeError:
                return collection.get(include=["documents", "metadatas"])

        data = await asyncio.to_thread(_fetch)
        ids = data.get("ids", [])
        docs = data.get("documents", [])
        metas = data.get("metadatas", [])

        # Deduplicate by case_id (multiple chunks per report)
        seen: dict[str, dict] = {}
        for i, doc_id in enumerate(ids):
            meta = metas[i] if i < len(metas) else {}
            doc = docs[i] if i < len(docs) else ""
            cid = meta.get("case_id", doc_id)
            if cid not in seen or meta.get("chunk_type") == "summary":
                seen[cid] = {
                    "id": doc_id,
                    "case_id": cid,
                    "severity": meta.get("severity", "UNKNOWN"),
                    "family": meta.get("family", "unknown"),
                    "sha256": meta.get("sha256", ""),
                    "preview": doc[:300] if doc else "",
                    "ingested": True,
                }
        return list(seen.values())[:limit]
    except Exception as e:
        logger.warning(f"Failed to fetch recent reports: {e}")
        return []
