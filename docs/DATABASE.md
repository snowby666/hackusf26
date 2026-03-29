# 🗄️ SentinelHive — Database: MongoDB Atlas

## Why MongoDB Atlas

| Requirement | MongoDB Atlas fit |
|---|---|
| Flexible schemas (findings vary by malware type) | Document model — no rigid columns |
| Full-text search on IOCs & decoded strings | Atlas Search (Lucene-backed) |
| Vector similarity search for case matching | Atlas Vector Search |
| JSON-native (all agent outputs are JSON) | Native BSON storage |
| Managed cloud — no ops overhead | Atlas handles backups, scaling, failover |
| Free tier for development | M0 free cluster |

---

## Connection Setup

```python
# api/db/connection.py
import os
from motor.motor_asyncio import AsyncIOMotorClient

_client: AsyncIOMotorClient | None = None

def get_client() -> AsyncIOMotorClient:
    global _client
    if _client is None:
        _client = AsyncIOMotorClient(
            os.environ["MONGODB_URI"],
            serverSelectionTimeoutMS=5000,
        )
    return _client

def get_db():
    return get_client()[os.environ.get("MONGODB_DB_NAME", "sentinelhive")]
```

`.env` values needed:
```env
MONGODB_URI=mongodb+srv://user:pass@cluster.mongodb.net/sentinelhive?retryWrites=true&w=majority
MONGODB_DB_NAME=sentinelhive
```

---

## Collections

### `cases`

The primary collection. One document per submitted file.

```json
{
  "_id": "SH-2026-0847",
  "created_at": "2026-03-28T14:22:11Z",
  "completed_at": "2026-03-28T14:26:43Z",
  "status": "complete",
  "duration_seconds": 272,

  "file": {
    "original_name": "6108674530.JS.malicious",
    "size_bytes": 4183709,
    "sha256": "abc123...",
    "md5": "def456...",
    "ssdeep": "fuzzy_hash...",
    "true_type": "JScript",
    "submitted_extension": ".malicious",
    "stored_path": "/tmp/sentinelhive-uploads/abc123..."
  },

  "current_phase": 7,
  "current_phase_name": "synthesis",
  "completed_phases": [1, 2, 3, 4, 5, 6, 7],
  "phase_results": {
    "triage": { "file_type": "JScript", "risk_level": "CRITICAL", "...": "..." },
    "re": {
      "obfuscation_layers": 3, "decoded_strings": ["..."],
      "_gauntlet_verified": [{"id": 0, "agent": "triage", "claim": "...", "consensus": "VERIFIED"}],
      "_gauntlet_rejected": [{"id": 5, "agent": "re", "claim": "...", "consensus": "REJECTED", "reason": "..."}]
    },
    "behavioral": { "persistence_mechanisms": ["..."], "...": "..." },
    "intel": { "attribution": { "group": "TA570" }, "...": "..." },
    "gauntlet": {
      "verified_count": 12,
      "rejected_count": 2,
      "reviews": { "re": {"reviews": [...]}, "behavioral": {"reviews": [...]} }
    },
    "detection": { "yara_rule": "...", "sigma_rule": "...", "...": "..." },
    "remediation": { "immediate": ["..."], "...": "..." },
    "synthesis": { "verdict": {"...": "..."}, "...": "..." }
  },

  "verdict": {
    "severity": "CRITICAL",
    "risk_score": 98,
    "family": "Qakbot",
    "family_confidence": 0.97,
    "category": "dropper",
    "is_clean": false
  },

  "obfuscation": {
    "layers": 3,
    "techniques": ["junk_flood", "token_injection", "array_rotation"],
    "decoded_strings": [
      { "variable": "WWWNIA",   "value": "WScript.Shell",                    "method": "99-delimiter" },
      { "variable": "BNRTY",    "value": "ADODB.Stream",                     "method": "percent-padding" },
      { "variable": "HRGHA",    "value": "HKCU\\...\\CurrentVersion\\Run\\", "method": "99-delimiter" },
      { "variable": "TAXIELYOKUM", "value": "C:\\Users\\Public\\Libraries\\Vile.png", "method": "concat" }
    ]
  },

  "infection_chain": [
    { "step": 1, "type": "delivery",   "detail": "Phishing email .js attachment" },
    { "step": 2, "type": "execution",  "detail": "wscript.exe → dropper runs" },
    { "step": 3, "type": "decode",     "detail": "3 obfuscation layers stripped at runtime" },
    { "step": 4, "type": "drop",       "detail": "ADODB.Stream writes Vile.png + Mands.png" },
    { "step": 5, "type": "execute",    "detail": "WScript.Shell.Run PowerShell IEX" },
    { "step": 6, "type": "persist",    "detail": "HKCU Run key written" },
    { "step": 7, "type": "c2",         "detail": "Qbot DLL phones home" }
  ],

  "iocs": {
    "file_paths":    ["C:\\Users\\Public\\Libraries\\Vile.png", "C:\\Users\\Public\\Mands.png"],
    "registry_keys": ["HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\"],
    "domains":       [],
    "ips":           [],
    "hashes":        [],
    "mutexes":       ["BBBBBSTBBBBB", "YESSSSSSSS"],
    "campaign_id":   "6108674530"
  },

  "mitre_techniques": [
    { "id": "T1059.007", "tactic": "Execution",       "name": "JavaScript",       "confidence": 0.99 },
    { "id": "T1547.001", "tactic": "Persistence",     "name": "Registry Run Key", "confidence": 0.99 },
    { "id": "T1027",     "tactic": "Defense Evasion", "name": "Obfuscated Files", "confidence": 0.99 },
    { "id": "T1140",     "tactic": "Defense Evasion", "name": "Deobfuscate/Decode","confidence": 0.97 }
  ],

  "intel_results": {
    "virustotal":        { "queried": true, "detections": 42, "total_engines": 72, "family": "Qbot" },
    "malwarebazaar":     { "queried": true, "found": true, "tags": ["js", "qbot", "dropper"] },
    "anyrun":            { "queried": false, "reason": "no_api_key" },
    "hybrid_analysis":   { "queried": true, "verdict": "malicious", "threat_score": 100 },
    "abuseipdb":         { "queried": false, "reason": "no_static_ip" },
    "otx":               { "queried": true, "pulses": 3 },
    "urlhaus":           { "queried": false, "reason": "no_url" },
    "threatfox":         { "queried": true, "ioc_matches": 1 },
    "maltiverse":        { "queried": true, "classification": "malware" },
    "polyswarm":         { "queried": true, "malicious_assertions": 6, "total": 7 },
    "joesandbox":        { "queried": false, "reason": "no_api_key" },
    "triage":            { "queried": true, "score": 10, "family": "qakbot" },
    "misp":              { "queried": true, "events": 2 },
    "malshare":          { "queried": true, "found": true },
    "filescan":          { "queried": true, "verdict": "malicious" },
    "inquest":           { "queried": true, "verdict": "malicious", "indicators": 5 },
    "shodan":            { "queried": false, "reason": "no_ip_found" }
  },

  "generated_rules": {
    "yara":  "rule Qbot_JScript_Dropper_IMLRHNEGAR { ... }",
    "sigma": "title: Qbot JScript Dropper Execution\n...",
    "kql":   "DeviceProcessEvents | where ...",
    "splunk": "index=endpoint sourcetype=WinEventLog ..."
  },

  "remediation": {
    "immediate":  [ "Isolate affected endpoints", "Block wscript.exe via ASR" ],
    "eradication": [ "Delete Vile.png, Mands.png", "Remove Run key" ],
    "recovery":   [ "Restore from clean backup", "Reset credentials" ],
    "hardening":  [ "Disable WSH via GPO", "Deploy YARA rules to EDR" ]
  },

  "agent_log": [
    { "agent": "director",   "ts": "2026-03-28T14:22:12Z", "msg": "Assigning triage..." },
    { "agent": "triage",     "ts": "2026-03-28T14:22:18Z", "msg": "3 YARA hits confirmed" },
    { "agent": "re",         "ts": "2026-03-28T14:23:05Z", "msg": "Decoding layer 1..." }
  ],

  "model_usage": {
    "claude-opus-4-6":   { "calls": 12, "input_tokens": 48203, "output_tokens": 9102 },
    "claude-sonnet-4-6": { "calls": 31, "input_tokens": 28441, "output_tokens": 6831 }
  },

  "tags":    ["qakbot", "jscript", "dropper", "phishing"],
  "feedback": null
}
```

### `iocs`

Flat, deduplicated IOC store for fast cross-case lookups.

```json
{
  "_id": "sha256:abc123...",
  "type": "file_hash",
  "value": "abc123...",
  "subtype": "sha256",
  "first_seen": "2026-03-28T14:22:11Z",
  "last_seen":  "2026-03-28T14:22:11Z",
  "case_ids": ["SH-2026-0847"],
  "families": ["Qakbot"],
  "severity": "CRITICAL",
  "tags": ["dropper", "qbot"],
  "intel_hits": {
    "virustotal": { "detections": 42 },
    "malwarebazaar": { "found": true }
  }
}
```

IOC types: `file_hash` · `file_path` · `registry_key` · `domain` · `ip` · `url` · `mutex` · `email` · `campaign_id`

### `yara_rules`

Generated and curated detection rules.

```json
{
  "_id": "RULE-2026-0847-001",
  "name": "Qbot_JScript_Dropper_IMLRHNEGAR",
  "family": "Qakbot",
  "rule_text": "rule Qbot_JScript_Dropper_IMLRHNEGAR { ... }",
  "rule_type": "yara",
  "source_case": "SH-2026-0847",
  "status": "production",
  "fp_rate": 0.001,
  "detection_rate": 0.97,
  "validated": true,
  "created_at": "2026-03-28T14:26:43Z"
}
```

### `agents`

Tracks per-agent performance metrics and prompt addenda.

```json
{
  "_id": "re",
  "name": "Reverse Engineer",
  "model": "claude-opus-4-6",
  "system_prompt_version": "2026-03-21",
  "prompt_addenda": [
    {
      "added": "2026-03-21",
      "source_cases": ["SH-2026-0801", "SH-2026-0834"],
      "text": "When analyzing JScript, always check for %-padded and 99-padded strings..."
    }
  ],
  "performance": {
    "total_cases": 847,
    "accuracy_rate": 0.94,
    "avg_tokens_per_case": 8203,
    "common_errors": ["over-classify Emotet when ADODB.Stream present"]
  }
}
```

### `feedback`

Human analyst corrections feeding the self-improvement loop.

```json
{
  "_id": "FB-2026-0847-001",
  "case_id": "SH-2026-0847",
  "analyst": "jsmith",
  "submitted_at": "2026-03-28T16:00:00Z",
  "verdict_correct": true,
  "family_correct": true,
  "missed_iocs": [],
  "false_positive_iocs": [],
  "notes": "Confirmed Qakbot. Good catch on the XMLDOM base64 trick.",
  "incorporated": false
}
```

---

## Indexes

```javascript
// cases collection
db.cases.createIndex({ "created_at": -1 })
db.cases.createIndex({ "verdict.severity": 1 })
db.cases.createIndex({ "verdict.family": 1 })
db.cases.createIndex({ "status": 1 })
db.cases.createIndex({ "tags": 1 })

// iocs collection — most performance-critical
db.iocs.createIndex({ "value": 1, "type": 1 }, { unique: true })
db.iocs.createIndex({ "families": 1 })
db.iocs.createIndex({ "last_seen": -1 })
db.iocs.createIndex({ "case_ids": 1 })

// yara_rules
db.yara_rules.createIndex({ "family": 1 })
db.yara_rules.createIndex({ "status": 1 })

// Text search index on cases
db.cases.createIndex({
  "file.original_name": "text",
  "verdict.family": "text",
  "tags": "text",
  "iocs.file_paths": "text"
})
```

---

## ChromaDB (Vector Knowledge Base)

Used for semantic case similarity via a self-hosted ChromaDB instance (Docker, port 8100). When a new sample arrives, the pipeline queries ChromaDB for similar past analyses and pre-loads their findings as context for all agents.

**Infrastructure:**
```bash
# Started via setup.ps1/setup.sh services command
docker run -d --name sentinelhive-chromadb \
  -p 8100:8000 \
  -v sentinelhive-chroma-data:/chroma/chroma \
  -e IS_PERSISTENT=TRUE \
  -e ANONYMIZED_TELEMETRY=FALSE \
  chromadb/chroma:latest
```

**Configuration (`.env`):**
```env
CHROMADB_HOST=localhost
CHROMADB_PORT=8100
```

**Collection:** `sentinelhive_reports` with cosine similarity (HNSW index).

**Key operations:**
- `ingest_report()` — Flattens completed reports (verdict, IOCs, MITRE, infection chain) into searchable text documents and upserts with metadata (case_id, severity, family, sha256).
- `query_similar()` — Cosine similarity search with optional severity/family metadata filters.
- `get_context_for_analysis()` — Builds agent-readable context from top-3 similar past analyses (filters out matches with >85% distance).

All ChromaDB operations are wrapped in `asyncio.to_thread()` to avoid blocking the event loop.

---

## Atlas Vector Search (Legacy)

Previously used for semantic case similarity via Atlas Vector Search. Now replaced by ChromaDB for self-hosted deployments.

```javascript
// Create vector search index in Atlas UI or via API
{
  "name": "case_embeddings",
  "type": "vectorSearch",
  "definition": {
    "fields": [{
      "type": "vector",
      "path": "embedding",
      "numDimensions": 1536,
      "similarity": "cosine"
    }]
  }
}
```

```python
# api/db/similarity.py
async def find_similar_cases(embedding: list[float], limit: int = 5) -> list[dict]:
    db = get_db()
    pipeline = [
        {
            "$vectorSearch": {
                "index": "case_embeddings",
                "path": "embedding",
                "queryVector": embedding,
                "numCandidates": 50,
                "limit": limit,
            }
        },
        {
            "$project": {
                "_id": 1,
                "verdict": 1,
                "file.original_name": 1,
                "score": { "$meta": "vectorSearchScore" }
            }
        }
    ]
    return await db.cases.aggregate(pipeline).to_list(length=limit)
```

---

## Atlas Search (Full-Text)

```python
# api/db/search.py
async def search_cases(query: str, filters: dict = None) -> list[dict]:
    db = get_db()
    search_stage = {
        "$search": {
            "index": "default",
            "text": {
                "query": query,
                "path": ["file.original_name", "verdict.family", "tags"],
            }
        }
    }
    pipeline = [search_stage]
    if filters:
        pipeline.append({"$match": filters})
    pipeline.append({"$limit": 20})
    return await db.cases.aggregate(pipeline).to_list(length=20)
```
