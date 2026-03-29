# 📡 SentinelHive — API Reference

Base URL: `https://api.sentinelhive.io/v1` (self-hosted: `http://localhost:8080/api/v1`)

Authentication: `Authorization: Bearer <API_KEY>` on all requests.

---

## POST /analyze

Submit a file for analysis. Returns immediately with a case ID. Poll `/cases/{id}` or subscribe to `/cases/{id}/live` for results.

**Request:**
```
Content-Type: multipart/form-data

file          required   The file to analyze (max 50MB)
priority      optional   "critical" | "high" | "normal" (default: "normal")
notify_url    optional   Webhook URL called when analysis completes
tags          optional   Comma-separated tags for organizational filtering
```

**Response `202 Accepted`:**
```json
{
  "case_id": "SH-2026-0847",
  "status": "queued",
  "estimated_start_seconds": 12,
  "live_url": "wss://api.sentinelhive.io/v1/cases/SH-2026-0847/live",
  "poll_url": "https://api.sentinelhive.io/v1/cases/SH-2026-0847"
}
```

---

## GET /cases/{case_id}

Retrieve the full analysis report for a case.

**Response `200 OK`:**
```json
{
  "case_id": "SH-2026-0847",
  "status": "complete",
  "created_at": "2026-03-28T14:22:11Z",
  "completed_at": "2026-03-28T14:26:43Z",
  "duration_seconds": 272,
  "file": {
    "name": "6108674530.JS.malicious",
    "size_bytes": 4183709,
    "sha256": "...",
    "md5": "...",
    "true_type": "JScript",
    "submitted_extension": ".malicious"
  },
  "verdict": {
    "severity": "CRITICAL",
    "family": "Qakbot",
    "family_confidence": 0.97,
    "category": "dropper",
    "risk_score": 98
  },
  "mitre_techniques": [
    { "id": "T1059.007", "name": "JavaScript", "tactic": "Execution", "confidence": 0.99 },
    { "id": "T1547.001", "name": "Registry Run Keys", "tactic": "Persistence", "confidence": 0.99 }
  ],
  "iocs": {
    "file_paths": [
      "C:\\Users\\Public\\Libraries\\Vile.png",
      "C:\\Users\\Public\\Mands.png"
    ],
    "registry_keys": [
      "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\"
    ],
    "domains": [],
    "ips": [],
    "hashes": []
  },
  "obfuscation": {
    "layers": 3,
    "techniques": ["junk_flood", "token_injection", "array_rotation_with_delimiters"],
    "decoded_strings": [...]
  },
  "agent_findings": [...],
  "generated_rules": {
    "yara": "rule Qbot_JScript_Dropper_IMLRHNEGAR { ... }",
    "sigma": "title: Qbot JScript Dropper Execution\n...",
    "kql": "DeviceProcessEvents | where ...",
    "splunk": "index=endpoint sourcetype=WinEventLog ..."
  },
  "remediation": {
    "immediate": [...],
    "eradication": [...],
    "recovery": [...],
    "hardening": [...]
  },
  "exports": {
    "stix_url": "/cases/SH-2026-0847/export/stix",
    "ioc_csv_url": "/cases/SH-2026-0847/export/iocs",
    "pdf_url": "/cases/SH-2026-0847/export/pdf",
    "yara_url": "/cases/SH-2026-0847/export/yara"
  }
}
```

---

## GET /cases

List all cases with filtering and pagination.

**Query Parameters:**
```
severity     filter   "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "CLEAN"
family       filter   e.g. "Qakbot", "Emotet"
status       filter   "queued" | "running" | "complete" | "failed"
tag          filter   user-defined tag
from         date     ISO 8601 start date
to           date     ISO 8601 end date
page         int      page number (default: 1)
per_page     int      results per page (default: 20, max: 100)
```

---

## WebSocket /cases/{case_id}/live

Real-time stream of agent activity. **Late joiners receive replayed events** — the server buffers the last 50 events per case and sends them on connect, so you never miss progress even if you connect mid-analysis.

**Connection flow:**
1. Client connects to `ws://host:8080/api/v1/cases/{id}/live`
2. Server sends `case_info` with the full case document
3. Server replays any buffered events (phase_start, phase_complete, findings)
4. Live events stream as they occur
5. Client sends `"ping"` text frames; server responds with `{"type": "pong"}`
6. Server sends `{"type": "heartbeat"}` every 30 seconds if idle

**Message types:**
```json
{ "type": "case_info",       "case": {...} }
{ "type": "status",          "status": "running" }
{ "type": "phase_start",     "phase": "triage",   "phase_number": 1 }
{ "type": "phase_complete",  "phase": "triage",   "phase_number": 1 }
{ "type": "agent_message",   "agent": "triage",   "content": "Running YARA scan...", "payload": {...} }
{ "type": "finding",         "agent": "re",       "content": "...", "payload": { "severity": "HIGH", "summary": "...", "confidence": 0.9 } }
{ "type": "case_complete",   "verdict": {...} }
{ "type": "error",           "message": "..." }
{ "type": "heartbeat" }
{ "type": "pong" }
```

**Robustness features:**
- Event replay buffer (last 50 events per case) for late-joining clients
- Safe-send guard checks `WebSocketState.CONNECTED` before sending
- Disconnected clients are cleaned up automatically
- UI includes auto-reconnect with 3-second backoff + REST polling fallback

---

## DELETE /cases/{case_id}

Delete a single analysis case and its associated data (feedback, IOC references).

**Response `200 OK`:**
```json
{ "deleted": "SH-2026-0847" }
```

---

## POST /cases/bulk-delete

Delete multiple cases at once.

**Request:**
```json
{
  "case_ids": ["SH-2026-0001", "SH-2026-0002", "SH-2026-0003"]
}
```

**Response `200 OK`:**
```json
{ "deleted_count": 3 }
```

---

## GET /knowledge-base/stats

Return the status and document count of the ChromaDB knowledge base.

**Response `200 OK`:**
```json
{
  "status": "connected",
  "count": 42
}
```

---

## POST /feedback/{case_id}

Submit human analyst feedback for the self-improvement loop.

**Request:**
```json
{
  "verdict_correct": true,
  "family_correct": false,
  "actual_family": "IcedID",
  "missed_iocs": ["192.168.1.100"],
  "false_positive_iocs": [],
  "notes": "Family is IcedID based on the loader pattern, not Qbot"
}
```

---

## GET /cases/{case_id}/export/{format}

Download generated artifacts.

| Format | Description |
|---|---|
| `stix` | STIX 2.1 JSON bundle |
| `iocs` | CSV with all IOCs |
| `pdf` | Full formatted PDF report |
| `yara` | YARA rule file (.yar) |
| `sigma` | Sigma rule file (.yaml) |
| `kql` | Microsoft Sentinel KQL query |
| `splunk` | Splunk SPL query |
| `mitre_layer` | ATT&CK Navigator layer JSON |

---

## Rate Limits

| Tier | Analyses/hour | Max file size | Priority |
|---|---|---|---|
| Free | 5 | 10MB | normal |
| Pro | 100 | 50MB | high |
| Enterprise | Unlimited | 200MB | critical |
