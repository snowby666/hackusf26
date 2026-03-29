# 🎨 SentinelHive — UI/UX Design System

## Design Philosophy

SentinelHive's interface is built around one idea: **making the invisible visible**.
Malware analysis is inherently opaque — bytes, hex, obfuscated strings. The UI's job is to translate that opacity into clarity, urgency, and actionable intelligence.

Design principles:
1. **Evidence first** — every claim is backed by visible evidence
2. **Urgency is honest** — severity colors are earned, not decorative
3. **Live over static** — real-time agent activity makes the platform feel alive
4. **Analysts, not users** — power features are surfaced, not hidden
5. **Progressive disclosure** — summary first, deep detail on demand

---

## Technology Stack

```
Next.js 14 (App Router)
├── shadcn/ui          — component primitives
├── Tailwind CSS       — utility-first styling
├── Recharts           — data visualization
├── Framer Motion      — animations
├── Lucide React       — icon set
└── WebSocket (native) — live agent feed
```

---

## Color System

SentinelHive supports **Light**, **Dark**, and **System** themes. CSS variables define the full palette; Tailwind's `dark:` prefix handles per-component overrides.

```css
/* globals.css — Dark mode (default) */
:root, [data-theme="dark"] {
  --bg-base:        #09090b;
  --bg-panel:       #0c0c0f;
  --bg-elevated:    #18181b;
  --bg-card:        #0f0f12;
  --border-subtle:  rgba(255,255,255,0.06);
  --border-default: rgba(255,255,255,0.09);
  --text-primary:   #fafafa;
  --text-secondary: #a1a1aa;
  --text-muted:     #52525b;
  --accent:         #10b981;
  --accent-hover:   #34d399;
  --accent-dim:     rgba(16,185,129,0.15);
  --critical:       #ef4444;
  --high:           #f97316;
  --medium:         #eab308;
  --low:            #22c55e;
  --info:           #3b82f6;
  color-scheme: dark;
}

/* Light mode */
[data-theme="light"] {
  --bg-base:        #ffffff;
  --bg-panel:       #f9fafb;
  --bg-elevated:    #f3f4f6;
  --bg-card:        #f9fafb;
  --border-subtle:  rgba(0,0,0,0.06);
  --border-default: rgba(0,0,0,0.10);
  --text-primary:   #09090b;
  --text-secondary: #52525b;
  --text-muted:     #a1a1aa;
  --accent:         #059669;
  --accent-hover:   #10b981;
  --accent-dim:     rgba(5,150,105,0.10);
  --critical:       #dc2626;
  --high:           #ea580c;
  --medium:         #ca8a04;
  --low:            #16a34a;
  --info:           #2563eb;
  color-scheme: light;
}
```

### Severity Badge Colors (dual-mode)

All severity badges and status indicators use Tailwind `dark:` variants to ensure readability in both themes:

```tsx
// Light mode: opaque backgrounds (e.g. bg-red-100 text-red-700)
// Dark mode: translucent backgrounds (e.g. dark:bg-red-500/10 dark:text-red-400)
CRITICAL: "bg-red-100 text-red-700 dark:bg-red-500/10 dark:text-red-400"
HIGH:     "bg-orange-100 text-orange-700 dark:bg-orange-500/10 dark:text-orange-400"
MEDIUM:   "bg-amber-100 text-amber-700 dark:bg-yellow-500/10 dark:text-yellow-400"
LOW:      "bg-emerald-100 text-emerald-700 dark:bg-emerald-500/10 dark:text-emerald-400"
```

### Severity Usage Rules

- `--critical` → confirmed malicious, active threat, immediate action required
- `--high` → strong indicators, likely malicious, investigate urgently
- `--medium` → suspicious, needs review
- `--low` → informational, clean or very low confidence
- Never use severity colors decoratively

### Theme Provider

`ThemeProvider` (React Context) manages theme state:
- Reads from `localStorage` on mount, falls back to `"dark"`
- `"system"` mode listens to `matchMedia("(prefers-color-scheme: dark)")` for live changes
- Sets `data-theme` attribute + toggles `.dark` class on `<html>` for Tailwind compatibility
- Inline `<script>` in `layout.tsx` applies theme before first paint to prevent FOUC

`ThemeToggle` component renders three small icon buttons (Sun / Moon / Monitor) in the nav bar.

---

## Typography

```css
/* Font stack */
--font-sans:  'Inter', ui-sans-serif, system-ui, sans-serif;  /* UI text */
--font-mono:  'JetBrains Mono', ui-monospace, monospace;       /* code, IOCs, hashes */
```

Loaded via `next/font/google` in `layout.tsx` for optimal performance. The previous Geist fonts were replaced with Inter (general UI) and JetBrains Mono (monospace) for better cross-platform readability.

Rule: **all IOCs, hashes, file paths, registry keys, and code use `font-mono`** always. This makes them scannable and copy-paste friendly.

---

## Page Structure

### 1. Upload / Landing Page (`/`)

```
┌──────────────────────────────────────────────────────┐
│  SENTINELHIVE                              [sign in]  │ ← minimal header
├──────────────────────────────────────────────────────┤
│                                                       │
│         ┌────────────────────────────────┐           │
│         │                                │           │
│         │    Drag & drop any file here   │           │ ← 320px tall
│         │    .js .exe .dll .ps1 .doc     │           │   dashed border
│         │    .zip .pdf .vbs .bat .wsf    │           │   animated on hover
│         │                                │           │
│         └────────────────────────────────┘           │
│                                                       │
│    ⚡ Analyzed in < 5 minutes                        │
│    🔒 Isolated sandbox — nothing executes on host    │
│    🤖 6 AI specialists working in parallel           │
│                                                       │
├──────────────────────────────────────────────────────┤
│  RECENT CASES                              [view all] │
│  ┌──────────────────────┐ ┌──────────────────────┐   │
│  │ 🔴 6108674530.JS     │ │ 🟡 invoice_march.doc │   │
│  │ Qakbot · CRITICAL    │ │ Macro loader · HIGH  │   │
│  │ 4m ago               │ │ 2h ago               │   │
│  └──────────────────────┘ └──────────────────────┘   │
└──────────────────────────────────────────────────────┘
```

**Upload zone interaction states:**
- Idle: subtle dashed border, dim icon
- Hover/drag-over: border glows cyan, background tints, icon scales up
- Uploading: animated progress ring, file name shown
- Processing: redirects to live analysis page

### 2. Live Analysis Page (`/cases/[id]/live`)

This is the flagship screen — the "mission control" view while agents are working.

```
┌──────────────────────────────────────────────────────┐
│  ← Back   6108674530.JS.malicious   🔴 ANALYZING...  │
├─────────────────────────────┬────────────────────────┤
│  AGENT ACTIVITY FEED        │  CURRENT FINDINGS      │
│                             │                        │
│  [Director] Assigning       │  ┌──────────────────┐  │
│  triage to Triage Agent...  │  │ File Type        │  │
│                             │  │ JScript dropper  │  │
│  [Triage] Running YARA...   │  └──────────────────┘  │
│  ✓ 3 hits: IMLRHNEGAR,      │                        │
│    ADODB.Stream, WScript    │  ┌──────────────────┐  │
│                             │  │ Obfuscation      │  │
│  [Director] Escalating to   │  │ 3 layers (heavy) │  │
│  RE Agent for deobfuscation │  └──────────────────┘  │
│                             │                        │
│  [RE Agent] Decoding        │  ┌──────────────────┐  │
│  %-padded strings...        │  │ Est. Family      │  │
│  → Found: ADODB.Stream ✓   │  │ 🔴 Qakbot 91%    │  │
│  → Found: WScript.Shell ✓  │  └──────────────────┘  │
│                             │                        │
│  [Intel] Checking VT...     │  [5 more findings]     │
│                             │  [expand]              │
├─────────────────────────────┴────────────────────────┤
│  PHASE PROGRESS                                       │
│  [████████░░░░░░░░] 47% · Phase 3/7: Deobfuscation   │
│  Est. completion: 2m 15s                             │
└──────────────────────────────────────────────────────┘
```

**Agent feed design:**
- Each agent has a color-coded avatar: `T` (teal), `RE` (orange), `BI` (purple), `TI` (blue), `DE` (green), `R` (red)
- Messages stream in with a typing animation
- Tool calls shown in monospace with a `>` prefix
- Findings highlighted with severity color
- Agent-to-agent messages shown as threaded replies

**Live page real-time architecture:**
- Single WebSocket connection with auto-reconnect (3-second backoff)
- REST polling fallback every 5 seconds as a safety net
- WebSocket status indicator: `connecting` (yellow) / `connected` (green) / `disconnected` (red)
- Agent log hydration from `case.agent_log` on initial load for historical context
- Late-joining clients receive replayed events from the server buffer

### 3. Full Report Page (`/cases/[id]`)

```
┌──────────────────────────────────────────────────────┐
│  6108674530.JS.malicious              🔴 CRITICAL    │
│  Qakbot · Analyzed 4m 32s · 47 tool calls           │
│  [Export PDF] [Export STIX] [Download IOCs]          │
├──────────────────────────────────────────────────────┤
│  [Executive Summary] [Technical] [IOCs] [Rules] [Remediation]  │
├──────────────────────────────────────────────────────┤
│                                                       │
│  EXECUTIVE SUMMARY                                    │
│  ┌──────────────────────────────────────────────┐    │
│  │ 🚨 CRITICAL THREAT — IMMEDIATE ACTION NEEDED │    │
│  │                                              │    │
│  │ A Qakbot banking trojan dropper was uploaded.│    │
│  │ This file would silently install malware on  │    │
│  │ any Windows PC that opens it.                │    │
│  │                                              │    │
│  │ If this file was opened on any endpoint:     │    │
│  │ → Isolate immediately                        │    │
│  │ → See Remediation tab for cleanup steps      │    │
│  └──────────────────────────────────────────────┘    │
│                                                       │
│  INFECTION CHAIN                                      │
│  [visual flow diagram — see below]                    │
│                                                       │
│  MITRE ATT&CK                                        │
│  [interactive heatmap grid]                           │
│                                                       │
└──────────────────────────────────────────────────────┘
```

### 4. Cases List (`/cases`)

```
┌──────────────────────────────────────────────────────┐
│  ALL CASES                [search...] [filter ▼]     │
│                                                       │
│  ┌────┬──────────────────┬──────────┬────────┬────┐  │
│  │    │ File             │ Family   │ Severity│    │  │
│  ├────┼──────────────────┼──────────┼────────┼────┤  │
│  │ 🔴 │ 6108674530.JS    │ Qakbot   │CRITICAL│ →  │  │
│  │ 🟡 │ invoice_march.doc│ Loader   │HIGH    │ →  │  │
│  │ 🟢 │ update_check.exe │ Clean    │CLEAN   │ →  │  │
│  └────┴──────────────────┴──────────┴────────┴────┘  │
└──────────────────────────────────────────────────────┘
```

---

## Key Components (shadcn/ui based)

### SeverityBadge
```tsx
// Usage
<SeverityBadge level="CRITICAL" />
<SeverityBadge level="HIGH" />
<SeverityBadge level="MEDIUM" />
<SeverityBadge level="LOW" />
<SeverityBadge level="CLEAN" />

// Implementation — dual-mode via Tailwind dark: prefix
const SEVERITY_CLASSES = {
  CRITICAL: "bg-red-100 text-red-700 dark:bg-red-500/10 dark:text-red-400",
  HIGH:     "bg-orange-100 text-orange-700 dark:bg-orange-500/10 dark:text-orange-400",
  MEDIUM:   "bg-amber-100 text-amber-700 dark:bg-yellow-500/10 dark:text-yellow-400",
  LOW:      "bg-emerald-100 text-emerald-700 dark:bg-emerald-500/10 dark:text-emerald-400",
  CLEAN:    "bg-zinc-100 text-zinc-600 dark:bg-zinc-500/10 dark:text-zinc-400",
}
```

### AgentAvatar
```tsx
const AGENT_COLORS = {
  director:    "bg-violet-500",
  triage:      "bg-cyan-500",
  re:          "bg-orange-500",
  behavioral:  "bg-purple-500",
  intel:       "bg-blue-500",
  detection:   "bg-green-500",
  remediation: "bg-red-500",
}
```

### IOCTag
Monospace, copyable on click, color-coded by type:
```tsx
<IOCTag type="file_path"    value="C:\Users\Public\Libraries\Vile.png" />
<IOCTag type="registry_key" value="HKCU\...\CurrentVersion\Run\..." />
<IOCTag type="hash"         value="sha256:abc123..." />
<IOCTag type="domain"       value="c2.example.com" />
```

### PhaseProgress
```tsx
<PhaseProgress currentPhase={3} completedPhases={[1, 2, 3]} isFailed={false} />
```
Displays a 7-phase progress bar. `currentPhase` is capped to prevent "Phase 8/7" display issues. When all 7 phases are complete, the label switches to "Analysis Complete" with a 100% progress bar.

When `isFailed` is true:
- Spinner replaced with a red `XCircle` icon
- Label shows "Analysis Stopped"
- Progress bar turns red
- Pulse animation on the active phase stops

### MitreHeatmap
Interactive grid showing all 14 MITRE ATT&CK tactics. Techniques are highlighted by confidence level, clickable to show details.

### AgentFeed
Controlled component that receives messages as props from the parent live page (single WebSocket, no duplicate connection):
```tsx
<AgentFeed messages={messages} />
```

Each message type has a dedicated format function:
- `phase_start` / `phase_complete` → "Starting/Completed phase N: name"
- `finding` / `agent_message` → shows content or payload.summary
- `case_complete` → "Analysis complete"
- `error` → error message in red
- `checkpoint_rewind` → visual divider line with rewind pill badge

Agent names are resolved to human-readable labels (e.g., `re` → "Reverse Engineer").

**Checkpoint rewind divider:** When a `checkpoint_rewind` message is received, the feed renders a horizontal break line with a centered accent-colored pill:
```
─────── ⟲ Rewound to Triage ───────
```
This appears in both the Activity feed and the Findings panel, clearly separating pre-rewind and post-rewind content.

---

## Infection Chain Visualization

The infection chain is rendered as an SVG flow diagram with animated arrows:

```
[📧 Phishing Email]
        │
        ▼
[📄 .js Attachment] → User opens → [⚙️ wscript.exe]
        │
        ▼
[🔓 Deobfuscation Loop] (3 layers stripped at runtime)
        │
        ▼
[📥 ADODB.Stream Write]
   └→ C:\Users\Public\Libraries\Vile.png  (DLL)
   └→ C:\Users\Public\Mands.png           (DLL copy)
        │
        ▼
[▶️ WScript.Shell.Run(PowerShell IEX)]
        │
        ▼
[🔑 HKCU Run Key] (persistence)      [💉 DLL Injection]
                                             │
                                             ▼
                                    [🌐 C2 Beacon]
                                    URL = scriptname + suffix
```

Nodes are color-coded (red = malicious action, orange = persistence, yellow = delivery).
Each node is hoverable with a tooltip showing the exact code/IOC behind it.

---

## Responsive Design

The UI is fully responsive across all viewports, using Tailwind responsive utilities.

| Breakpoint | Width | Layout |
|---|---|---|
| Mobile | < 640px | Single column, hamburger nav, stacked cards, scrollable tabs |
| Tablet | 640–1024px | Two column, simplified agent feed |
| Desktop | 1024–1440px | Full multi-column layout |
| Wide | > 1440px | Max-width constrained, centered |

**Mobile-specific adaptations:**
- `MobileNav` component: hamburger menu with slide-down navigation overlay
- Tab bars: horizontal scrolling with hidden scrollbars, `white-space: nowrap` to prevent label wrapping
- Findings page: switches from grid table to stacked card layout on mobile
- HITL controls: buttons wrap to multiple lines
- Activity/Findings panels: capped `max-h` on mobile to prevent viewport overflow

---

## Human-in-the-Loop Controls

The live analysis page includes a **HITL** control panel below the main content grid:

### Pause / Resume
Halts all agents at the next interrupt check point. The pause event is an `asyncio.Event` — all parallel agents block on it simultaneously.

### Abort
Terminates the pipeline immediately via `RuntimeError`. Case is marked as failed.

### Checkpoint (Rewind)
Opens a phase selector showing completed phases. The analyst selects a target phase and provides guidance text. The selected phase and all subsequent phases are re-run.

```
┌─────────────────────────────────────────────────┐
│ Re-run from a phase. The selected phase and     │
│ all subsequent phases will re-run with guidance. │
│                                                  │
│ [Triage] [RE] [Behavioral] [Intel] [Det] [Rem]  │
│                                                  │
│ Triage and all following phases will re-run.     │
│ [Focus on registry persistence...           ]    │
│ [⟲ Rewind to Triage                        ]     │
└─────────────────────────────────────────────────┘
```

Buttons are disabled when WebSocket is disconnected, with a "disconnected" label shown.

### Analyst Guidance
Free-text input for live guidance injection. Messages are appended to all agent contexts via the guidance system.

---

## Animation Guidelines

- **File upload hover**: 200ms ease-in-out border glow + 5% scale
- **Agent message arrive**: slide-in from left (300ms) + fade-in
- **Phase complete**: checkmark scale bounce (400ms spring)
- **Finding appear**: fade-in from bottom (250ms)
- **Severity badge**: no animation — severity should feel immediate, not playful
- **Progress bar**: smooth width transition (1000ms linear)
- **Page transitions**: fade (150ms) — speed is a feature in security tools

Use `Framer Motion` for complex animations. Use CSS transitions for simple hover/focus states.

---

## Accessibility

- All severity colors pass WCAG AA contrast on dark backgrounds
- All interactive elements have visible focus rings (cyan outline, 2px)
- Agent feed supports `prefers-reduced-motion` (disables stream animation)
- IOC tags include `aria-label` with full value and type
- Keyboard navigation: Tab through all panels, Enter to expand/collapse
- Screen reader: each finding has a complete text description

---

## Export Buttons

The full report page includes export buttons for all supported formats. Each button opens the corresponding API endpoint in a new tab:

```tsx
["STIX", "IOCs", "YARA", "Sigma", "MITRE"].map(format => (
  <button onClick={() => window.open(`${API_URL}/cases/${caseId}/export/${format}`, "_blank")}>
    Export {format}
  </button>
))
```

Supported export formats: STIX 2.1, IOC CSV, YARA rules, Sigma rules, MITRE ATT&CK Navigator layers.

---

## Case Management

### Multi-Select & Delete

The cases list page (`/cases`) supports bulk operations:

1. Click **Select** to enter selection mode
2. Click individual case checkboxes or **Select all / Deselect all**
3. Selected cases are highlighted with a ring indicator
4. Click **Delete N** to bulk-delete with a confirmation dialog
5. Click **Cancel** to exit selection mode

API endpoints:
- `DELETE /api/v1/cases/{case_id}` — single delete
- `POST /api/v1/cases/bulk-delete` — bulk delete with `{ case_ids: [...] }`

Both endpoints clean up associated feedback and IOC cross-references.

### Case Card Navigation

Case cards in the list view link to different pages based on status:
- `running` or `queued` → **Live analysis page** (`/cases/[id]/live`)
- `complete` or `failed` → **Full report page** (`/cases/[id]`)

### Verification Tab

The case report page includes a **Verification** tab showing Gauntlet (adversarial consensus) results:
- Count of verified vs rejected claims
- Rejected claims with agent attribution and rejection reasons
- Verified claims with adjusted confidence percentages
- Data sourced from `phase_results.gauntlet` and `phase_results.re._gauntlet_verified/rejected`

---

## Empty & Loading States

**No cases yet:**
```
┌──────────────────────────┐
│                          │
│  🛡️                      │
│                          │
│  No analyses yet         │
│  Upload a file to start  │
│                          │
└──────────────────────────┘
```

**Analysis running:**
- Skeleton cards in finding panels
- Pulsing agent avatars while they're active
- Real-time progress bar with estimated completion

**Analysis failed:**
```
┌──────────────────────────────────────┐
│ ⚠️ Analysis incomplete               │
│                                      │
│ The sandbox timed out after 10m.    │
│ Partial results are available.       │
│                                      │
│ [View partial results] [Retry]       │
└──────────────────────────────────────┘
```
