# AgentTrust Design System (`DESIGN.md`)

This document is the local design authority for AgentTrust's frontend (`frontend/src/styles/tokens.css` and `components.css`). All colors, typography, spacing, borders, and surface rules live in CSS custom properties; never hardcode hex colors or inline style literals in `.tsx` components.

## 1. Workbench Chrome & Light Surfaces (SAP-Derived Baseline)
- Brand & Interactive Primary: `#0057d2` (`--color-primary`), `#0040b0` (`--color-primary-deep`), `#022879` (`--color-navy`).
- Chrome & Bands: `#ffffff` (`--color-canvas`), `#f5f6f7` (`--color-chrome`), `#eaecee` (`--color-band`), `#ebf8ff` (`--color-band-blue`).
- Typography: `Inter Variable` / `Inter` sans-serif + `JetBrains Mono` monospace.

## 2. Dark Command-Center Topology System (`--topo-*`)
Used by the **Agent Topology Map** (`GraphExplorer.tsx`) and ready for phased rollout across the full workbench:

### Surfaces & Blueprint Grid
- `--topo-bg-deep`: `#08101e` (outer topology frame)
- `--topo-bg-canvas`: `#0a1426` (React Flow blueprint canvas)
- `--topo-bg-panel`: `#0d192e` (sidebar cards & toolbar)
- `--topo-bg-row`: `#11203a` (interactive agent rows & telemetry subcards)
- `--topo-grid-line`: `#152847` (blueprint grid line stroke)
- `--topo-border`: `#1f375c` (card & panel 1px borders)
- `--topo-border-bright`: `#2d4f82` (hover / active border)

### Text Hierarchy (Dark Mode)
- `--topo-ink`: `#eef4fc` (node labels, primary headings, stat values)
- `--topo-ink-muted`: `#8ea7c7` (section headers, subtitles, metadata)
- `--topo-ink-subtle`: `#5d7698` (secondary captions)

### Semantic Health & Signal Glow Tokens
- **Healthy / Safe:** `--topo-safe: #22c55e`, `--topo-safe-fill: #0b291f`, `--topo-safe-glow: rgba(34, 197, 94, 0.42)`
- **Warning (Medium):** `--topo-warn: #f59e0b`, `--topo-warn-fill: #2b200b`, `--topo-warn-glow: rgba(245, 158, 11, 0.42)`
- **Critical / High / Unresolved:** `--topo-critical: #ef4444`, `--topo-critical-fill: #2d1118`, `--topo-critical-glow: rgba(239, 68, 68, 0.45)`
- **Core Flow / Active Telemetry:** `--topo-flow: #38bdf8`, `--topo-flow-bright: #60a5fa`, `--topo-flow-glow: rgba(56, 189, 248, 0.45)`
- **Secondary Edge:** `--topo-edge-secondary: #cbd5e1`

### Component Geometry
- **Core Agent Node (`front_agent`, `agent`, `helper_agent`):** `88px` circular node with double segmented outer halo ring, glowing inner circle, `BrainCircuit` / `Bot` centerpiece icon, and crisp pill label underneath.
- **Peripheral / Tool / MCP / External Node:** `64px` circular node with segmented outer ring, status icon (`CheckCircle2`, `AlertTriangle`, `XCircle`), and crisp label underneath.
- **Left Topology Sidebar (`300px` desktop, stacked mobile):**
  1. `DISCOVERED AGENTS & BOUNDARIES` list with status icon, label, and `Healthy` / `Warning (N)` / `Critical (N)` indicator.
  2. `STATUS` & `TOPOLOGY FLOW` card backed strictly by real scan/graph metrics (Trust Score, Coverage, Node/Edge counts, External/Unresolved counts, Scan Duration, with zero fabricated throughput numbers).
