# Live data: everything runs on your own scan

There is no demo dataset in the app any more. Every page reads one shared live model (`src/context/NetContext.tsx`),
built from the scanner inventory (`npm run server` must be running) and the latest finished CVE analysis.
If the scanner is offline or the inventory is empty, pages show a short explanation instead of data.

## Where each page gets its data
| Page | Source |
|---|---|
| Overview | host count, CVE counts, risk index, attack paths, watchlist, events: all from the live model. Change vs. the previous scan comes from stored snapshots (below); with only one scan, no change is shown. |
| Cyberspace | Dinic max-flow on the live graph (see "Topology"); Live topology panel to edit links, types, critical hosts. |
| Network Discovery | real scans only; a finished scan or CVE analysis refreshes every page. |
| Topology, Attack Paths, Simulation, Backbone | graph algorithms (Dijkstra, exhaustive search, Kruskal) on the live graph. Targets are the hosts you marked critical, else the 3 most exposed hosts. |
| Vulnerabilities | one row per distinct CVE from the CVE analysis (NVD, CISA KEV, EPSS). Status (Open / In Progress / Mitigated / Resolved) is yours and is stored in the browser. Category is guessed from the description text. |
| Patches | one action per vulnerable service on a host. Risk reduction is computed from the real score; effort in hours is an estimate (1 h + 1 h per two CVEs + 1 h if known-exploited). Knapsack picks the best set within your time budget. |
| Risk | segments/categories from host groups, heatmap = highest CVSS x10 per group and vulnerability class, attack surface from open ports and CVEs. |
| Reports | the same live data, exportable as before. |
| Settings | scoring weights apply to the live hosts. |

## Topology
A scanner sees hosts, not cables, so the graph is a star around the gateway unless you edit it (Cyberspace page):
add/remove links, move a host behind a switch, import/export CSV or JSON, mark switches/routers, mark critical hosts.
Names not found in the scan (e.g. `sw-lab-1`) become switch nodes. Edits are stored per network in the browser and
survive re-scans. Attack paths, simulation and backbone follow the same links, so on a plain star they are short; edit
the links to match your real network for richer results. No traceroute: nmap needs raw sockets for it.

## What is estimated, not measured
- **Risk of a host** = its CVE score when software versions were matched, else an estimate from open ports (max 35, marked "(est.)").
- **Trend** = one point per scan + CVE analysis, kept in this browser (`vanos.snapshots.v1`). It needs at least two points.
- **Events** = known-exploited CVEs matched on a host, and hosts first seen in the newest scan. Not live detections.
- **Costs** (backbone effort units, patch hours, link cut costs) are model constants, not money.
- **Segment exposure** weights (gateway 85, network gear 60, servers 40, hosts 35) are model constants.
- **Patch/vulnerability categories and device types** are keyword/port heuristics; device type can be changed by you.

## Files
New: `src/context/NetContext.tsx`, `src/components/LiveGate.tsx`, `src/lib/{liveData,analytics,snapshots,patches,labels}.ts`.
Rewritten to take data instead of constants: `src/lib/{graph,backbone,risk,isolation,network}.ts`, `src/components/graph/{flow.ts,ExposureField.tsx}`, and every page.
The old synthetic dataset now lives only in `scripts/fixtures/` as a fixed test network for the algorithm checks.

Checks: `npm run typecheck && npm run verify && npm run build`  (168 checks).
