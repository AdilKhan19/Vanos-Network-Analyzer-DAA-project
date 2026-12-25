<div align="center">

<img src="./docs/assets/hero.svg" alt="VANOS Glassmorphism Hero Banner" width="100%" />

<br/>

<img src="./docs/assets/b-ver.svg" alt="v1.0.0" />&nbsp;<img src="./docs/assets/b-lic.svg" alt="MIT" />&nbsp;<img src="./docs/assets/b-ts.svg" alt="TypeScript" />&nbsp;<img src="./docs/assets/b-react.svg" alt="React" />&nbsp;<img src="./docs/assets/b-api.svg" alt="API" />

</div>


| **[`Vanos-Network-Analyzer`](https://github.com)** | DAA & SecOps | Graph-based network vulnerability scanner & cyber defense analyzer • [**Live Demo**](https://vercel.app) |

---

### `01 // OVERVIEW`

**VANOS** is a full-stack **Network Vulnerability Scanner & Cyber Defense Analyzer** built for Design & Analysis of Algorithms (DAA). It discovers devices on authorized local subnets via **Nmap**, enriches detected services with live **NVD (CVSS)**, **CISA KEV**, and **EPSS** threat intelligence, and transforms the network into a weighted graph $G = (V, E)$ to compute optimal attack paths, minimum-cut server isolations, and budget-constrained patch schedules.

---

### `02 // INTERFACE SHOWCASE`

<table>
  <tr>
    <td width="50%" align="center">
      <b>Executive Risk Overview</b><br/><br/>
      <img src="./docs/screenshots/overview.png" alt="Executive Risk Overview" width="100%" />
    </td>
    <td width="50%" align="center">
      <b>Interactive Live Topology & 3D Scene</b><br/><br/>
      <img src="./docs/screenshots/topology.png" alt="Interactive Topology" width="100%" />
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <b>Attack Paths & Dinic Min-Cut Isolation</b><br/><br/>
      <img src="./docs/screenshots/mincut.png" alt="Min-Cut Isolation" width="100%" />
    </td>
    <td width="50%" align="center">
      <b>0/1 Knapsack Budgeted Patch Planner</b><br/><br/>
      <img src="./docs/screenshots/knapsack.png" alt="Knapsack Patch Planner" width="100%" />
    </td>
  </tr>
</table>

---

### `03 // DAA ALGORITHMIC ENGINE`

| Module | Algorithm / Paradigm | Time Complexity | Security Objective |
| :--- | :--- | :---: | :--- |
| **Shortest Attack Path** | Dijkstra's Algorithm (Min-Heap) | $O((V + E)\log V)$ | Finds the lowest-resistance entry chain to critical servers |
| **Compromise Simulation** | Dijkstra with $-\ln(p)$ Weights | $O((V + E)\log V)$ | Simulates lateral spread probability (halting below `30%`) |
| **High-Impact Routes** | Depth-Bounded DFS ($d \le 9$) | $O(b^d)$ | Discovers maximum-damage multi-hop exploit chains |
| **Monitoring Backbone** | Kruskal's MST + Union-Find | $O(E \log E)$ | Selects the minimum-cost link set to monitor all campus nodes |
| **Critical Asset Isolation** | Dinic's Max-Flow / Min-Cut | $O(V^2 E)$ | Computes exact bottleneck edges to sever external server access |
| **Patch Optimization** | 0/1 Knapsack (Dynamic Programming) | $O(n \times B)$ | Maximizes total risk reduction within a fixed engineering hour budget |

---

### `04 // QUICK START (LOCAL DOWNLOAD & RUN)`

1. **Clone & Install Dependencies**
   ```bash
   git clone https://github.com
   cd Vanos-Network-Analyzer-DAA-project-/vanos
   npm install
   ```

2. **Start the Frontend Dashboard (Includes Offline 17-Node Campus Demo Mode)**
   ```bash
   npm run dev
   ```

3. **Start the Local Nmap & CVE Scanner Backend *(Optional â€” Requires Nmap Installed)***
   ```bash
   npm run server
   ```

---

### `05 // ETHICAL & ARCHITECTURAL GUARDRAILS`

* **Loopback-Only API:** Backend binds strictly to `127.0.0.1:8787` so remote devices cannot trigger scans.
* **Subnet Boundary Lock:** Automatically restricts Nmap probes (`-sT`) to your host's connected local subnet (`/22` or `/24`).
* **Offline Campus Sandbox:** Built-in 17-node `172.16.40.0/24` lab topology allows safe, instant demonstration without sending live packets.

<div align="center">
  <sub>Licensed under the <a href="./LICENSE">MIT License</a> â€¢ Developed by <a href="https://github.com">Muhammad Adil Khan</a></sub>
</div>


