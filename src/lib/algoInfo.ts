export type AlgoId = 'dijkstra' | 'dijkstraProb' | 'dfs' | 'kruskal' | 'dinic' | 'knapsack'

export interface AlgoInfo {
  name: string
  complexity: string
  paradigm: string
  /** core = named in the submitted abstract; extension = added on top of it */
  role: 'core' | 'extension'
  what: string
  steps: string[]
  here: string
}

export const ALGOS: Record<AlgoId, AlgoInfo> = {
  dijkstra: {
    name: 'Dijkstra', complexity: 'O((V+E) log V)', paradigm: 'Greedy + min-heap', role: 'core',
    what: 'Finds the cheapest route from the internet to a target host.',
    steps: ['Start at the internet node with cost 0.', 'Always settle the unvisited node with the lowest cost (min-heap).', 'Relax its links: a hardened host or encrypted link costs more to cross.', 'Stop at the target and walk back through the predecessors.'],
    here: 'Cost of a hop = 1 + 4 x hardening (+0.6 if encrypted). The path with the lowest total is the attacker\u2019s easiest route.',
  },
  dijkstraProb: {
    name: 'Dijkstra on -ln(p)', complexity: 'O((V+E) log V)', paradigm: 'Greedy + log transform', role: 'core',
    what: 'Finds how far a compromise is likely to spread from one infected host.',
    steps: ['Each hop has a success chance p from the neighbour\u2019s risk score.', 'Chances multiply along a path, but Dijkstra adds. So the weight is -ln(p).', 'Smallest sum of -ln(p) = highest product of p.', 'Stop expanding once the chance drops below 30%.'],
    here: 'Hardening a host cuts its risk to 45%, which lowers p and shrinks the blast radius you see.',
  },
  dfs: {
    name: 'Bounded DFS (backtracking)', complexity: 'exponential, depth \u2264 9', paradigm: 'Brute force', role: 'extension',
    what: 'Lists every simple path and picks the one with the highest business impact.',
    steps: ['Walk depth-first from source, never revisiting a node on the current path.', 'On reaching the target, record the path.', 'Backtrack and try the next neighbour.', 'Sort recorded paths by summed impact.'],
    here: 'Maximum-value path is a longest-path problem (NP-hard), so Dijkstra cannot solve it. Depth is capped at 9 hops.',
  },
  kruskal: {
    name: 'Kruskal MST + Union-Find', complexity: 'O(E log E)', paradigm: 'Greedy', role: 'core',
    what: 'Picks the cheapest set of links that still connects every device (the backbone to secure first).',
    steps: ['Cost every link: 2 + 3 if unencrypted + 0.25 per open finding.', 'Sort links by cost.', 'Take the next link only if its two ends are in different components (Union-Find).', 'Skip links that would close a cycle.'],
    here: 'The accepted links form the minimum-cost backbone. The saving vs securing every link is shown on the page.',
  },
  dinic: {
    name: 'Dinic max-flow / min-cut', complexity: 'O(V\u00B2E)', paradigm: 'Network flow', role: 'extension',
    what: 'Finds the cheapest set of links to cut so the internet can no longer reach the critical hosts.',
    steps: ['Link capacity = cost of cutting it.', 'BFS builds a level graph from the source.', 'DFS pushes a blocking flow along shortest augmenting paths.', 'Repeat until no path is left. Max flow = min cut.'],
    here: 'Several critical hosts join one super-sink. The links crossing the cut are the ones the Isolate button severs.',
  },
  knapsack: {
    name: '0/1 Knapsack (DP)', complexity: 'O(n x B)', paradigm: 'Dynamic programming', role: 'extension',
    what: 'Chooses the best patches that fit inside your time budget.',
    steps: ['Each patch has a cost (hours) and a value (risk reduction).', 'dp[i][b] = best value using the first i patches and b hours.', 'Take or skip each patch, keeping the larger value.', 'Trace back the table to list the chosen patches.'],
    here: 'Move the budget slider and the optimal plan is recomputed exactly, not by a greedy guess.',
  },
}
