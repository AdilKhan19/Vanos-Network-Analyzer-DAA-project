/**
 * Core algorithm library for VANOS (DAA project).
 *
 *  - MinHeap       binary heap, O(log n) push/pop
 *  - dijkstra      single-source shortest paths, O((V + E) log V) with a binary heap
 *  - DisjointSet   union-find with path compression + union by rank, ~O(α(n)) per op
 *  - kruskal       minimum spanning tree (greedy), O(E log E)
 *
 * Everything here is pure and framework-free so it can be unit-verified
 * (see scripts/verify-algorithms.ts) and reused by any page.
 */

/* ------------------------------------------------------------------ */
/* Binary min-heap                                                     */
/* ------------------------------------------------------------------ */

export class MinHeap<T> {
  private readonly a: T[] = []

  constructor(private readonly less: (x: T, y: T) => boolean) {}

  get size() {
    return this.a.length
  }

  push(v: T) {
    const a = this.a
    a.push(v)
    let i = a.length - 1
    while (i > 0) {
      const p = (i - 1) >> 1
      if (!this.less(a[i], a[p])) break
      ;[a[i], a[p]] = [a[p], a[i]]
      i = p
    }
  }

  pop(): T | undefined {
    const a = this.a
    if (!a.length) return undefined
    const top = a[0]
    const last = a.pop() as T
    if (a.length) {
      a[0] = last
      let i = 0
      for (;;) {
        const l = 2 * i + 1
        const r = l + 1
        let m = i
        if (l < a.length && this.less(a[l], a[m])) m = l
        if (r < a.length && this.less(a[r], a[m])) m = r
        if (m === i) break
        ;[a[i], a[m]] = [a[m], a[i]]
        i = m
      }
    }
    return top
  }
}

/* ------------------------------------------------------------------ */
/* Dijkstra                                                            */
/* ------------------------------------------------------------------ */

/** A directed, weighted arc. Weights must be non-negative. */
export interface Arc {
  id: string
  from: string
  to: string
  w: number
}

export interface DijkstraOptions {
  /** Stop as soon as this node is settled (its distance is final). */
  target?: string
  /** Ignore any path whose total cost would exceed this bound. */
  maxDistance?: number
  /** Never relax arcs that lead into these nodes. */
  skip?: (node: string) => boolean
}

export interface DijkstraResult {
  source: string
  /** Final (settled) or best-known distance from the source. */
  dist: Map<string, number>
  /** Number of arcs on the chosen shortest path. */
  hops: Map<string, number>
  /** Predecessor node and the arc used to reach each node. */
  prev: Map<string, { node: string; arc: Arc }>
  /** Nodes in the order they were settled (extracted from the heap). */
  settled: string[]
  /** How many successful edge relaxations were performed. */
  relaxations: number
}

interface HeapEntry {
  node: string
  d: number
}

/**
 * Dijkstra's algorithm with a binary-heap priority queue and lazy deletion.
 * Deterministic: ties on distance are broken by node id.
 */
export function dijkstra(graph: Map<string, Arc[]>, source: string, opts: DijkstraOptions = {}): DijkstraResult {
  const { target, maxDistance = Infinity, skip } = opts
  const dist = new Map<string, number>([[source, 0]])
  const hops = new Map<string, number>([[source, 0]])
  const prev = new Map<string, { node: string; arc: Arc }>()
  const done = new Set<string>()
  const settled: string[] = []
  let relaxations = 0

  const heap = new MinHeap<HeapEntry>((x, y) => x.d < y.d || (x.d === y.d && x.node < y.node))
  heap.push({ node: source, d: 0 })

  while (heap.size) {
    const { node, d } = heap.pop() as HeapEntry
    if (done.has(node)) continue // stale entry (lazy deletion)
    done.add(node)
    settled.push(node)
    if (node === target) break

    for (const arc of graph.get(node) ?? []) {
      if (!(arc.w >= 0)) throw new Error(`Dijkstra requires finite non-negative weights (arc ${arc.id}: ${arc.w})`)
      if (done.has(arc.to) || skip?.(arc.to)) continue
      const nd = d + arc.w
      if (nd > maxDistance) continue
      const known = dist.get(arc.to)
      if (known === undefined || nd < known) {
        dist.set(arc.to, nd)
        hops.set(arc.to, (hops.get(node) ?? 0) + 1)
        prev.set(arc.to, { node, arc })
        relaxations++
        heap.push({ node: arc.to, d: nd })
      }
    }
  }
  return { source, dist, hops, prev, settled, relaxations }
}

/** Rebuild the source → target path from a Dijkstra result, or null if unreachable. */
export function pathTo(r: DijkstraResult, target: string): { nodes: string[]; arcs: Arc[]; cost: number } | null {
  if (!r.dist.has(target)) return null
  const nodes = [target]
  const arcs: Arc[] = []
  for (let cur = target; cur !== r.source; ) {
    const p = r.prev.get(cur)
    if (!p) return null
    arcs.push(p.arc)
    nodes.push(p.node)
    cur = p.node
  }
  return { nodes: nodes.reverse(), arcs: arcs.reverse(), cost: r.dist.get(target) as number }
}

/* ------------------------------------------------------------------ */
/* Union-Find + Kruskal                                                */
/* ------------------------------------------------------------------ */

export class DisjointSet {
  private readonly parent = new Map<string, string>()
  private readonly rank = new Map<string, number>()
  private comps: number

  constructor(items: string[]) {
    for (const x of items) {
      this.parent.set(x, x)
      this.rank.set(x, 0)
    }
    this.comps = this.parent.size
  }

  /** Number of disjoint components. */
  get count() {
    return this.comps
  }

  find(x: string): string {
    if (!this.parent.has(x)) throw new Error(`DisjointSet: unknown element "${x}"`)
    let root = x
    while (this.parent.get(root) !== root) root = this.parent.get(root) as string
    // path compression
    while (this.parent.get(x) !== root) {
      const next = this.parent.get(x) as string
      this.parent.set(x, root)
      x = next
    }
    return root
  }

  /** Merge the sets of a and b. Returns false when they were already joined. */
  union(a: string, b: string): boolean {
    const ra = this.find(a)
    const rb = this.find(b)
    if (ra === rb) return false
    const ka = this.rank.get(ra) as number
    const kb = this.rank.get(rb) as number
    if (ka < kb) this.parent.set(ra, rb)
    else if (ka > kb) this.parent.set(rb, ra)
    else {
      this.parent.set(rb, ra)
      this.rank.set(ra, ka + 1)
    }
    this.comps--
    return true
  }
}

/** An undirected, weighted edge. */
export interface WEdge {
  id: string
  u: string
  v: string
  w: number
}

export interface KruskalStep {
  /** 1-based position in the sorted edge list. */
  order: number
  edge: WEdge
  /** true: edge joins two components and enters the tree. false: it would close a cycle. */
  accepted: boolean
  /** Total tree cost after this step. */
  runningCost: number
  /** Components remaining after this step. */
  components: number
}

export interface KruskalResult {
  tree: WEdge[]
  steps: KruskalStep[]
  cost: number
  /** 1 means the tree spans every node; more means a spanning forest. */
  components: number
}

/**
 * Kruskal's minimum spanning tree: sort edges by weight, then greedily keep each
 * edge that connects two different components (checked with union-find).
 * Ties are broken by edge id so the result is deterministic.
 */
export function kruskal(nodes: string[], edges: WEdge[]): KruskalResult {
  const sorted = [...edges].sort((a, b) => a.w - b.w || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0))
  const ds = new DisjointSet(nodes)
  const tree: WEdge[] = []
  const steps: KruskalStep[] = []
  let cost = 0
  sorted.forEach((edge, i) => {
    const accepted = ds.union(edge.u, edge.v)
    if (accepted) {
      tree.push(edge)
      cost += edge.w
    }
    steps.push({ order: i + 1, edge, accepted, runningCost: cost, components: ds.count })
  })
  return { tree, steps, cost, components: ds.count }
}

/* ------------------------------------------------------------------ */
/* Dinic max-flow / min-cut                                            */
/* ------------------------------------------------------------------ */

/** An undirected edge whose capacity is the cost of severing it. */
export interface FlowEdge {
  id: string
  u: string
  v: string
  cap: number
}

export interface DinicPath {
  /** Bottleneck pushed along this augmenting path. */
  flow: number
  /** Node ids from the source to the last real node (the super-sink is omitted). */
  nodes: string[]
  /** Edge ids used by the path, in order. */
  edgeIds: string[]
}

export interface DinicPhase {
  /** BFS distance from the source to the sink in this phase's level graph. */
  depth: number
  /** Flow pushed by this phase's blocking flow. */
  pushed: number
  paths: DinicPath[]
}

export interface DinicResult {
  flow: number
  phases: DinicPhase[]
  /** Edges that cross the minimum cut (one end reachable from the source in the residual graph). */
  cut: string[]
  /** Total capacity of `cut`; always equals `flow` (max-flow min-cut theorem). */
  cutCapacity: number
  /** Nodes on the source side of the cut. */
  sourceSide: Set<string>
}

/**
 * Dinic's algorithm: repeat { BFS level graph, then a blocking flow with a current-arc DFS }
 * until the sink is unreachable. O(V^2 E) in general.
 *
 * Several sinks are joined to one internal super-sink by infinite-capacity arcs, so the result
 * is the cheapest set of edges whose removal separates `source` from *every* sink.
 * Each undirected edge is modelled as a pair of arcs that both carry its capacity.
 * Deterministic: arcs are scanned in the order the edges are given.
 */
export function dinic(nodes: string[], edges: FlowEdge[], source: string, sinks: string[]): DinicResult {
  const index = new Map(nodes.map((n, i) => [n, i]))
  const idx = (n: string) => {
    const i = index.get(n)
    if (i === undefined) throw new Error(`dinic: unknown node "${n}"`)
    return i
  }
  const sinkList = [...new Set(sinks)]
  if (!sinkList.length) throw new Error('dinic: at least one sink is required')
  if (sinkList.includes(source)) throw new Error('dinic: the source cannot also be a sink')

  const INF = Number.MAX_SAFE_INTEGER / 4
  const N = nodes.length
  const T = N // internal super-sink
  interface Arc { to: number; cap: number; rev: number; edge: string | null }
  const g: Arc[][] = Array.from({ length: N + 1 }, () => [])
  const addArc = (a: number, b: number, c1: number, c2: number, edge: string | null) => {
    g[a].push({ to: b, cap: c1, rev: g[b].length, edge })
    g[b].push({ to: a, cap: c2, rev: g[a].length - 1, edge })
  }
  const byId = new Map<string, FlowEdge>()
  for (const e of edges) {
    if (!(e.cap >= 0) || !Number.isFinite(e.cap)) throw new Error(`dinic: edge ${e.id} needs a finite non-negative capacity`)
    byId.set(e.id, e)
    addArc(idx(e.u), idx(e.v), e.cap, e.cap, e.id)
  }
  for (const s of sinkList) addArc(idx(s), T, INF, 0, null)

  const s = idx(source)
  const label = (i: number) => nodes[i]
  const phases: DinicPhase[] = []
  let flow = 0
  let level: number[] = []
  let cursor: number[] = []

  const bfs = () => {
    level = new Array(N + 1).fill(-1)
    level[s] = 0
    const q = [s]
    for (let h = 0; h < q.length; h++) {
      const u = q[h]
      for (const a of g[u]) if (a.cap > 0 && level[a.to] < 0) { level[a.to] = level[u] + 1; q.push(a.to) }
    }
    return level[T] >= 0
  }
  const dfs = (u: number, f: number, trail: { from: number; arc: Arc }[]): number => {
    if (u === T) return f
    for (; cursor[u] < g[u].length; cursor[u]++) {
      const a = g[u][cursor[u]]
      if (a.cap > 0 && level[a.to] === level[u] + 1) {
        trail.push({ from: u, arc: a })
        const d = dfs(a.to, Math.min(f, a.cap), trail)
        if (d > 0) {
          a.cap -= d
          g[a.to][a.rev].cap += d
          return d
        }
        trail.pop()
      }
    }
    return 0
  }

  while (bfs()) {
    cursor = new Array(N + 1).fill(0)
    const phase: DinicPhase = { depth: level[T], pushed: 0, paths: [] }
    for (;;) {
      const trail: { from: number; arc: Arc }[] = []
      const f = dfs(s, INF, trail)
      if (f <= 0) break
      flow += f
      phase.pushed += f
      phase.paths.push({
        flow: f,
        nodes: [label(s), ...trail.filter((t) => t.arc.to !== T).map((t) => label(t.arc.to))],
        edgeIds: trail.map((t) => t.arc.edge).filter((x): x is string => x !== null),
      })
    }
    phases.push(phase)
  }

  // Source side of the min cut = everything still reachable in the residual graph.
  const seen = new Set<number>([s])
  const q = [s]
  for (let h = 0; h < q.length; h++) for (const a of g[q[h]]) if (a.cap > 0 && !seen.has(a.to)) { seen.add(a.to); q.push(a.to) }
  const cut = edges.filter((e) => seen.has(idx(e.u)) !== seen.has(idx(e.v))).map((e) => e.id)
  return {
    flow,
    phases,
    cut,
    cutCapacity: cut.reduce((n, id) => n + (byId.get(id) as FlowEdge).cap, 0),
    sourceSide: new Set([...seen].filter((i) => i < N).map(label)),
  }
}

/** Nodes reachable from `source` once the edges in `severed` are removed. */
export function reachableFrom(nodes: string[], edges: { id: string; u: string; v: string }[], source: string, severed: ReadonlySet<string> = new Set()): Set<string> {
  const adj = new Map<string, string[]>(nodes.map((n) => [n, []]))
  for (const e of edges) {
    if (severed.has(e.id)) continue
    adj.get(e.u)?.push(e.v)
    adj.get(e.v)?.push(e.u)
  }
  const seen = new Set([source])
  const q = [source]
  for (let h = 0; h < q.length; h++) for (const n of adj.get(q[h]) ?? []) if (!seen.has(n)) { seen.add(n); q.push(n) }
  return seen
}
