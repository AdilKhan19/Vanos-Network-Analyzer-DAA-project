import type { Asset, AttackPath, Link, PathMode } from '@/types'
import { clamp } from '@/lib/utils'
import { dijkstra, pathTo, type Arc } from '@/lib/algorithms'

/**
 * Attack-path analysis and compromise propagation over any network (built from a real scan).
 * `createGraph(assets, links)` precomputes adjacency and Dijkstra arc lists once; every function below is
 * a method of that graph, so nothing here depends on a fixed dataset.
 */

/**
 * Resistance of stepping onto a node: hardened hosts (low risk) are harder to
 * traverse; encrypted/segmented links add friction. Range roughly 1–6.
 */
export function stepResistance(to: Asset, link: Link) {
  const hardening = (100 - to.risk) / 100 // 0 (soft) – 1 (hardened)
  return 1 + hardening * 4 + (link.encrypted ? 0.6 : 0)
}

/** Chance an attacker compromises a node once adjacent, 0–1. */
export function compromiseChance(to: Asset, link: Link) {
  return clamp((to.risk / 100) * 0.92 * (link.encrypted ? 0.82 : 1), 0.02, 0.97)
}

const MAX_HOPS = 9
/** One hop outweighs any possible sum of resistances, so minimising this cost minimises hops first. */
const HOP_WEIGHT = 1000

export type DijkstraMode = 'shortest' | 'resistance'

export interface TraceRow {
  id: string
  order: number
  resistance: number
  hops: number
  via: string | null
  onPath: boolean
}

export interface PropagationNode {
  id: string
  wave: number
  probability: number
  via: string | null
}

export interface PropagationResult {
  reached: PropagationNode[]
  edges: string[]
  businessValue: number
  postRisk: number
}

const PROPAGATION_THRESHOLD = 0.3

export function createGraph(assets: Asset[], links: Link[]) {
  const byId: Record<string, Asset> = Object.fromEntries(assets.map((a) => [a.id, a]))
  const linkById: Record<string, Link> = Object.fromEntries(links.map((l) => [l.id, l]))
  const adj = new Map<string, { to: string; link: Link }[]>(assets.map((a) => [a.id, []]))
  for (const l of links) {
    if (!byId[l.source] || !byId[l.target]) continue
    adj.get(l.source)!.push({ to: l.target, link: l })
    adj.get(l.target)!.push({ to: l.source, link: l })
  }

  const neighbours = (id: string) => (adj.get(id) ?? []).map((n) => n.to)

  /** Depth-bounded exhaustive search over simple paths (used by the impact mode and for verification). */
  function exhaustivePaths(source: string, dest: string): { nodes: string[]; links: Link[] }[] {
    const out: { nodes: string[]; links: Link[] }[] = []
    const visit = (cur: string, nodes: string[], ls: Link[]) => {
      if (cur === dest) { out.push({ nodes: [...nodes], links: [...ls] }); return }
      if (ls.length >= MAX_HOPS) return
      for (const { to, link } of adj.get(cur) ?? []) {
        if (nodes.includes(to)) continue
        nodes.push(to); ls.push(link)
        visit(to, nodes, ls)
        nodes.pop(); ls.pop()
      }
    }
    visit(source, [source], [])
    return out
  }

  function scorePath(nodes: string[], ls: Link[]): AttackPath {
    let resistance = 0
    let survive = 1
    let value = 0
    for (let i = 1; i < nodes.length; i++) {
      const a = byId[nodes[i]]
      resistance += stepResistance(a, ls[i - 1])
      survive *= compromiseChance(a, ls[i - 1])
      value += a.impact
    }
    const hops = ls.length
    const avg = resistance / Math.max(1, hops)
    const geo = Math.pow(survive, 1 / Math.max(1, hops))
    const destImpact = byId[nodes[nodes.length - 1]].impact
    return {
      nodes,
      edges: ls.map((l) => l.id),
      hops,
      resistance: Math.round(resistance * 10) / 10,
      difficulty: avg < 2.2 ? 'Low' : avg < 3.2 ? 'Moderate' : 'High',
      risk: Math.round(clamp(geo * (0.6 + (0.4 * destImpact) / 10) * Math.pow(0.97, hops) * 100, 1, 99)),
      value,
    }
  }

  function buildArcs(weight: (to: Asset, link: Link) => number): Map<string, Arc[]> {
    const g = new Map<string, Arc[]>()
    for (const [from, list] of adj) g.set(from, list.map(({ to, link }) => ({ id: link.id, from, to, w: weight(byId[to], link) })))
    return g
  }

  const ARCS: Record<DijkstraMode, Map<string, Arc[]>> = {
    resistance: buildArcs((to, link) => stepResistance(to, link)),
    shortest: buildArcs((to, link) => HOP_WEIGHT + stepResistance(to, link)),
  }

  function dijkstraRoute(source: string, dest: string, mode: DijkstraMode): AttackPath | null {
    if (!byId[source] || !byId[dest]) return null
    const p = pathTo(dijkstra(ARCS[mode], source, { target: dest }), dest)
    return p ? scorePath(p.nodes, p.arcs.map((a) => linkById[a.id])) : null
  }

  /**
   * Compare attack routes between two assets.
   *  - shortest / resistance: Dijkstra's algorithm (exact, O((V + E) log V)).
   *  - impact: maximising summed business value over simple paths is a longest-path style problem
   *    (NP-hard in general), so it uses bounded exhaustive search.
   */
  function analysePaths(source: string, dest: string): Record<PathMode, AttackPath | null> {
    const shortest = dijkstraRoute(source, dest, 'shortest')
    if (!shortest) return { shortest: null, resistance: null, impact: null }
    const scored = exhaustivePaths(source, dest).map((p) => scorePath(p.nodes, p.links))
    const impact = [...scored].sort((a, b) => b.value - a.value || b.risk - a.risk)[0] ?? shortest
    return { shortest, resistance: dijkstraRoute(source, dest, 'resistance'), impact }
  }

  /** Step-by-step record of a Dijkstra run, for display in the UI. */
  function dijkstraTrace(source: string, dest: string, mode: DijkstraMode) {
    const r = dijkstra(ARCS[mode], source, { target: dest })
    const path = pathTo(r, dest)
    const onPath = new Set(path?.nodes ?? [])
    const rows: TraceRow[] = r.settled.map((id, i) => {
      const d = r.dist.get(id) as number
      const hops = r.hops.get(id) as number
      return { id, order: i + 1, resistance: mode === 'shortest' ? d - hops * HOP_WEIGHT : d, hops, via: r.prev.get(id)?.node ?? null, onPath: onPath.has(id) }
    })
    return { rows, relaxations: r.relaxations, found: !!path, totalNodes: assets.length }
  }

  /** Organisation-wide risk index: impact-weighted mean risk of every host. */
  function riskIndex(overrides: Record<string, number> = {}) {
    let num = 0
    let den = 0
    for (const a of assets) {
      if (a.id === 'inet') continue
      const r = overrides[a.id] ?? a.risk
      num += r * a.impact
      den += a.impact
    }
    return den ? Math.round((num / den) * 10) / 10 : 0
  }

  /** Best-probability propagation: Dijkstra on -ln(p), cut at a likelihood threshold. */
  function simulateCompromise(origin: string, hardened: Set<string>): PropagationResult {
    const risk = (id: string) => {
      const base = byId[id].risk
      return hardened.has(id) ? Math.max(8, base * 0.45) : base
    }
    const arcs = buildArcs((to, link) => -Math.log(clamp((risk(to.id) / 100) * 0.92 * (link.encrypted ? 0.82 : 1), 0.02, 0.97)))
    const r = dijkstra(arcs, origin, { maxDistance: -Math.log(PROPAGATION_THRESHOLD) + 1e-9, skip: (id) => id === 'inet' })
    const reached: PropagationNode[] = [...r.dist.entries()].map(([id, d]) => ({ id, wave: r.hops.get(id) as number, probability: Math.round(Math.exp(-d) * 100) / 100, via: r.prev.get(id)?.node ?? null }))
    reached.sort((a, b) => a.wave - b.wave || b.probability - a.probability)
    const edges = [...r.prev.values()].map((p) => p.arc.id)
    const businessValue = reached.reduce((s, n) => s + byId[n.id].impact, 0)
    const overrides: Record<string, number> = {}
    for (const n of reached) {
      const base = hardened.has(n.id) ? Math.max(8, byId[n.id].risk * 0.45) : byId[n.id].risk
      overrides[n.id] = Math.min(100, base + (100 - base) * n.probability * 0.8)
    }
    for (const id of hardened) if (!(id in overrides)) overrides[id] = risk(id)
    return { reached, edges, businessValue, postRisk: riskIndex(overrides) }
  }

  function hardenedBaselineRisk(hardened: Set<string>) {
    const o: Record<string, number> = {}
    for (const id of hardened) o[id] = Math.max(8, byId[id].risk * 0.45)
    return riskIndex(o)
  }

  return { neighbours, exhaustivePaths, analysePaths, dijkstraTrace, riskIndex, simulateCompromise, hardenedBaselineRisk }
}

export type Graph = ReturnType<typeof createGraph>
