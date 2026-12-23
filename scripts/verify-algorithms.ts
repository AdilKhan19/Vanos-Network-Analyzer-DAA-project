/**
 * Correctness checks for the VANOS algorithm library.
 * Run with:  npm run verify
 *
 *  1. MinHeap       - heap-sort equals Array.sort
 *  2. Dijkstra      - matches exhaustive search on every (entry, destination) pair
 *  3. Propagation   - shared Dijkstra matches the original sort-based implementation
 *  4. Kruskal       - total cost equals Prim's algorithm on the real graph and on random graphs
 *  5. Backbone      - spanning, acyclic, V-1 edges
 *  6. Dinic         - max-flow equals Edmonds-Karp; min-cut capacity equals flow and separates every sink
 */
import { MinHeap, dijkstra, kruskal, dinic, reachableFrom, type FlowEdge, type WEdge } from '../src/lib/algorithms'
import { ASSETS, ASSET_BY_ID, LINKS } from './fixtures/network'
import { stepResistance } from '../src/lib/graph'
import { BACKBONE, DEMO_MODEL, GRAPH } from './fixtures/model'

const { analysePaths, exhaustivePaths, simulateCompromise } = GRAPH
import { clamp, mulberry32 } from '../src/lib/utils'
import { PROFILE_LABEL, baseCapacity, computeIsolation, reachableAfter, toFlowEdges, type CapacityProfile } from '../src/lib/isolation'

const CRITICAL_IDS = DEMO_MODEL.criticalIds
const NODE_IDS = DEMO_MODEL.nodeIds

let failed = 0
const check = (name: string, ok: boolean, extra = '') => {
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${extra ? '  ' + extra : ''}`)
  if (!ok) failed++
}
const near = (a: number, b: number) => Math.abs(a - b) < 1e-9

// 1 ─ heap
{
  const rnd = mulberry32(7)
  const xs = Array.from({ length: 2000 }, () => Math.floor(rnd() * 500))
  const h = new MinHeap<number>((a, b) => a < b)
  xs.forEach((x) => h.push(x))
  const out: number[] = []
  while (h.size) out.push(h.pop() as number)
  check('MinHeap pops in sorted order', JSON.stringify(out) === JSON.stringify([...xs].sort((a, b) => a - b)))
}

// 2 ─ Dijkstra vs exhaustive enumeration
{
  const resistanceOf = (links: { link: (typeof LINKS)[number]; to: string }[]) =>
    links.reduce((s, x) => s + stepResistance(ASSET_BY_ID[x.to], x.link), 0)
  let pairs = 0
  let ok = true
  for (const s of ASSETS) {
    for (const d of ASSETS) {
      if (s.id === d.id) continue
      const all = exhaustivePaths(s.id, d.id).map((p) => ({
        hops: p.links.length,
        res: resistanceOf(p.links.map((link, i) => ({ link, to: p.nodes[i + 1] }))),
      }))
      if (!all.length) continue
      const a = analysePaths(s.id, d.id)
      const minRes = Math.min(...all.map((p) => p.res))
      const minHops = Math.min(...all.map((p) => p.hops))
      const minResAtMinHops = Math.min(...all.filter((p) => p.hops === minHops).map((p) => p.res))
      pairs++
      const r = a.resistance as NonNullable<typeof a.resistance>
      const sh = a.shortest as NonNullable<typeof a.shortest>
      if (Math.abs(r.resistance - Math.round(minRes * 10) / 10) > 1e-9) ok = false
      if (sh.hops !== minHops || Math.abs(sh.resistance - Math.round(minResAtMinHops * 10) / 10) > 1e-9) ok = false
    }
  }
  check('Dijkstra = exhaustive optimum (least resistance and fewest hops)', ok, `${pairs} entry/destination pairs`)
}

// 3 ─ propagation equivalence with the original implementation
{
  const THRESH = 0.3
  const legacy = (origin: string, hardened: Set<string>) => {
    const risk = (id: string) => (hardened.has(id) ? Math.max(8, ASSET_BY_ID[id].risk * 0.45) : ASSET_BY_ID[id].risk)
    const adj = new Map<string, { to: string; enc: boolean }[]>()
    for (const l of LINKS) {
      for (const [a, b] of [[l.source, l.target], [l.target, l.source]]) {
        if (!adj.has(a)) adj.set(a, [])
        adj.get(a)!.push({ to: b, enc: l.encrypted })
      }
    }
    const best = new Map<string, { p: number; wave: number }>([[origin, { p: 1, wave: 0 }]])
    const q = [origin]
    while (q.length) {
      q.sort((a, b) => best.get(b)!.p - best.get(a)!.p)
      const cur = q.shift()!
      for (const { to, enc } of adj.get(cur) ?? []) {
        if (to === 'inet') continue
        const p = best.get(cur)!.p * clamp((risk(to) / 100) * 0.92 * (enc ? 0.82 : 1), 0.02, 0.97)
        if (p < THRESH) continue
        const e = best.get(to)
        if (!e || p > e.p) {
          best.set(to, { p, wave: best.get(cur)!.wave + 1 })
          q.push(to)
        }
      }
    }
    return best
  }
  let ok = true
  const rnd = mulberry32(3)
  const ids = ASSETS.map((a) => a.id).filter((i) => i !== 'inet')
  for (const origin of ids) {
    for (let t = 0; t < 4; t++) {
      const hardened = new Set(ids.filter(() => t > 0 && rnd() < 0.25 * t))
      const old = legacy(origin, hardened)
      const now = simulateCompromise(origin, hardened).reached
      if (old.size !== now.length) ok = false
      for (const n of now) {
        const o = old.get(n.id)
        if (!o || o.wave !== n.wave || Math.abs(Math.round(o.p * 100) / 100 - n.probability) > 0.011) ok = false
      }
    }
  }
  check('Compromise propagation matches the original implementation', ok, `${ids.length * 4} scenarios`)
}

// 4 ─ Kruskal vs Prim
function primCost(nodes: string[], edges: WEdge[]) {
  const seen = new Set([nodes[0]])
  let cost = 0
  while (seen.size < nodes.length) {
    let pick: WEdge | null = null
    for (const e of edges) {
      if (seen.has(e.u) === seen.has(e.v)) continue
      if (!pick || e.w < pick.w) pick = e
    }
    if (!pick) return null // disconnected
    cost += pick.w
    seen.add(seen.has(pick.u) ? pick.v : pick.u)
  }
  return cost
}
{
  const ok = near(primCost(ASSETS.map((a) => a.id), BACKBONE.edges) ?? -1, BACKBONE.cost) || Math.abs((primCost(ASSETS.map((a) => a.id), BACKBONE.edges) ?? -1) - BACKBONE.cost) < 0.06
  check("Kruskal cost equals Prim's on the VANOS network", ok, `cost = $${BACKBONE.cost}k`)
  const rnd = mulberry32(99)
  let fuzz = true
  for (let t = 0; t < 300; t++) {
    const n = 3 + Math.floor(rnd() * 12)
    const nodes = Array.from({ length: n }, (_, i) => `n${i}`)
    const edges: WEdge[] = []
    for (let i = 1; i < n; i++) edges.push({ id: `t${i}`, u: nodes[i], v: nodes[Math.floor(rnd() * i)], w: 1 + Math.floor(rnd() * 20) })
    for (let k = 0; k < n; k++) edges.push({ id: `x${k}`, u: nodes[Math.floor(rnd() * n)], v: nodes[Math.floor(rnd() * n)], w: 1 + Math.floor(rnd() * 20) })
    const k = kruskal(nodes, edges.filter((e) => e.u !== e.v))
    const p = primCost(nodes, edges.filter((e) => e.u !== e.v))
    if (p === null || k.components !== 1 || k.tree.length !== n - 1 || k.cost !== p) fuzz = false
  }
  check("Kruskal equals Prim's on 300 random connected graphs", fuzz)
}

// 4b ─ robustness: bad input must fail loudly, not silently
{
  let negative = false
  let unknown = false
  try { kruskal(['a', 'b'], [{ id: 'e', u: 'a', v: 'zzz', w: 1 }]) } catch { unknown = true }
  try {
    dijkstra(new Map([['a', [{ id: 'x', from: 'a', to: 'b', w: -1 }]]]), 'a')
  } catch { negative = true }
  check('Kruskal rejects unknown nodes; Dijkstra rejects negative weights', unknown && negative)
}

// 5 ─ backbone structure
{
  check('Backbone spans every asset with V-1 links', BACKBONE.components === 1 && BACKBONE.tree.length === BACKBONE.nodes - 1, `${BACKBONE.tree.length} of ${BACKBONE.edges.length} links`)
  const accepted = BACKBONE.steps.filter((s) => s.accepted).length
  check('Accepted steps equal tree size; final running cost matches', accepted === BACKBONE.tree.length && Math.abs(BACKBONE.steps.at(-1)!.runningCost - BACKBONE.cost) < 0.06)
  console.log(`      backbone $${BACKBONE.cost}k vs $${BACKBONE.fullCost}k for all links (${Math.round(BACKBONE.saving * 100)}% saved)`)
}

// 6 ─ Dinic max-flow / min-cut
{
  /** Independent reference: Edmonds-Karp on a dense capacity matrix with a super-sink. */
  const edmondsKarp = (nodes: string[], edges: FlowEdge[], source: string, sinks: string[]) => {
    const n = nodes.length + 1
    const ix = (id: string) => nodes.indexOf(id)
    const cap = Array.from({ length: n }, () => new Array<number>(n).fill(0))
    for (const e of edges) { cap[ix(e.u)][ix(e.v)] += e.cap; cap[ix(e.v)][ix(e.u)] += e.cap }
    for (const t of sinks) cap[ix(t)][n - 1] = 1e12
    const s = ix(source)
    const t = n - 1
    let flow = 0
    for (;;) {
      const prev = new Array<number>(n).fill(-1)
      prev[s] = s
      const q = [s]
      for (let h = 0; h < q.length && prev[t] < 0; h++) for (let v = 0; v < n; v++) if (prev[v] < 0 && cap[q[h]][v] > 0) { prev[v] = q[h]; q.push(v) }
      if (prev[t] < 0) return flow
      let f = Infinity
      for (let v = t; v !== s; v = prev[v]) f = Math.min(f, cap[prev[v]][v])
      for (let v = t; v !== s; v = prev[v]) { cap[prev[v]][v] -= f; cap[v][prev[v]] += f }
      flow += f
    }
  }
  const separates = (nodes: string[], edges: FlowEdge[], source: string, sinks: string[], cut: string[]) => {
    const reach = reachableFrom(nodes, edges.map((e) => ({ id: e.id, u: e.u, v: e.v })), source, new Set(cut))
    return sinks.every((t) => !reach.has(t))
  }

  // real network, every capacity profile, protecting all critical assets
  for (const profile of ['cost', 'segmentation', 'uniform'] as CapacityProfile[]) {
    const capOf = (l: (typeof LINKS)[number]) => baseCapacity(DEMO_MODEL, l, profile)
    const r = computeIsolation(DEMO_MODEL, 'inet', CRITICAL_IDS, capOf)
    const ref = edmondsKarp(NODE_IDS, toFlowEdges(DEMO_MODEL, capOf), 'inet', CRITICAL_IDS)
    const reach = reachableAfter(DEMO_MODEL, 'inet', new Set(r.cut))
    check(
      `Dinic on VANOS network (${PROFILE_LABEL[profile]}) matches Edmonds-Karp`,
      r.flow === ref && r.cutCapacity === r.flow && CRITICAL_IDS.every((t) => !reach.has(t)),
      `flow ${r.flow}, ${r.phases.length} phases, cut ${r.cut.join(',')}`,
    )
  }

  // random undirected graphs with random sources and sink sets
  {
    const rnd = mulberry32(2024)
    let ok = true
    let cases = 0
    for (let k = 0; k < 400; k++) {
      const n = 4 + Math.floor(rnd() * 9)
      const nodes = Array.from({ length: n }, (_, i) => `n${i}`)
      const edges: FlowEdge[] = []
      for (let i = 1; i < n; i++) edges.push({ id: `t${i}`, u: nodes[i], v: nodes[Math.floor(rnd() * i)], cap: 1 + Math.floor(rnd() * 9) })
      const extra = Math.floor(rnd() * n * 1.5)
      for (let j = 0; j < extra; j++) {
        const u = Math.floor(rnd() * n)
        const v = Math.floor(rnd() * n)
        if (u !== v) edges.push({ id: `x${j}`, u: nodes[u], v: nodes[v], cap: 1 + Math.floor(rnd() * 9) })
      }
      const source = nodes[0]
      const sinks = nodes.slice(1).filter(() => rnd() < 0.35)
      if (!sinks.length) sinks.push(nodes[n - 1])
      const r = dinic(nodes, edges, source, sinks)
      cases++
      if (r.flow !== edmondsKarp(nodes, edges, source, sinks) || r.cutCapacity !== r.flow || !separates(nodes, edges, source, sinks, r.cut)) { ok = false; break }
    }
    check(`Dinic equals Edmonds-Karp, min-cut = max-flow and separates all sinks on ${cases} random graphs`, ok)
  }

  // a flow of zero when the sink is already disconnected, and loud failure on bad input
  {
    const disc = dinic(['a', 'b', 'c'], [{ id: 'e', u: 'a', v: 'b', cap: 5 }], 'a', ['c'])
    let badNode = false
    let badCap = false
    let badSink = false
    try { dinic(['a', 'b'], [{ id: 'e', u: 'a', v: 'zzz', cap: 1 }], 'a', ['b']) } catch { badNode = true }
    try { dinic(['a', 'b'], [{ id: 'e', u: 'a', v: 'b', cap: -1 }], 'a', ['b']) } catch { badCap = true }
    try { dinic(['a', 'b'], [{ id: 'e', u: 'a', v: 'b', cap: 1 }], 'a', ['a']) } catch { badSink = true }
    check('Dinic: disconnected sink gives flow 0; unknown node, negative capacity and source-as-sink are rejected', disc.flow === 0 && disc.cut.length === 0 && badNode && badCap && badSink)
  }
}

console.log(failed ? `\n${failed} check(s) FAILED` : '\nAll checks passed')
process.exit(failed ? 1 : 0)
