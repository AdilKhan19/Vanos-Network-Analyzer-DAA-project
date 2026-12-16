import type { Asset, Link } from '@/types'
import { kruskal, type KruskalStep, type WEdge } from '@/lib/algorithms'
import type { Graph } from '@/lib/graph'

/**
 * Cost model for securing one link (effort units): a fixed monitoring/patching baseline, an extra charge
 * when the link is unencrypted (it must be encrypted or segmented), and a charge per open finding on its
 * two endpoints (patching effort). These are model constants, not vendor prices.
 */
export const COST_MODEL = { base: 2, unencrypted: 3, perVuln: 0.25 } as const

const round1 = (n: number) => Math.round(n * 10) / 10

export function linkCost(byId: Record<string, Asset>, l: Link): number {
  const findings = byId[l.source].vulns + byId[l.target].vulns
  return round1(COST_MODEL.base + (l.encrypted ? 0 : COST_MODEL.unencrypted) + COST_MODEL.perVuln * findings)
}

export interface CoverageRow {
  destId: string
  hops: number
  covered: number
  uncovered: string[] // link ids on the route that are outside the backbone
}

export interface BackboneModel {
  edges: WEdge[]
  steps: KruskalStep[]
  tree: WEdge[]
  treeIds: Set<string>
  cost: number
  fullCost: number
  saving: number // 0-1
  components: number
  nodes: number
  coverage: CoverageRow[]
}

export function computeBackbone(assets: Asset[], links: Link[], graph: Graph, destinations: Asset[]): BackboneModel {
  const byId = Object.fromEntries(assets.map((a) => [a.id, a]))
  const edges: WEdge[] = links.map((l) => ({ id: l.id, u: l.source, v: l.target, w: linkCost(byId, l) }))
  const k = kruskal(assets.map((a) => a.id), edges)
  const treeIds = new Set(k.tree.map((e) => e.id))
  const fullCost = round1(edges.reduce((s, e) => s + e.w, 0))
  const cost = round1(k.cost)

  // How much of the easiest attack route to each destination runs over the backbone?
  const coverage: CoverageRow[] = destinations.map((d) => {
    const p = graph.analysePaths('inet', d.id).resistance
    const edgeIds = p?.edges ?? []
    const uncovered = edgeIds.filter((id) => !treeIds.has(id))
    return { destId: d.id, hops: edgeIds.length, covered: edgeIds.length - uncovered.length, uncovered }
  })

  return { edges, steps: k.steps, tree: k.tree, treeIds, cost, fullCost, saving: fullCost ? 1 - cost / fullCost : 0, components: k.components, nodes: assets.length, coverage }
}
