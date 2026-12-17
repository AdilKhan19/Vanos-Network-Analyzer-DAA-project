import { dinic, reachableFrom, type DinicResult, type FlowEdge } from '@/lib/algorithms'
import type { NetModel } from '@/lib/network'
import type { Link } from '@/types'

/**
 * Min-cut graph isolation. A link's capacity is the cost of severing it, so Dinic's min-cut is the
 * cheapest set of links to cut to separate a source (e.g. the internet or the gateway) from the
 * protected assets. Works on any NetModel, in practice the one built from your scan.
 */

export type CapacityProfile = 'cost' | 'segmentation' | 'uniform'

export const PROFILE_LABEL: Record<CapacityProfile, string> = {
  cost: 'Cost-weighted',
  segmentation: 'Segmentation-first',
  uniform: 'Uniform',
}

export const LOCKED_CAPACITY = 99
export const MIN_CAP = 1
export const MAX_CAP = 12

export function baseCapacity(m: NetModel, link: Link, profile: CapacityProfile): number {
  if (link.id === m.lockedLink) return LOCKED_CAPACITY
  if (profile === 'uniform') return 3
  const trust = m.trustLinks.has(link.id)
  const trunk = m.trunkLinks.has(link.id)
  if (profile === 'cost') return trust ? 2 : trunk ? 6 : link.encrypted ? 4 : 3
  return trust ? 1 : trunk ? 8 : 4
}

export function toFlowEdges(m: NetModel, capOf: (l: Link) => number): FlowEdge[] {
  return m.links.map((l) => ({ id: l.id, u: l.source, v: l.target, cap: capOf(l) }))
}

export function computeIsolation(m: NetModel, source: string, targets: string[], capOf: (l: Link) => number): DinicResult {
  return dinic(m.nodeIds, toFlowEdges(m, capOf), source, targets.filter((t) => t !== source))
}

export function reachableAfter(m: NetModel, source: string, severed: ReadonlySet<string>): Set<string> {
  return reachableFrom(m.nodeIds, m.links.map((l) => ({ id: l.id, u: l.source, v: l.target })), source, severed)
}
