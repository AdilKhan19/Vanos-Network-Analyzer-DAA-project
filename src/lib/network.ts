import type { Asset, Link } from '@/types'

/**
 * A network the dashboards analyse: the topology built from a real scan (see liveNetwork.ts).
 * Everything Dinic and the graph view need lives here.
 */
export interface EdgeGeom {
  d: string
  mx: number
  my: number
}

export interface NetModel {
  key: string
  kind: 'demo' | 'live'
  assets: Asset[]
  links: Link[]
  byId: Record<string, Asset>
  nodeIds: string[]
  criticalIds: string[]
  defaultSource: string
  /** The one link that can never be cut (ISP uplink). */
  lockedLink: string | null
  /** Links modelling trust relationships: cheapest to revoke. */
  trustLinks: ReadonlySet<string>
  /** Backbone links between network devices: most expensive to cut. */
  trunkLinks: ReadonlySet<string>
  geom: Record<string, EdgeGeom>
  viewBox: string
}

/** Horizontal Béziers; links between nodes in the same column bulge to the left. */
export function edgeGeom(a: Asset, b: Asset): EdgeGeom {
  if (Math.abs(a.x - b.x) < 5) {
    const bx = a.x - 110
    return { d: `M${a.x} ${a.y}C${bx} ${a.y} ${bx} ${b.y} ${b.x} ${b.y}`, mx: a.x - 82, my: (a.y + b.y) / 2 }
  }
  const mx = (a.x + b.x) / 2
  return { d: `M${a.x} ${a.y}C${mx} ${a.y} ${mx} ${b.y} ${b.x} ${b.y}`, mx, my: (a.y + b.y) / 2 }
}

export function viewBoxFor(assets: Asset[]): string {
  if (!assets.length) return '-90 -70 800 500'
  const xs = assets.map((a) => a.x)
  const ys = assets.map((a) => a.y)
  const minX = Math.min(...xs) - 90
  const maxX = Math.max(...xs) + 110
  const minY = Math.min(...ys) - 70
  const maxY = Math.max(...ys) + 90
  return `${minX} ${minY} ${Math.max(480, maxX - minX)} ${Math.max(360, maxY - minY)}`
}

export interface ModelInit {
  key: string
  kind: 'demo' | 'live'
  assets: Asset[]
  links: Link[]
  defaultSource: string
  lockedLink: string | null
  trustLinks: ReadonlySet<string>
  trunkLinks: ReadonlySet<string>
  viewBox?: string
}

export function buildModel(init: ModelInit): NetModel {
  const byId: Record<string, Asset> = Object.fromEntries(init.assets.map((a) => [a.id, a]))
  const links = init.links.filter((l) => byId[l.source] && byId[l.target])
  return {
    ...init,
    links,
    byId,
    nodeIds: init.assets.map((a) => a.id),
    criticalIds: init.assets.filter((a) => a.critical).map((a) => a.id),
    geom: Object.fromEntries(links.map((l) => [l.id, edgeGeom(byId[l.source], byId[l.target])])),
    viewBox: init.viewBox ?? viewBoxFor(init.assets),
  }
}
