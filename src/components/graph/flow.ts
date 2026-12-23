import type { Edge } from '@xyflow/react'
import type { Asset, Link } from '@/types'
import type { AssetFlowNode, AssetNodeData } from '@/components/graph/AssetNode'

export type EdgeKind = 'normal' | 'secure' | 'selected' | 'attack' | 'compromised' | 'dim'

const EDGE_STYLE: Record<EdgeKind, { stroke: string; width: number; opacity: number; flow: boolean }> = {
  normal: { stroke: '#3b7fa6', width: 1.3, opacity: 0.55, flow: false },
  secure: { stroke: '#00ff9d', width: 1.3, opacity: 0.55, flow: false },
  selected: { stroke: '#00f0ff', width: 2.2, opacity: 1, flow: true },
  attack: { stroke: '#ff0055', width: 2.2, opacity: 0.95, flow: true },
  compromised: { stroke: '#ffaa00', width: 2, opacity: 0.95, flow: true },
  dim: { stroke: '#3b7fa6', width: 1, opacity: 0.1, flow: false },
}

/** React Flow draws nodes ~196x64, so the compact layout coordinates are spread out for this view. */
export const RF_SCALE_X = 1.75
export const RF_SCALE_Y = 1.3
export const rfPosition = (a: Asset) => ({ x: Math.round(a.x * RF_SCALE_X), y: Math.round(a.y * RF_SCALE_Y) })

export interface FlowNet {
  assets: Asset[]
  links: Link[]
  byId: Record<string, Asset>
}

export function flowEdges(net: FlowNet, kindOf: (l: Link) => EdgeKind, labels = false): Edge[] {
  return net.links.map((l) => {
    const s = net.byId[l.source]
    const t = net.byId[l.target]
    const dx = (t.x - s.x) * RF_SCALE_X
    let sourceHandle = 's-right'
    let targetHandle = 't-left'
    if (Math.abs(dx) < 40) {
      sourceHandle = 's-left'
      targetHandle = 't-left'
    } else if (dx < 0) {
      sourceHandle = 's-left'
      targetHandle = 't-right'
    }
    const kind = kindOf(l)
    const st = EDGE_STYLE[kind]
    return {
      id: l.id,
      source: l.source,
      target: l.target,
      sourceHandle,
      targetHandle,
      type: 'smoothstep',
      pathOptions: { offset: 34, borderRadius: 14 },
      className: st.flow ? 'edge-flow' : undefined,
      style: { stroke: st.stroke, strokeWidth: st.width, opacity: st.opacity, filter: st.flow ? `drop-shadow(0 0 4px ${st.stroke})` : undefined },
      zIndex: kind === 'attack' || kind === 'selected' || kind === 'compromised' ? 10 : 0,
      label: labels && l.label && kind !== 'dim' ? l.label : undefined,
      labelStyle: { fill: '#8fb3c7', fontSize: 10 },
      labelBgStyle: { fill: '#030712', fillOpacity: 0.9 },
      labelBgPadding: [5, 2],
      labelBgBorderRadius: 2,
    } as Edge
  })
}

export function flowNodes(assets: Asset[], stateOf: (a: Asset) => Partial<AssetNodeData> & Pick<AssetNodeData, 'mode'>): AssetFlowNode[] {
  return assets.map((a) => ({
    id: a.id,
    type: 'asset' as const,
    position: rfPosition(a),
    data: { asset: a, ...stateOf(a) },
    draggable: false,
  }))
}

export const MINIMAP_COLOR = (n: { data?: unknown }) => {
  const d = n.data as AssetNodeData | undefined
  if (!d) return '#16304d'
  if (d.mode === 'selected') return '#00f0ff'
  if (d.mode === 'dim') return '#0f2036'
  if (d.mode === 'compromised' || d.mode === 'target') return '#ff0055'
  if (d.mode === 'path') return '#00f0ff'
  return '#2a5878'
}
