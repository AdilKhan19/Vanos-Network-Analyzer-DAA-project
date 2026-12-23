import { Handle, Position, type Node, type NodeProps } from '@xyflow/react'
import { memo } from 'react'
import type React from 'react'
import { Cable, Cloud, Database, Factory, Globe, Monitor, Router as RouterIcon, Server, Shield, type LucideIcon } from 'lucide-react'
import type { Asset, DeviceType } from '@/types'
import { SEVERITY_COLOR, SEVERITY_LABEL, cn, riskToSeverity } from '@/lib/utils'

export type NodeMode = 'default' | 'dim' | 'selected' | 'path' | 'source' | 'target' | 'compromised' | 'blast'

export interface AssetNodeData extends Record<string, unknown> {
  asset: Asset
  mode: NodeMode
  emphasis?: 'vulnerable' | 'critical' | null
  tag?: string
  riskOverride?: number
}

export type AssetFlowNode = Node<AssetNodeData, 'asset'>

const ICONS: Record<DeviceType, LucideIcon> = {
  external: Globe,
  firewall: Shield,
  router: RouterIcon,
  switch: Cable,
  workstation: Monitor,
  server: Server,
  database: Database,
  cloud: Cloud,
  critical: Factory,
}

const SIDES = [
  [Position.Left, 'left'],
  [Position.Right, 'right'],
] as const

const MODE_CLASS: Record<NodeMode, string> = {
  default: 'border-accent/25',
  dim: 'border-line opacity-25',
  selected: 'border-accent shadow-glow',
  path: 'border-accent/70 bg-accent/[0.08] shadow-[0_0_14px_-3px_rgba(0,240,255,0.5)]',
  source: 'border-sev-high/80 bg-sev-high/[0.08] shadow-[0_0_14px_-3px_rgba(255,170,0,0.6)]',
  target: 'border-sev-critical/90 bg-sev-critical/[0.1]',
  compromised: 'border-sev-critical/80 bg-sev-critical/[0.1]',
  blast: 'border-sev-high/60 bg-sev-high/[0.06]',
}

const RETICLE_MODES: NodeMode[] = ['selected', 'source', 'target', 'compromised']

function AssetNodeView({ data }: NodeProps<AssetFlowNode>) {
  const { asset, mode, emphasis, tag, riskOverride } = data
  const risk = Math.round(riskOverride ?? asset.risk)
  const sev = asset.type === 'external' ? 'medium' : riskToSeverity(risk)
  const color = SEVERITY_COLOR[sev]
  const Icon = ICONS[asset.type]
  const alert = mode !== 'dim' && (sev === 'critical' || mode === 'target' || mode === 'compromised' || emphasis === 'vulnerable')
  const reticleColor = mode === 'selected' ? 'rgb(var(--accent))' : mode === 'source' ? SEVERITY_COLOR.high : SEVERITY_COLOR.critical
  return (
    <div
      style={{ '--node-c': mode === 'target' || mode === 'compromised' ? SEVERITY_COLOR.critical : color } as React.CSSProperties}
      className={cn(
        'relative w-[196px] rounded-sm border bg-surface/95 px-3 pb-2.5 pt-2.5 backdrop-blur transition-all duration-200',
        alert && 'node-alert',
        MODE_CLASS[mode],
        emphasis === 'vulnerable' && 'ring-1 ring-sev-critical/60',
        emphasis === 'critical' && 'ring-1 ring-accent-2/70',
      )}
    >
      {SIDES.map(([pos, name]) => (
        <span key={name}>
          <Handle type="source" position={pos} id={`s-${name}`} />
          <Handle type="target" position={pos} id={`t-${name}`} />
        </span>
      ))}
      {RETICLE_MODES.includes(mode) && <span aria-hidden className="reticle" style={{ color: reticleColor }} />}
      {tag && (
        <span
          className="absolute -top-2.5 left-3 rounded-sm px-2 py-[1px] text-[9.5px] font-bold uppercase tracking-[0.1em] text-bg"
          style={{ background: mode === 'target' || mode === 'compromised' ? SEVERITY_COLOR.critical : mode === 'source' ? SEVERITY_COLOR.high : 'rgb(var(--accent))' }}
        >
          {tag}
        </span>
      )}
      <div className="flex items-center gap-2.5">
        <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-sm" style={{ background: `${color}1F`, color, boxShadow: `inset 0 0 0 1px ${color}55, 0 0 10px -2px ${color}88` }}>
          <Icon className="h-4 w-4" strokeWidth={1.7} />
        </span>
        <div className="min-w-0 flex-1">
          <p className="truncate text-[12.5px] font-medium leading-tight text-ink">{asset.hostname}</p>
          <p className="truncate font-mono text-[10.5px] leading-tight text-ink-3">{asset.ip}</p>
        </div>
        {asset.type !== 'external' && (
          <div className="text-right leading-none">
            <p className="tnum font-display text-[14px] font-bold" style={{ color, textShadow: `0 0 10px ${color}99` }}>{risk}</p>
            <p className="mt-0.5 text-[8.5px] uppercase tracking-[0.14em] text-ink-3">risk</p>
          </div>
        )}
      </div>
      <div className="mt-2 flex items-center gap-1.5 text-[10.5px] text-ink-2">
        <span className="h-1.5 w-1.5 rounded-full" style={{ background: color, boxShadow: `0 0 6px ${color}` }} />
        {asset.type === 'external' ? 'Untrusted network' : `${SEVERITY_LABEL[sev]} · ${asset.segment}`}
      </div>
      {asset.type !== 'external' && (
        <span className="absolute inset-x-3 bottom-0 h-[2px] bg-accent/10">
          <span className="block h-full" style={{ width: `${risk}%`, background: color, boxShadow: `0 0 6px ${color}` }} />
        </span>
      )}
    </div>
  )
}

export const AssetNode = memo(AssetNodeView)
export const nodeTypes = { asset: AssetNode }
