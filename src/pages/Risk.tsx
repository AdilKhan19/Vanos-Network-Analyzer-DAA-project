import { useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import { Area, AreaChart, Bar, BarChart, CartesianGrid, Cell, ResponsiveContainer, Scatter, ScatterChart, Tooltip, XAxis, YAxis, ZAxis } from 'recharts'
import { CHART, ChartTooltip, MiniBar, RadialGauge, axisProps } from '@/components/ui/Charts'
import { Select } from '@/components/ui/Controls'
import { DemoTag, PageHeader, Panel, PanelHeader } from '@/components/ui/Panel'
import { useApp } from '@/context/AppContext'
import { useNet, useTrend } from '@/context/NetContext'
import { HEATMAP_COLUMNS, categoryRisk, heatmap, segmentRisk, surfaceExposure } from '@/lib/analytics'
import { rankAssets } from '@/lib/risk'
import { SEVERITY_COLOR, SEVERITY_LABEL, cn, riskToSeverity } from '@/lib/utils'
import type { Severity } from '@/types'

type Tier = Exclude<Severity, 'secure'>
const TIERS: Tier[] = ['critical', 'high', 'medium', 'low']

const TEAL: [number, number, number] = [47, 212, 160]
const AMBER: [number, number, number] = [232, 185, 62]
const RED: [number, number, number] = [229, 83, 75]
const mix = (a: number[], b: number[], t: number) => a.map((v, i) => Math.round(v + (b[i] - v) * t))
const heat = (v: number) => {
  const t = v / 100
  const c = t < 0.5 ? mix(TEAL, AMBER, t / 0.5) : mix(AMBER, RED, (t - 0.5) / 0.5)
  return `rgba(${c.join(',')},${0.16 + 0.6 * t})`
}

interface ScatterDatum {
  id: string
  hostname: string
  segment: string
  x: number
  y: number
  z: number
  sev: Severity
}

/** Category tick that wraps onto two lines so long names never collide. */
function WrapTick({ x = 0, y = 0, payload }: { x?: number; y?: number; payload?: { value: string } }) {
  const words = (payload?.value ?? '').split(' ')
  const mid = Math.ceil(words.length / 2)
  const lines = words.length > 1 ? [words.slice(0, mid).join(' '), words.slice(mid).join(' ')] : words
  return (
    <text x={x} y={y} textAnchor="middle" fill={CHART.text} fontSize={10.5}>
      {lines.map((line, i) => (
        <tspan key={line} x={x} dy={i === 0 ? 14 : 12}>{line}</tspan>
      ))}
    </text>
  )
}

function ScatterTip({ active, payload }: { active?: boolean; payload?: { payload: ScatterDatum }[] }) {
  if (!active || !payload?.length) return null
  const d = payload[0].payload
  return (
    <div className="rounded-md border border-line bg-bg-2 px-3 py-2 text-xs shadow-xl">
      <p className="font-medium text-ink">{d.hostname}</p>
      <p className="mt-1 text-ink-3">{d.segment}</p>
      <p className="tnum mt-1 text-ink-2">Risk {d.y} · Impact {d.x} · {d.z} findings</p>
    </div>
  )
}

export default function Risk() {
  const { settings, accentHex } = useApp()
  const [segment, setSegment] = useState('all')
  const [tiers, setTiers] = useState<Set<Tier>>(new Set(TIERS))
  const [cell, setCell] = useState<{ row: string; col: string; value: number } | null>(null)

  const net = useNet()
  const trend = useTrend()
  const SEGMENT_RISK = useMemo(() => segmentRisk(net.hosts), [net.hosts])
  const CATEGORY_RISK = useMemo(() => categoryRisk(net.hosts), [net.hosts])
  const HEATMAP = useMemo(() => heatmap(net.hosts, net.vulns), [net.hosts, net.vulns])
  const SURFACE_EXPOSURE = useMemo(() => surfaceExposure(net), [net])
  const index = useMemo(() => net.graph.riskIndex(), [net])
  const sev = riskToSeverity(index)
  const windowed = trend
  const change = windowed.length >= 2 ? Math.round((windowed[windowed.length - 1].exposure - windowed[0].exposure) * 10) / 10 : null

  const ranking = useMemo(
    () =>
      rankAssets(net, { exploit: settings.weightExploit, exposure: settings.weightExposure, impact: settings.weightImpact })
        .filter((r) => segment === 'all' || r.asset.segment === segment)
        .slice(0, 8),
    [net, settings.weightExploit, settings.weightExposure, settings.weightImpact, segment],
  )

  const scatter = useMemo<ScatterDatum[]>(
    () =>
      net.hosts.filter((a) => (segment === 'all' || a.segment === segment)).map((a) => ({
        id: a.id,
        hostname: a.hostname,
        segment: a.segment,
        x: a.impact,
        y: a.risk,
        z: Math.max(1, a.vulns),
        sev: riskToSeverity(a.risk),
      })),
    [net.hosts, segment],
  )

  const toggleTier = (t: Tier) =>
    setTiers((prev) => {
      const next = new Set(prev)
      if (next.has(t)) {
        if (next.size > 1) next.delete(t)
      } else next.add(t)
      return next
    })

  const segmentOptions = [{ value: 'all', label: 'All segments' }, ...SEGMENT_RISK.map((s) => ({ value: s.segment, label: s.segment }))]
  const pickSegment = (d: unknown) => {
    const name = (d as { segment?: string }).segment
    if (name) setSegment((cur) => (cur === name ? 'all' : name))
  }

  return (
    <>
      <PageHeader
        title="Risk Analytics"
        subtitle="Where risk concentrates across your hosts, how it changes from scan to scan, and which hosts drive the most exposure."
        actions={
          <>
            <DemoTag>{`Live · ${net.netLabel}`}</DemoTag>
            <Select label="Asset filter" value={segment} onChange={setSegment} options={segmentOptions} className="w-[190px] rounded-full" />
          </>
        }
      />

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        <Panel className="lg:col-span-4">
          <PanelHeader title="Overall risk index" subtitle="Impact-weighted mean of asset risk" />
          <div className="flex flex-col items-center gap-4 p-5">
            <RadialGauge value={index} color={SEVERITY_COLOR[sev]} label={SEVERITY_LABEL[sev]} sublabel="Risk index" size={210} />
            <p className="text-center text-[13px] text-ink-2">
              {change === null ? 'The trend appears after a second scan or CVE analysis.' : <>{change <= 0 ? 'Down' : 'Up'} <span className={cn('tnum font-medium', change <= 0 ? 'text-sev-secure' : 'text-sev-critical')}>{Math.abs(change)} pts</span> since {windowed[0].label}.</>}
            </p>
          </div>
        </Panel>

        <Panel className="lg:col-span-8">
          <PanelHeader
            title="Vulnerability trends"
            subtitle="Open findings by severity at each recorded scan / analysis"
            actions={
              <div className="flex flex-wrap gap-1.5" role="group" aria-label="Severity series">
                {TIERS.map((t) => (
                  <button key={t} onClick={() => toggleTier(t)} aria-pressed={tiers.has(t)} className={cn('chip h-7 px-2.5', !tiers.has(t) && 'opacity-40')}>
                    <span className="h-2 w-2 rounded-sm" style={{ background: SEVERITY_COLOR[t] }} />
                    {SEVERITY_LABEL[t]}
                  </button>
                ))}
              </div>
            }
          />
          {windowed.length < 2 ? (
            <p className="px-4 py-16 text-center text-[13px] text-ink-3">One data point so far. Every new scan or CVE analysis adds a point, so the trend builds up as you keep using VANOS. It is stored in this browser.</p>
          ) : (
          <div className="h-[280px] px-2 pb-3 pt-4">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={windowed} margin={{ top: 8, right: 16, bottom: 0, left: 0 }}>
                <CartesianGrid vertical={false} stroke={CHART.grid} />
                <XAxis dataKey="label" {...axisProps} />
                <YAxis {...axisProps} width={40} />
                <Tooltip content={<ChartTooltip />} cursor={{ stroke: 'rgba(0,240,255,0.5)' }} />
                {TIERS.filter((t) => tiers.has(t)).map((t) => (
                  <Area key={t} type="monotone" stackId="1" dataKey={t} name={SEVERITY_LABEL[t]} stroke={SEVERITY_COLOR[t]} fill={SEVERITY_COLOR[t]} fillOpacity={0.28} strokeWidth={1.5} animationDuration={800} />
                ))}
              </AreaChart>
            </ResponsiveContainer>
          </div>
          )}
        </Panel>

        <Panel className="lg:col-span-6">
          <PanelHeader title="Risk by network segment" subtitle="Click a bar to filter the page" />
          <div className="h-[300px] px-2 pb-3 pt-3">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={SEGMENT_RISK} layout="vertical" margin={{ top: 4, right: 24, bottom: 0, left: 8 }}>
                <CartesianGrid horizontal={false} stroke={CHART.grid} />
                <XAxis type="number" domain={[0, 100]} {...axisProps} />
                <YAxis type="category" dataKey="segment" width={118} {...axisProps} />
                <Tooltip content={<ChartTooltip formatter={(v) => `${v} / 100`} />} cursor={{ fill: 'rgba(255,255,255,0.04)' }} />
                <Bar dataKey="risk" name="Risk" radius={[0, 6, 6, 0]} barSize={16} onClick={pickSegment} cursor="pointer" animationDuration={800}>
                  {SEGMENT_RISK.map((s) => (
                    <Cell key={s.segment} fill={SEVERITY_COLOR[riskToSeverity(s.risk)]} opacity={segment === 'all' || segment === s.segment ? 1 : 0.3} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </Panel>

        <Panel className="lg:col-span-6">
          <PanelHeader title="Risk by asset category" subtitle="Average asset risk, 0 to 100" />
          <div className="h-[300px] px-2 pb-3 pt-4">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={CATEGORY_RISK} margin={{ top: 8, right: 16, bottom: 0, left: 0 }}>
                <CartesianGrid vertical={false} stroke={CHART.grid} />
                <XAxis dataKey="category" {...axisProps} interval={0} height={44} tick={<WrapTick />} />
                <YAxis domain={[0, 100]} {...axisProps} width={32} />
                <Tooltip content={<ChartTooltip formatter={(v) => `${v} / 100`} />} cursor={{ fill: 'rgba(255,255,255,0.04)' }} />
                <Bar dataKey="risk" name="Risk" radius={[6, 6, 0, 0]} barSize={30} fill={accentHex} animationDuration={800}>
                  {CATEGORY_RISK.map((c) => (
                    <Cell key={c.category} fill={SEVERITY_COLOR[riskToSeverity(c.risk)]} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </Panel>

        <Panel className="lg:col-span-7">
          <PanelHeader
            title="Critical asset ranking"
            subtitle={`Weighted by exploit ${settings.weightExploit}, exposure ${settings.weightExposure}, impact ${settings.weightImpact}`}
            actions={<Link to="/settings?tab=scoring" className="text-xs text-accent hover:underline">Adjust weights</Link>}
          />
          <div className="overflow-x-auto">
            <table className="w-full min-w-[560px] text-[13px]">
              <thead>
                <tr className="border-b border-line text-left text-xs text-ink-3">
                  <th className="w-10 px-4 py-2.5 font-normal">#</th>
                  <th className="px-2 py-2.5 font-normal">Asset</th>
                  <th className="px-2 py-2.5 font-normal">Exploit</th>
                  <th className="px-2 py-2.5 font-normal">Exposure</th>
                  <th className="px-2 py-2.5 font-normal">Impact</th>
                  <th className="px-4 py-2.5 text-right font-normal">Score</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {ranking.map((r, i) => (
                  <tr key={r.asset.id} className="data-row transition hover:bg-white/[0.03]">
                    <td className="tnum px-4 py-2.5 text-ink-3">{i + 1}</td>
                    <td className="px-2 py-2.5">
                      <Link to={`/topology?node=${r.asset.id}`} className="block text-ink hover:underline">{r.asset.hostname}</Link>
                      <span className="text-xs text-ink-3">{r.asset.segment}</span>
                    </td>
                    {[r.score.exploit, r.score.exposure, r.score.impact].map((v, k) => (
                      <td key={k} className="w-[84px] px-2 py-2.5"><MiniBar value={v} color="#3b7fa6" /></td>
                    ))}
                    <td className="tnum px-4 py-2.5 text-right font-medium" style={{ color: SEVERITY_COLOR[riskToSeverity(r.score.total)] }}>{r.score.total}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>

        <Panel className="lg:col-span-5">
          <PanelHeader title="Attack surface exposure" subtitle={`Share of the ${net.hosts.length} hosts affected`} />
          <ul className="space-y-4 p-4">
            {SURFACE_EXPOSURE.map((s) => (
              <li key={s.name}>
                <div className="mb-1.5 flex items-baseline justify-between text-[13px]">
                  <span className="text-ink">{s.name}</span>
                  <span className="tnum text-ink-2">{s.count} <span className="text-ink-3">· {s.share}%</span></span>
                </div>
                <MiniBar value={s.share} color={accentHex} />
              </li>
            ))}
          </ul>
        </Panel>

        <Panel className="lg:col-span-7">
          <PanelHeader title="Risk concentration heatmap" subtitle="Intensity by network segment and vulnerability class" actions={<DemoTag>Highest CVSS per cell</DemoTag>} />
          <div className="overflow-x-auto p-4">
            <div className="grid min-w-[540px] gap-1" style={{ gridTemplateColumns: `120px repeat(${HEATMAP_COLUMNS.length}, minmax(0, 1fr))` }}>
              <span />
              {HEATMAP_COLUMNS.map((c) => (
                <span key={c} className="pb-1 text-center text-2xs text-ink-3">{c}</span>
              ))}
              {HEATMAP.map((row) => (
                <div key={row.segment} className="contents">
                  <span className={cn('flex items-center text-xs', segment === 'all' || segment === row.segment ? 'text-ink-2' : 'text-ink-3/60')}>{row.segment}</span>
                  {row.values.map((v, i) => {
                    const selected = cell?.row === row.segment && cell.col === HEATMAP_COLUMNS[i]
                    return (
                      <button
                        key={i}
                        onClick={() => setCell({ row: row.segment, col: HEATMAP_COLUMNS[i], value: v })}
                        aria-label={`${row.segment}, ${HEATMAP_COLUMNS[i]}: ${v}`}
                        className={cn('tnum h-10 rounded-md text-xs text-ink transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent', selected && 'ring-2 ring-white', segment !== 'all' && segment !== row.segment && 'opacity-30')}
                        style={{ background: heat(v) }}
                      >
                        {v}
                      </button>
                    )
                  })}
                </div>
              ))}
            </div>
            <p className="mt-3 min-h-[20px] text-xs text-ink-2">
              {cell ? `${cell.row} × ${cell.col}: highest CVSS ×10 = ${cell.value} (${SEVERITY_LABEL[riskToSeverity(cell.value)].toLowerCase()}).` : 'Select a cell to read its value.'}
            </p>
          </div>
        </Panel>

        <Panel className="lg:col-span-5">
          <PanelHeader title="High-impact network nodes" subtitle="Business impact against risk. Bubble size is findings." />
          <div className="h-[300px] px-2 pb-3 pt-4">
            <ResponsiveContainer width="100%" height="100%">
              <ScatterChart margin={{ top: 8, right: 20, bottom: 12, left: 0 }}>
                <CartesianGrid stroke={CHART.grid} />
                <XAxis type="number" dataKey="x" name="Impact" domain={[0, 11]} {...axisProps} label={{ value: 'Business impact', position: 'insideBottom', offset: -6, fill: CHART.text, fontSize: 11 }} />
                <YAxis type="number" dataKey="y" name="Risk" domain={[0, 100]} {...axisProps} width={34} />
                <ZAxis type="number" dataKey="z" range={[60, 320]} />
                <Tooltip content={<ScatterTip />} cursor={{ strokeDasharray: '3 3', stroke: 'rgba(0,240,255,0.5)' }} />
                <Scatter data={scatter} animationDuration={800}>
                  {scatter.map((d) => (
                    <Cell key={d.id} fill={SEVERITY_COLOR[d.sev]} fillOpacity={0.7} stroke={SEVERITY_COLOR[d.sev]} />
                  ))}
                </Scatter>
              </ScatterChart>
            </ResponsiveContainer>
          </div>
        </Panel>
      </div>
    </>
  )
}
