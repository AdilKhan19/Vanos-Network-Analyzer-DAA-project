import { Background, BackgroundVariant, Controls, MiniMap, ReactFlow } from '@xyflow/react'
import { AnimatePresence, motion } from 'framer-motion'
import { ChevronDown, Info } from 'lucide-react'
import { useMemo, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { nodeTypes, type NodeMode } from '@/components/graph/AssetNode'
import { MINIMAP_COLOR, flowEdges, flowNodes } from '@/components/graph/flow'
import { Segmented, Select } from '@/components/ui/Controls'
import { DemoTag, EmptyState, PageHeader, Panel, PanelHeader } from '@/components/ui/Panel'
import { useNet } from '@/context/NetContext'
import { compromiseChance, stepResistance } from '@/lib/graph'
import { SEVERITY_COLOR, cn, riskToSeverity } from '@/lib/utils'
import type { AttackPath, PathMode } from '@/types'

const MODES: { value: PathMode; label: string; blurb: string }[] = [
  { value: 'shortest', label: 'Shortest path', blurb: 'Fewest hops from entry to target' },
  { value: 'resistance', label: 'Least resistance', blurb: 'Lowest cumulative effort for an attacker' },
  { value: 'impact', label: 'Highest impact', blurb: 'Crosses the most valuable assets' },
]

const DIFFICULTY_COLOR = { Low: SEVERITY_COLOR.critical, Moderate: SEVERITY_COLOR.medium, High: SEVERITY_COLOR.secure } as const


function Stat({ label, value, color }: { label: string; value: string | number; color?: string }) {
  return (
    <div className="rounded-lg border border-line bg-bg-2 px-3 py-2.5">
      <p className="text-2xs text-ink-3">{label}</p>
      <p className="tnum mt-1 text-[20px] font-medium leading-none" style={{ color }}>{value}</p>
    </div>
  )
}

export default function AttackPaths() {
  const net = useNet()
  const { byId: ASSET_BY_ID, links: LINKS, assets: ASSETS } = net
  const routeLabel = (p: AttackPath) => p.nodes.map((id) => ASSET_BY_ID[id].hostname).join(' → ')
  const SOURCES = useMemo(() => [{ value: 'inet', label: 'Internet (external attacker)' }, ...net.hosts.map((h) => ({ value: h.id, label: `${h.hostname} (compromised foothold)` }))], [net.hosts])
  const defaultDest = net.destinations[0]?.id ?? net.hosts[0]?.id ?? ''
  const [params, setParams] = useSearchParams()
  const initialDest = params.get('dest')
  const [source, setSource] = useState('inet')
  const [dest, setDest] = useState(initialDest && ASSET_BY_ID[initialDest] && initialDest !== 'inet' ? initialDest : defaultDest)
  const [mode, setMode] = useState<PathMode>('resistance')
  const [explain, setExplain] = useState(false)

  const paths = useMemo(() => (source === dest ? null : net.graph.analysePaths(source, dest)), [source, dest, net.graph])
  const active = paths?.[mode] ?? null

  const destOptions = useMemo(() => {
    const list = ASSETS.filter((a) => a.id !== 'inet' && a.id !== source)
    return [...list.filter((a) => a.critical), ...list.filter((a) => !a.critical)].map((a) => ({
      value: a.id,
      label: `${a.hostname}${a.critical ? ' (critical)' : ''}`,
    }))
  }, [source])

  const trace = useMemo(
    () => (source === dest ? null : net.graph.dijkstraTrace(source, dest, mode === 'shortest' ? 'shortest' : 'resistance')),
    [source, dest, mode, net.graph],
  )
  const pathNodes = useMemo(() => new Set(active?.nodes ?? []), [active])
  const pathEdges = useMemo(() => new Set(active?.edges ?? []), [active])

  const nodes = useMemo(
    () =>
      flowNodes(net.assets, (a) => {
        if (!active || !pathNodes.has(a.id)) return { mode: 'dim' as NodeMode }
        const i = active.nodes.indexOf(a.id)
        if (i === 0) return { mode: 'source' as NodeMode, tag: 'Entry' }
        if (i === active.nodes.length - 1) return { mode: 'target' as NodeMode, tag: 'Target' }
        return { mode: 'compromised' as NodeMode, tag: `Hop ${i}` }
      }),
    [active, pathNodes, net.assets],
  )
  const edges = useMemo(() => flowEdges(net, (l) => (pathEdges.has(l.id) ? 'attack' : 'dim')), [pathEdges, net])

  const steps = useMemo(() => {
    if (!active) return []
    return active.nodes.slice(1).map((id, i) => {
      const link = LINKS.find((l) => l.id === active.edges[i])!
      const a = ASSET_BY_ID[id]
      return { id, asset: a, resistance: stepResistance(a, link), chance: compromiseChance(a, link), encrypted: link.encrypted, via: link.label }
    })
  }, [active, LINKS, ASSET_BY_ID])

  const changeDest = (v: string) => {
    setDest(v)
    if (params.has('dest')) {
      params.delete('dest')
      setParams(params, { replace: true })
    }
  }

  return (
    <>
      <PageHeader algo={['dijkstra','dfs']}
        title="Attack Path Intelligence"
        subtitle={`Model how an attacker could move from an entry point to ${net.destinationsInferred ? 'your most exposed hosts' : 'your critical hosts'}, and compare the routes.`}
        actions={<DemoTag>Modelled routes · no live attacks</DemoTag>}
      />

      <Panel className="mb-4">
        <div className="flex flex-wrap items-end gap-4 p-4">
          <label className="block">
            <span className="mb-1.5 block text-xs text-ink-2">Initial access point</span>
            <Select label="Initial access point" value={source} onChange={(v) => { setSource(v); if (v === dest) setDest(defaultDest) }} options={SOURCES} className="w-[280px]" />
          </label>
          <label className="block">
            <span className="mb-1.5 block text-xs text-ink-2">Destination</span>
            <Select label="Destination" value={dest} onChange={changeDest} options={destOptions} className="w-[240px]" />
          </label>
          <div className="ml-auto">
            <span className="mb-1.5 block text-xs text-ink-2">Analysis mode</span>
            <Segmented value={mode} onChange={setMode} layoutId="path-mode" options={MODES.map((m) => ({ value: m.value, label: m.label }))} />
          </div>
        </div>
      </Panel>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        <Panel className="relative h-[560px] overflow-hidden xl:col-span-8">
          {active ? (
            <ReactFlow
              key={`${source}-${dest}`}
              nodes={nodes}
              edges={edges}
              nodeTypes={nodeTypes}
              fitView
              fitViewOptions={{ padding: 0.1 }}
              minZoom={0.25}
              maxZoom={1.6}
              nodesDraggable={false}
              nodesConnectable={false}
              proOptions={{ hideAttribution: true }}
            >
              <Background variant={BackgroundVariant.Dots} gap={22} size={1.2} color="rgba(0,240,255,0.14)" />
              <Controls showInteractive={false} position="bottom-left" />
              <MiniMap pannable zoomable nodeColor={MINIMAP_COLOR} maskColor="rgba(3,7,18,0.78)" position="top-right" style={{ width: 160, height: 100 }} />
            </ReactFlow>
          ) : (
            <EmptyState title="No route found" hint="Pick a different entry point or destination. VANOS only models routes across known links." />
          )}
          <p className="pointer-events-none absolute left-4 top-4 rounded-full border border-line bg-bg/80 px-3 py-1.5 text-xs text-ink-2 backdrop-blur">
            {MODES.find((m) => m.value === mode)?.blurb}
          </p>
        </Panel>

        <Panel className="xl:col-span-4">
          <PanelHeader title="Selected path" subtitle={active ? `${ASSET_BY_ID[source].hostname} to ${ASSET_BY_ID[dest].hostname}` : 'No route available'} />
          {active ? (
            <div className="space-y-4 p-4">
              <div className="grid grid-cols-2 gap-2">
                <Stat label="Hops" value={active.hops} />
                <Stat label="Difficulty" value={active.difficulty} color={DIFFICULTY_COLOR[active.difficulty]} />
                <Stat label="Total path risk" value={`${active.risk}`} color={SEVERITY_COLOR[riskToSeverity(active.risk)]} />
                <Stat label="Business value at stake" value={active.value} />
              </div>
              <ol className="relative space-y-0">
                <li className="flex gap-3 pb-3">
                  <span className="relative z-10 mt-0.5 flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-sev-high/20 text-2xs text-sev-high ring-1 ring-sev-high/40">E</span>
                  <div>
                    <p className="text-[13px] text-ink">{ASSET_BY_ID[source].hostname}</p>
                    <p className="text-xs text-ink-3">Initial access</p>
                  </div>
                </li>
                {steps.map((s, i) => {
                  const last = i === steps.length - 1
                  return (
                    <li key={s.id} className="flex gap-3 pb-3">
                      <span
                        className={cn('relative z-10 mt-0.5 flex h-6 w-6 shrink-0 items-center justify-center rounded-full text-2xs ring-1', last ? 'bg-sev-critical/20 text-sev-critical ring-sev-critical/40' : 'bg-white/[0.06] text-ink-2 ring-white/10')}
                      >
                        {last ? 'T' : i + 1}
                      </span>
                      <div className="min-w-0 flex-1">
                        <p className="flex items-center justify-between gap-2 text-[13px] text-ink">
                          {s.asset.hostname}
                          <span className="tnum text-xs text-ink-3">{Math.round(s.chance * 100)}% chance</span>
                        </p>
                        <p className="text-xs text-ink-3">
                          {s.asset.segment} · resistance {s.resistance.toFixed(1)}
                          {s.via ? ` · ${s.via}` : ''}
                          {s.encrypted ? ' · encrypted link' : ''}
                        </p>
                      </div>
                    </li>
                  )
                })}
              </ol>
            </div>
          ) : (
            <EmptyState title="Nothing to analyse" hint="Choose an entry point that differs from the destination." />
          )}
        </Panel>
      </div>

      <Panel className="mt-4">
        <PanelHeader title="Path comparison" subtitle="Click a row to highlight it on the graph" />
        <div className="overflow-x-auto">
          <table className="w-full min-w-[820px] text-[13px]">
            <thead>
              <tr className="border-b border-line text-left text-xs text-ink-3">
                {['Mode', 'Route', 'Hops', 'Resistance', 'Difficulty', 'Path risk', 'Value'].map((h) => (
                  <th key={h} className="px-4 py-2.5 font-normal">{h}</th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-line">
              {MODES.map((m) => {
                const p = paths?.[m.value]
                if (!p) return null
                const same = MODES.find((o) => o.value !== m.value && paths?.[o.value]?.nodes.join() === p.nodes.join())
                return (
                  <tr
                    key={m.value}
                    tabIndex={0}
                    onClick={() => setMode(m.value)}
                    onKeyDown={(e) => e.key === 'Enter' && setMode(m.value)}
                    className={cn('data-row cursor-pointer transition hover:bg-white/[0.03] focus-visible:outline-none', mode === m.value && 'bg-accent/[0.07]')}
                  >
                    <td className="whitespace-nowrap px-4 py-3 text-ink">
                      {m.label}
                      {same && <span className="ml-2 text-2xs text-ink-3">same route as {same.label.toLowerCase()}</span>}
                    </td>
                    <td className="max-w-[360px] px-4 py-3 text-xs text-ink-2">{routeLabel(p)}</td>
                    <td className="tnum px-4 py-3 text-ink">{p.hops}</td>
                    <td className="tnum px-4 py-3 text-ink">{p.resistance}</td>
                    <td className="px-4 py-3" style={{ color: DIFFICULTY_COLOR[p.difficulty] }}>{p.difficulty}</td>
                    <td className="tnum px-4 py-3" style={{ color: SEVERITY_COLOR[riskToSeverity(p.risk)] }}>{p.risk}</td>
                    <td className="tnum px-4 py-3 text-ink">{p.value}</td>
                  </tr>
                )
              })}
            </tbody>
          </table>
          {!paths && <EmptyState title="No comparison available" hint="Select a destination different from the entry point." />}
        </div>
      </Panel>

      {trace?.found && (
        <Panel className="mt-4">
          <PanelHeader
            title={`Dijkstra execution trace · ${mode === 'shortest' ? 'fewest hops' : 'least resistance'}`}
            subtitle={`Settled ${trace.rows.length} of ${trace.totalNodes} assets with ${trace.relaxations} edge relaxations before reaching the target`}
            actions={<DemoTag>O((V + E) log V)</DemoTag>}
          />
          {mode === 'impact' && (
            <p className="border-b border-line px-4 py-2.5 text-xs text-ink-3">Highest impact uses bounded exhaustive search, not Dijkstra. This trace shows the least-resistance run for the same entry and destination.</p>
          )}
          <div className="overflow-x-auto">
            <table className="w-full min-w-[620px] text-[13px]">
              <thead>
                <tr className="border-b border-line text-left text-2xs uppercase tracking-[0.1em] text-ink-3">
                  {['Settled #', 'Asset', 'Least resistance so far', 'Hops', 'Reached via', 'On final path'].map((h) => <th key={h} className="px-4 py-2.5 font-normal">{h}</th>)}
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {trace.rows.map((r) => (
                  <tr key={r.id} className={cn(r.onPath && 'bg-sev-critical/[0.06]')}>
                    <td className="tnum px-4 py-2.5 text-ink-3">{r.order}</td>
                    <td className="px-4 py-2.5 text-ink">{ASSET_BY_ID[r.id].hostname}</td>
                    <td className="tnum px-4 py-2.5 text-ink">{(Math.round(r.resistance * 10) / 10).toFixed(1)}</td>
                    <td className="tnum px-4 py-2.5 text-ink-2">{r.hops}</td>
                    <td className="px-4 py-2.5 text-xs text-ink-2">{r.via ? ASSET_BY_ID[r.via].hostname : 'Entry point'}</td>
                    <td className="px-4 py-2.5 text-[10px] font-semibold uppercase tracking-[0.1em]" style={{ color: SEVERITY_COLOR.critical }}>{r.onPath ? 'Yes' : ''}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      )}

      <Panel className="mt-4">
        <button
          onClick={() => setExplain((e) => !e)}
          aria-expanded={explain}
          className="flex w-full items-center justify-between gap-3 px-4 py-3.5 text-left focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-accent/60"
        >
          <span className="flex items-center gap-2.5 text-[13px] font-semibold text-ink">
            <Info className="h-4 w-4 text-accent" strokeWidth={1.7} />
            How paths are scored
          </span>
          <ChevronDown className={cn('h-4 w-4 text-ink-3 transition-transform', explain && 'rotate-180')} />
        </button>
        <AnimatePresence initial={false}>
          {explain && (
            <motion.div initial={{ height: 0, opacity: 0 }} animate={{ height: 'auto', opacity: 1 }} exit={{ height: 0, opacity: 0 }} transition={{ duration: 0.22 }} className="overflow-hidden">
              <dl className="grid gap-x-8 gap-y-4 border-t border-line px-4 py-4 text-[13px] leading-relaxed text-ink-2 md:grid-cols-2">
                <div>
                  <dt className="font-medium text-ink">Resistance</dt>
                  <dd>Each hop costs 1 + 4 × hardening, plus 0.6 when the link is encrypted. Hardening is (100 − asset risk) / 100, so well-patched assets are harder to cross.</dd>
                </div>
                <div>
                  <dt className="font-medium text-ink">Compromise chance</dt>
                  <dd>Asset risk / 100 × 0.92, reduced to 82% on encrypted links, and clamped between 2% and 97%.</dd>
                </div>
                <div>
                  <dt className="font-medium text-ink">Total path risk</dt>
                  <dd>The geometric mean of the per-hop chances, weighted by the destination’s business impact (60% to 100%) with a 3% penalty per hop. Scale 0 to 100.</dd>
                </div>
                <div>
                  <dt className="font-medium text-ink">Difficulty</dt>
                  <dd>Average resistance per hop: under 2.2 is Low, under 3.2 is Moderate, otherwise High. A low difficulty is worse for the defender.</dd>
                </div>
                <div>
                  <dt className="font-medium text-ink">Modes</dt>
                  <dd>Shortest and least resistance are solved exactly with Dijkstra’s algorithm (shortest minimises hops first, then resistance). Highest impact maximises the summed business value of assets crossed, which is a longest-path style problem, so it uses bounded exhaustive search.</dd>
                </div>
                <div>
                  <dt className="font-medium text-ink">Limits</dt>
                  <dd>Routes follow the known link graph. The impact search is capped at 9 hops. Scores are modelled from your hosts' risk and are not evidence of a real intrusion. Routes follow the links you see on the Cyberspace page: on an inferred star they are short, so edit the links to match your real network.</dd>
                </div>
              </dl>
            </motion.div>
          )}
        </AnimatePresence>
      </Panel>
    </>
  )
}
