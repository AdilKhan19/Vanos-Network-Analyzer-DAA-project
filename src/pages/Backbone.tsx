import { Background, BackgroundVariant, Controls, ReactFlow } from '@xyflow/react'
import { ChevronLeft, ChevronRight, ChevronsRight, Download, GitMerge, Pause, Play, RotateCcw } from 'lucide-react'
import { useEffect, useMemo, useRef, useState } from 'react'
import { nodeTypes, type NodeMode } from '@/components/graph/AssetNode'
import { flowEdges, flowNodes } from '@/components/graph/flow'
import { DemoTag, PageHeader, Panel, PanelHeader } from '@/components/ui/Panel'
import { useNet } from '@/context/NetContext'
import { COST_MODEL, computeBackbone } from '@/lib/backbone'
import { useApp } from '@/context/AppContext'
import { SEVERITY_COLOR, cn, downloadBlob, toCsv } from '@/lib/utils'

function Stat({ label, value, sub, color }: { label: string; value: string; sub?: string; color?: string }) {
  return (
    <div className="panel p-4">
      <p className="label">{label}</p>
      <p className="tnum mt-2.5 font-display text-[24px] font-bold leading-none tracking-wide" style={{ color: color ?? '#e6faff', textShadow: '0 0 14px rgba(0,240,255,0.35)' }}>{value}</p>
      {sub && <p className="mt-2 text-[11.5px] text-ink-3">{sub}</p>}
    </div>
  )
}

export default function Backbone() {
  const { toast } = useApp()
  const net = useNet()
  const { assets: ASSETS, links: LINKS, byId: ASSET_BY_ID } = net
  const BACKBONE = useMemo(() => computeBackbone(net.assets, net.links, net.graph, net.destinations), [net])
  const STEPS = BACKBONE.steps
  const LABELLED = useMemo(() => net.links.map((l) => ({ ...l, label: `${BACKBONE.edges.find((e) => e.id === l.id)?.w ?? ''} u` })), [net.links, BACKBONE])
  const host = (id: string) => ASSET_BY_ID[id].hostname
  const [step, setStep] = useState(0)
  const [playing, setPlaying] = useState(false)
  const list = useRef<HTMLDivElement>(null)
  const done = step >= STEPS.length

  useEffect(() => {
    if (!playing) return
    if (done) { setPlaying(false); return }
    const t = setTimeout(() => setStep((s) => s + 1), 650)
    return () => clearTimeout(t)
  }, [playing, step, done])

  // keep the current row centred inside the list (scrolls the list only, never the page)
  useEffect(() => {
    const box = list.current
    const row = box?.querySelector<HTMLElement>(`[data-row="${step}"]`)
    if (box && row) box.scrollTo({ top: row.offsetTop - box.clientHeight / 2 + row.clientHeight / 2, behavior: 'smooth' })
  }, [step])

  const shown = useMemo(() => STEPS.slice(0, step), [step])
  const current = step > 0 ? STEPS[step - 1] : null
  const accepted = useMemo(() => new Set(shown.filter((s) => s.accepted).map((s) => s.edge.id)), [shown])
  const rejected = useMemo(() => new Set(shown.filter((s) => !s.accepted).map((s) => s.edge.id)), [shown])
  const joined = useMemo(() => new Set(shown.filter((s) => s.accepted).flatMap((s) => [s.edge.u, s.edge.v])), [shown])
  const runningCost = current ? current.runningCost : 0
  const components = current ? current.components : ASSETS.length

  const nodes = useMemo(
    () => flowNodes(net.assets, (a) => ({ mode: (joined.has(a.id) ? 'path' : 'default') as NodeMode, emphasis: a.critical ? 'critical' : null })),
    [joined, net.assets],
  )
  const edges = useMemo(
    () =>
      flowEdges({ ...net, links: LABELLED }, (l) => {
        if (accepted.has(l.id)) return 'selected'
        if (current && !current.accepted && current.edge.id === l.id) return 'attack'
        if (rejected.has(l.id)) return 'dim'
        return 'normal'
      }, true),
    [accepted, rejected, current, net, LABELLED],
  )

  const exportCsv = () => {
    const rows = STEPS.map((s) => ({
      order: s.order,
      link: s.edge.id,
      from: host(s.edge.u),
      to: host(s.edge.v),
      cost_effort_units: s.edge.w,
      decision: s.accepted ? 'backbone' : 'rejected (cycle)',
      encrypted: LINKS.find((l) => l.id === s.edge.id)?.encrypted ?? false,
    }))
    downloadBlob('vanos-backbone-kruskal.csv', toCsv(rows), 'text/csv')
    toast('Backbone plan exported as CSV', 'success')
  }

  const btn = 'btn h-8 w-8 px-0'
  return (
    <>
      <PageHeader algo={['kruskal']}
        title="Backbone Optimizer"
        subtitle="Kruskal's minimum spanning tree finds the cheapest set of links that keeps every asset connected, so patching and monitoring effort goes into one core backbone."
        actions={
          <>
            <DemoTag>{`Live · ${net.netLabel} · modelled effort`}</DemoTag>
            <button className="btn" onClick={exportCsv}>
              <Download className="h-3.5 w-3.5" strokeWidth={1.8} />
              Export plan
            </button>
          </>
        }
      />

      <div className="grid grid-cols-2 gap-4 xl:grid-cols-4">
        <Stat label="Backbone links" value={`${BACKBONE.tree.length} / ${BACKBONE.edges.length}`} sub={BACKBONE.components === 1 ? `spans all ${BACKBONE.nodes} nodes` : `${BACKBONE.components} separate parts (some devices are not linked)`} />
        <Stat label="Backbone cost" value={`${BACKBONE.cost} u`} sub="patch + monitor, minimum possible" color="#00f0ff" />
        <Stat label="Cost to cover every link" value={`${BACKBONE.fullCost} u`} sub="no optimisation" />
        <Stat label="Saving" value={`${Math.round(BACKBONE.saving * 100)}%`} sub={`${BACKBONE.edges.length - BACKBONE.tree.length} redundant links left on baseline controls`} color={SEVERITY_COLOR.secure} />
      </div>

      <div className="mt-4 grid grid-cols-1 gap-4 xl:grid-cols-12">
        <Panel className="relative h-[620px] overflow-hidden xl:col-span-8">
          <ReactFlow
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
          </ReactFlow>
          <div className="pointer-events-none absolute left-4 top-4 rounded-sm border border-accent/30 bg-bg/80 px-3 py-2 text-xs text-ink-2 backdrop-blur">
            <p className="mb-1.5 label">Kruskal state</p>
            <ul className="space-y-1">
              {[
                ['#3b7fa6', 'Not examined yet'],
                ['#00f0ff', 'Accepted: joins two components'],
                ['#ff0055', 'Rejected: would close a cycle'],
              ].map(([c, l]) => (
                <li key={l} className="flex items-center gap-2">
                  <span className="h-0.5 w-5" style={{ background: c, boxShadow: `0 0 6px ${c}` }} />
                  {l}
                </li>
              ))}
            </ul>
          </div>
        </Panel>

        <Panel className="flex h-[620px] flex-col xl:col-span-4">
          <PanelHeader title="Kruskal's execution" subtitle={`${step} of ${STEPS.length} edges examined`} />
          <div className="border-b border-line p-4">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-1.5">
                <button className={btn} aria-label="Reset" onClick={() => { setPlaying(false); setStep(0) }}><RotateCcw className="h-3.5 w-3.5" /></button>
                <button className={btn} aria-label="Previous edge" disabled={step === 0} onClick={() => { setPlaying(false); setStep((s) => Math.max(0, s - 1)) }}><ChevronLeft className="h-4 w-4" /></button>
                <button className="btn-primary h-8 w-8 px-0" aria-label={playing ? 'Pause' : 'Play'} onClick={() => { if (done) setStep(0); setPlaying((p) => !p) }}>
                  {playing ? <Pause className="h-3.5 w-3.5" /> : <Play className="h-3.5 w-3.5" />}
                </button>
                <button className={btn} aria-label="Next edge" disabled={done} onClick={() => { setPlaying(false); setStep((s) => Math.min(STEPS.length, s + 1)) }}><ChevronRight className="h-4 w-4" /></button>
                <button className={btn} aria-label="Run to the end" disabled={done} onClick={() => { setPlaying(false); setStep(STEPS.length) }}><ChevronsRight className="h-4 w-4" /></button>
              </div>
              <div className="text-right leading-tight">
                <p className="tnum font-display text-[15px] font-bold text-accent">{Math.round(runningCost * 10) / 10} u</p>
                <p className="text-2xs uppercase tracking-[0.12em] text-ink-3">{components} component{components === 1 ? '' : 's'}</p>
              </div>
            </div>
            <p className="mt-3 min-h-[34px] text-[12px] leading-snug text-ink-2">
              {current ? (
                <>
                  <span className="text-ink">{host(current.edge.u)} – {host(current.edge.v)}</span> costs {current.edge.w} u.{' '}
                  {current.accepted ? 'The ends were in different components, so the link joins the backbone.' : 'Both ends are already connected, so adding it would form a cycle. Rejected.'}
                </>
              ) : (
                'Edges are sorted by cost, cheapest first. Press play or step through to watch the backbone grow.'
              )}
            </p>
          </div>
          <div ref={list} className="relative min-h-0 flex-1 overflow-y-auto">
            <table className="w-full text-[12px]">
              <thead className="sticky top-0 z-10 bg-bg-2 text-left text-2xs uppercase tracking-[0.1em] text-ink-3">
                <tr>
                  <th className="px-3 py-2 font-normal">#</th>
                  <th className="py-2 font-normal">Link</th>
                  <th className="px-2 py-2 text-right font-normal">Cost</th>
                  <th className="px-3 py-2 text-right font-normal">Decision</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {STEPS.map((s) => {
                  const seen = s.order <= step
                  return (
                    <tr
                      key={s.edge.id}
                      data-row={s.order}
                      onClick={() => { setPlaying(false); setStep(s.order) }}
                      className={cn('cursor-pointer transition', !seen && 'opacity-40', s.order === step && 'bg-accent/10')}
                    >
                      <td className="tnum px-3 py-2 text-ink-3">{s.order}</td>
                      <td className="max-w-[170px] truncate py-2 text-ink" title={`${host(s.edge.u)} – ${host(s.edge.v)}`}>{host(s.edge.u)} – {host(s.edge.v)}</td>
                      <td className="tnum px-2 py-2 text-right text-ink-2">{s.edge.w} u</td>
                      <td className="px-3 py-2 text-right text-[10px] font-semibold uppercase tracking-[0.1em]">
                        {seen ? (s.accepted ? <span style={{ color: SEVERITY_COLOR.secure }}>Backbone</span> : <span style={{ color: SEVERITY_COLOR.critical }}>Cycle</span>) : <span className="text-ink-3">–</span>}
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        </Panel>
      </div>

      <div className="mt-4 grid grid-cols-1 gap-4 lg:grid-cols-12">
        <Panel className="lg:col-span-7">
          <PanelHeader title="Backbone coverage of critical routes" subtitle="How much of the easiest attack route to each critical asset runs over the backbone" />
          <div className="overflow-x-auto">
            <table className="w-full min-w-[560px] text-[13px]">
              <thead>
                <tr className="border-b border-line text-left text-2xs uppercase tracking-[0.1em] text-ink-3">
                  {['Critical asset', 'Route hops', 'On backbone', 'Links outside backbone'].map((h) => <th key={h} className="px-4 py-2.5 font-normal">{h}</th>)}
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {BACKBONE.coverage.map((c) => (
                  <tr key={c.destId}>
                    <td className="px-4 py-3 text-ink">{host(c.destId)}</td>
                    <td className="tnum px-4 py-3 text-ink-2">{c.hops}</td>
                    <td className="tnum px-4 py-3" style={{ color: c.uncovered.length ? SEVERITY_COLOR.high : SEVERITY_COLOR.secure }}>{c.covered} / {c.hops}</td>
                    <td className="px-4 py-3 text-xs text-ink-2">
                      {c.uncovered.length ? c.uncovered.map((id) => { const l = LINKS.find((x) => x.id === id)!; return `${host(l.source)} – ${host(l.target)}` }).join(', ') : 'None'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="border-t border-line px-4 py-3 text-xs leading-relaxed text-ink-3">
            An MST minimises cost, not attacker coverage, so some routes leave the backbone. Those links need targeted controls (segmentation, extra monitoring) on top of the backbone.
          </p>
        </Panel>

        <Panel className="lg:col-span-5">
          <PanelHeader title="How it works" subtitle="Greedy algorithm with a union-find cycle check" />
          <dl className="space-y-4 p-4 text-[13px] leading-relaxed text-ink-2">
            <div>
              <dt className="flex items-center gap-2 font-medium text-ink"><GitMerge className="h-3.5 w-3.5 text-accent" /> Link cost</dt>
              <dd className="mt-1">{COST_MODEL.base} u baseline, +{COST_MODEL.unencrypted} u if the link is unencrypted (all inferred links are, since a scan cannot see encryption), +{COST_MODEL.perVuln} u for every open finding on its two endpoints. u = effort unit (model constant, not money).</dd>
            </div>
            <div>
              <dt className="font-medium text-ink">Algorithm</dt>
              <dd className="mt-1">Sort the {BACKBONE.edges.length} links by cost. Take each one if its endpoints are in different components (union-find), otherwise skip it. Stop after V − 1 = {BACKBONE.nodes - 1} links.</dd>
            </div>
            <div>
              <dt className="font-medium text-ink">Complexity</dt>
              <dd className="mt-1">O(E log E) for the sort plus about O(E · α(V)) for union-find with path compression and union by rank. For this network, E = {BACKBONE.edges.length} and V = {BACKBONE.nodes}.</dd>
            </div>
            <div>
              <dt className="font-medium text-ink">Why it is optimal</dt>
              <dd className="mt-1">By the cut property, the cheapest edge crossing any cut of the graph belongs to some minimum spanning tree, so each greedy choice is safe.</dd>
            </div>
          </dl>
        </Panel>
      </div>
    </>
  )
}
