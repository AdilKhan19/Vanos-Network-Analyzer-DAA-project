import { Background, BackgroundVariant, Controls, MiniMap, ReactFlow, type NodeMouseHandler } from '@xyflow/react'
import { motion } from 'framer-motion'
import { FlaskConical, Play, RotateCcw, ShieldPlus } from 'lucide-react'
import { useEffect, useMemo, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { nodeTypes, type NodeMode } from '@/components/graph/AssetNode'
import { MINIMAP_COLOR, flowEdges, flowNodes } from '@/components/graph/flow'
import { MiniBar } from '@/components/ui/Charts'
import { Checkbox, Select } from '@/components/ui/Controls'
import { EmptyState, PageHeader, Panel, PanelHeader } from '@/components/ui/Panel'
import { useApp } from '@/context/AppContext'
import { useNet } from '@/context/NetContext'
import type { PropagationResult } from '@/lib/graph'
import { SEVERITY_COLOR, cn, riskToSeverity } from '@/lib/utils'

export default function Simulation() {
  const { settings, toast } = useApp()
  const net = useNet()
  const { byId: ASSET_BY_ID, hosts: TARGETS } = net
  const { simulateCompromise, hardenedBaselineRisk, riskIndex } = net.graph
  const REMEDIATION_CANDIDATES = useMemo(() => [...TARGETS].sort((a, b) => b.risk - a.risk).slice(0, 8), [TARGETS])
  const [params] = useSearchParams()
  const paramAsset = params.get('asset')
  const [origin, setOrigin] = useState(paramAsset && ASSET_BY_ID[paramAsset] && paramAsset !== 'inet' ? paramAsset : ([...TARGETS].filter((a) => a.id !== net.gateway).sort((a, b) => b.risk - a.risk)[0] ?? TARGETS[0]).id)
  const [hardened, setHardened] = useState<Set<string>>(new Set())
  const [run, setRun] = useState<PropagationResult | null>(null)
  const [wave, setWave] = useState(0)

  const maxWave = run ? Math.max(...run.reached.map((n) => n.wave)) : 0

  useEffect(() => {
    if (!run) return
    if (settings.reducedMotion || maxWave === 0) {
      setWave(maxWave)
      return
    }
    setWave(0)
    let w = 0
    const t = setInterval(() => {
      w += 1
      setWave(w)
      if (w >= maxWave) clearInterval(t)
    }, 650)
    return () => clearInterval(t)
  }, [run, maxWave, settings.reducedMotion])

  const start = (h: Set<string> = hardened) => setRun(simulateCompromise(origin, h))
  const reset = () => {
    setRun(null)
    setWave(0)
    setHardened(new Set())
    toast('Scenario reset', 'info')
  }
  const toggleHarden = (id: string) => {
    const next = new Set(hardened)
    if (next.has(id)) next.delete(id)
    else next.add(id)
    setHardened(next)
    if (run) setRun(simulateCompromise(origin, next))
  }
  const selectOrigin = (id: string) => {
    setOrigin(id)
    setRun(null)
    setWave(0)
  }

  const visible = useMemo(() => new Map((run?.reached ?? []).filter((n) => n.wave <= wave).map((n) => [n.id, n])), [run, wave])
  const visibleEdges = useMemo(() => new Set(run?.edges ?? []), [run])

  const nodes = useMemo(
    () =>
      flowNodes(net.assets, (a) => {
        const emphasis = hardened.has(a.id) ? ('critical' as const) : null
        if (a.id === origin) return { mode: 'source' as NodeMode, tag: run ? 'Origin (simulated)' : 'Origin', emphasis }
        const hit = visible.get(a.id)
        if (hit) return { mode: 'compromised' as NodeMode, tag: `${Math.round(hit.probability * 100)}%`, emphasis }
        if (run) return { mode: hardened.has(a.id) ? ('path' as NodeMode) : ('dim' as NodeMode), tag: hardened.has(a.id) ? 'Hardened' : undefined, emphasis }
        return { mode: hardened.has(a.id) ? ('path' as NodeMode) : ('default' as NodeMode), tag: hardened.has(a.id) ? 'Hardened' : undefined, emphasis }
      }),
    [origin, run, visible, hardened, net.assets],
  )
  const edges = useMemo(
    () =>
      flowEdges(net, (l) => {
        if (!run) return 'normal'
        return visibleEdges.has(l.id) && visible.has(l.source) && visible.has(l.target) ? 'compromised' : 'dim'
      }),
    [run, visible, visibleEdges, net],
  )

  const onNodeClick: NodeMouseHandler = (_, n) => n.id !== 'inet' && selectOrigin(n.id)

  const pre = hardenedBaselineRisk(hardened)
  const base = riskIndex()
  const post = run?.postRisk ?? pre
  const hit = run ? run.reached.filter((n) => n.id !== origin) : []
  const critical = hit.filter((n) => ASSET_BY_ID[n.id].critical)
  const complete = run && wave >= maxWave

  return (
    <>
      <PageHeader algo={['dijkstraProb']}
        title="Security Simulation Lab"
        subtitle="Test what-if scenarios: pick an asset, assume it is compromised and see how far the damage could spread."
      />

      <div role="note" className="mb-4 flex items-center gap-3 rounded-xl border border-accent/25 bg-accent/[0.06] px-4 py-3 text-[13px] text-ink-2">
        <FlaskConical className="h-4 w-4 shrink-0 text-accent" strokeWidth={1.7} />
        Every event on this page is hypothetical. VANOS models the spread from your own scan data and does not generate or send any traffic. Spread follows the links you see on the Cyberspace page, so on an inferred star it reaches everything through the gateway; edit the links to match your real network.
      </div>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        <Panel className="xl:col-span-3">
          <PanelHeader title="Scenario" subtitle="Assume this asset is compromised" />
          <div className="space-y-4 p-4">
            <label className="block">
              <span className="mb-1.5 block text-xs text-ink-2">Compromised asset</span>
              <Select label="Compromised asset" value={origin} onChange={selectOrigin} options={TARGETS.map((a) => ({ value: a.id, label: a.hostname }))} />
            </label>
            <div className="grid grid-cols-2 gap-2">
              <button className="btn-primary" onClick={() => start()}>
                <Play className="h-3.5 w-3.5" /> Simulate
              </button>
              <button className="btn" onClick={reset}>
                <RotateCcw className="h-3.5 w-3.5" /> Reset
              </button>
            </div>
            <div>
              <p className="mb-2 flex items-center gap-1.5 text-xs text-ink-2">
                <ShieldPlus className="h-3.5 w-3.5" /> Apply hypothetical remediation
              </p>
              <ul className="max-h-[300px] divide-y divide-line overflow-y-auto rounded-lg border border-line">
                {REMEDIATION_CANDIDATES.map((a) => (
                  <li key={a.id}>
                    <div onClick={() => toggleHarden(a.id)} className="flex cursor-pointer items-center gap-3 px-3 py-2 transition hover:bg-white/[0.03]">
                      <Checkbox checked={hardened.has(a.id)} onChange={() => toggleHarden(a.id)} label={`Harden ${a.hostname}`} />
                      <span className="min-w-0 flex-1 truncate text-[13px] text-ink">{a.hostname}</span>
                      <span className="tnum text-xs" style={{ color: SEVERITY_COLOR[riskToSeverity(a.risk)] }}>{a.risk}</span>
                    </div>
                  </li>
                ))}
              </ul>
              <p className="mt-2 text-xs text-ink-3">Hardening cuts an asset’s modelled risk by 55%.</p>
            </div>
          </div>
        </Panel>

        <Panel className="relative h-[620px] overflow-hidden xl:col-span-9">
          <ReactFlow
            nodes={nodes}
            edges={edges}
            nodeTypes={nodeTypes}
            onNodeClick={onNodeClick}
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
          <div className="pointer-events-none absolute left-4 top-4 rounded-full border border-line bg-bg/85 px-3 py-1.5 text-xs text-ink-2 backdrop-blur">
            {run ? `Simulated propagation, wave ${wave} of ${maxWave}` : 'Select a node or press Simulate. Click any node to change the origin.'}
          </div>
        </Panel>
      </div>

      <div className="mt-4 grid grid-cols-1 gap-4 lg:grid-cols-3">
        <Panel>
          <PanelHeader title="Blast radius" subtitle={run ? 'Simulated result' : 'Run a simulation to see results'} />
          {run ? (
            <div className="grid grid-cols-2 gap-3 p-4">
              {[
                ['Assets reached', hit.length],
                ['Share of network', `${Math.round((hit.length / Math.max(1, TARGETS.length - 1)) * 100)}%`],
                ['Business value exposed', run.businessValue],
                ['Critical assets hit', critical.length],
              ].map(([k, v]) => (
                <div key={String(k)} className="rounded-lg border border-line bg-bg-2 px-3 py-3">
                  <p className="text-2xs text-ink-3">{k}</p>
                  <p className="tnum mt-1 text-[24px] font-medium leading-none text-ink">{v}</p>
                </div>
              ))}
              {critical.length > 0 && (
                <p className="col-span-2 text-xs text-ink-2">
                  Critical: <span className="text-sev-critical">{critical.map((n) => ASSET_BY_ID[n.id].hostname).join(', ')}</span>
                </p>
              )}
            </div>
          ) : (
            <EmptyState title="No simulation yet" hint="Choose a compromised asset and press Simulate." />
          )}
        </Panel>

        <Panel>
          <PanelHeader title="Risk before and after" subtitle="Organisation risk index" />
          <div className="space-y-4 p-4">
            {[
              { label: 'Current baseline', value: base },
              { label: 'After hypothetical remediation', value: pre },
              { label: 'After simulated compromise', value: post, muted: !run },
            ].map((r) => (
              <div key={r.label} className={cn(r.muted && 'opacity-40')}>
                <div className="mb-1.5 flex justify-between text-[13px]">
                  <span className="text-ink-2">{r.label}</span>
                  <span className="tnum text-ink">{r.value.toFixed(1)}</span>
                </div>
                <MiniBar value={r.value} color={SEVERITY_COLOR[riskToSeverity(r.value)]} />
              </div>
            ))}
            {run && complete && (
              <motion.p initial={{ opacity: 0 }} animate={{ opacity: 1 }} className="text-xs text-ink-2">
                The simulated compromise would raise risk by <span className="tnum text-sev-critical">+{(post - pre).toFixed(1)}</span> points
                {hardened.size > 0 ? ` with ${hardened.size} hardened ${hardened.size === 1 ? 'asset' : 'assets'}` : ''}.
              </motion.p>
            )}
          </div>
        </Panel>

        <Panel>
          <PanelHeader title="Propagation timeline" subtitle="Likelihood the spread reaches each asset" />
          {run ? (
            <ul className="max-h-[260px] divide-y divide-line overflow-y-auto">
              {run.reached
                .filter((n) => n.wave <= wave)
                .map((n) => (
                  <li key={n.id} className="flex items-center gap-3 px-4 py-2.5 text-[13px]">
                    <span className="tnum w-12 text-xs text-ink-3">{n.wave === 0 ? 'Origin' : `Wave ${n.wave}`}</span>
                    <span className="min-w-0 flex-1 truncate text-ink">{ASSET_BY_ID[n.id].hostname}</span>
                    <span className="tnum text-xs text-ink-2">{Math.round(n.probability * 100)}%</span>
                  </li>
                ))}
            </ul>
          ) : (
            <EmptyState title="Nothing to show" hint="Waves appear here as the simulation advances." />
          )}
        </Panel>
      </div>
    </>
  )
}
