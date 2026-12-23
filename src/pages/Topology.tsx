import { Background, BackgroundVariant, Controls, MiniMap, ReactFlow, ReactFlowProvider, useReactFlow, type NodeMouseHandler } from '@xyflow/react'
import { AnimatePresence, motion } from 'framer-motion'
import { Maximize, RotateCcw, X } from 'lucide-react'
import { useEffect, useMemo, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { nodeTypes, type NodeMode } from '@/components/graph/AssetNode'
import { MINIMAP_COLOR, flowEdges, flowNodes, rfPosition } from '@/components/graph/flow'
import { SearchInput, Select } from '@/components/ui/Controls'
import { SeverityBadge } from '@/components/ui/Badges'
import { MiniBar } from '@/components/ui/Charts'
import { DemoTag, PageHeader, Panel } from '@/components/ui/Panel'
import { useNet } from '@/context/NetContext'
import { DEVICE_LABEL } from '@/lib/labels'
import { SEVERITY_COLOR, cn, riskToSeverity } from '@/lib/utils'
import type { Asset, DeviceType } from '@/types'

const TYPE_OPTIONS: DeviceType[] = ['router', 'switch', 'workstation', 'server', 'database']

function Toggle({ on, onClick, children }: { on: boolean; onClick: () => void; children: string }) {
  return (
    <button onClick={onClick} aria-pressed={on} className={cn('chip', on && 'border-accent bg-accent/15 text-accent shadow-[0_0_12px_-3px_rgba(0,240,255,0.6)] hover:text-accent')}>
      {children}
    </button>
  )
}

function Inspector({ asset, onClose }: { asset: Asset; onClose: () => void }) {
  const net = useNet()
  const { byId: ASSET_BY_ID } = net
  const sev = riskToSeverity(asset.risk)
  const vulns = net.vulns.filter((v) => v.assets.includes(asset.id)).sort((a, b) => b.cvss - a.cvss)
  const links = net.links.filter((l) => l.source === asset.id || l.target === asset.id)
  const rows: [string, string][] = [
    ['Type', DEVICE_LABEL[asset.type]],
    ['Segment', asset.segment],
    ['Operating system', asset.os],
    ['Vendor', asset.owner],
    ['Business impact', `${asset.impact} / 10`],
    ['Open findings', String(asset.vulns)],
  ]
  return (
    <motion.aside
      initial={{ opacity: 0, x: 16 }}
      animate={{ opacity: 1, x: 0 }}
      exit={{ opacity: 0, x: 16 }}
      transition={{ duration: 0.2, ease: [0.22, 1, 0.36, 1] }}
      aria-label="Asset details"
      className="absolute bottom-4 right-4 top-4 z-10 flex w-[320px] max-w-[calc(100%-2rem)] flex-col overflow-hidden hud-cut border border-accent/40 bg-bg-2/95 shadow-glow backdrop-blur"
    >
      <header className="flex items-start justify-between gap-3 border-b border-line px-4 py-3.5">
        <div className="min-w-0">
          <h2 className="truncate text-[15px] font-medium text-ink">{asset.hostname}</h2>
          <p className="font-mono text-xs text-ink-3">{asset.ip}</p>
        </div>
        <button onClick={onClose} aria-label="Close details" className="rounded-md p-1 text-ink-3 hover:bg-white/5 hover:text-ink">
          <X className="h-4 w-4" />
        </button>
      </header>
      <div className="min-h-0 flex-1 space-y-5 overflow-y-auto px-4 py-4">
        <div>
          <div className="mb-2 flex items-center justify-between">
            <span className="text-xs text-ink-2">Risk score</span>
            <SeverityBadge severity={sev} />
          </div>
          <div className="flex items-center gap-3">
            <span className="tnum text-[32px] font-medium leading-none" style={{ color: SEVERITY_COLOR[sev] }}>{asset.risk}</span>
            <MiniBar value={asset.risk} color={SEVERITY_COLOR[sev]} />
          </div>
        </div>
        <dl className="space-y-2">
          {rows.map(([k, v]) => (
            <div key={k} className="flex justify-between gap-4 text-[13px]">
              <dt className="text-ink-3">{k}</dt>
              <dd className="text-right text-ink">{v}</dd>
            </div>
          ))}
        </dl>
        <div>
          <p className="mb-2 text-xs text-ink-2">Exposed services</p>
          <div className="flex flex-wrap gap-1.5">
            {asset.services.map((s) => (
              <span key={s} className="rounded-md border border-line bg-surface px-2 py-1 font-mono text-[11px] text-ink-2">{s}</span>
            ))}
          </div>
        </div>
        <div>
          <p className="mb-2 text-xs text-ink-2">Connected to ({links.length})</p>
          <ul className="space-y-1">
            {net.graph.neighbours(asset.id).map((n) => (
              <li key={n}>
                <Link to={`/topology?node=${n}`} className="flex items-center justify-between rounded-md px-2 py-1.5 text-[13px] text-ink-2 transition hover:bg-white/[0.04] hover:text-ink">
                  {ASSET_BY_ID[n].hostname}
                  <span className="font-mono text-[11px] text-ink-3">{ASSET_BY_ID[n].ip}</span>
                </Link>
              </li>
            ))}
          </ul>
        </div>
        {vulns.length > 0 && (
          <div>
            <p className="mb-2 text-xs text-ink-2">Top vulnerabilities</p>
            <ul className="space-y-1">
              {vulns.slice(0, 4).map((v) => (
                <li key={v.id}>
                  <Link to={`/vulnerabilities?cve=${v.cve}`} className="flex items-center justify-between gap-3 rounded-md px-2 py-1.5 text-[13px] transition hover:bg-white/[0.04]">
                    <span className="font-mono text-[12px] text-ink">{v.cve}</span>
                    <span className="tnum text-xs" style={{ color: SEVERITY_COLOR[v.severity] }}>CVSS {v.cvss.toFixed(1)}</span>
                  </Link>
                </li>
              ))}
            </ul>
          </div>
        )}
      </div>
      <footer className="grid grid-cols-2 gap-2 border-t border-line p-3">
        <Link to={`/attack-paths?dest=${asset.id}`} className="btn">Trace attack path</Link>
        <Link to={`/simulation?asset=${asset.id}`} className="btn-primary">Simulate</Link>
      </footer>
    </motion.aside>
  )
}

function TopologyCanvas() {
  const net = useNet()
  const { byId: ASSET_BY_ID, assets: ASSETS } = net
  const typeOptions = useMemo(() => TYPE_OPTIONS.filter((t) => net.hosts.some((h) => h.type === t)), [net.hosts])
  const [params] = useSearchParams()
  const rf = useReactFlow()
  const paramNode = params.get('node')
  const [selectedId, setSelectedId] = useState<string | null>(paramNode && ASSET_BY_ID[paramNode] ? paramNode : null)
  const [q, setQ] = useState('')
  const [types, setTypes] = useState<Set<DeviceType>>(new Set())
  const [hlVuln, setHlVuln] = useState(false)
  const [hlCrit, setHlCrit] = useState(false)
  const [route, setRoute] = useState('none')

  useEffect(() => {
    if (!paramNode || !ASSET_BY_ID[paramNode]) return
    setSelectedId(paramNode)
    const a = ASSET_BY_ID[paramNode]
    const t = setTimeout(() => rf.setCenter(rfPosition(a).x + 98, rfPosition(a).y + 32, { zoom: 1, duration: 500 }), 200)
    return () => clearTimeout(t)
  }, [paramNode, rf, ASSET_BY_ID])

  const matches = (a: Asset) => {
    const s = q.trim().toLowerCase()
    const textOk = !s || [a.hostname, a.ip, a.segment, a.os].some((f) => f.toLowerCase().includes(s))
    const typeOk = types.size === 0 || types.has(a.type)
    return textOk && typeOk
  }

  const routeInfo = useMemo(() => (route === 'none' ? null : net.graph.analysePaths('inet', route).resistance), [route, net.graph])
  const routeNodes = useMemo(() => new Set(routeInfo?.nodes ?? []), [routeInfo])
  const routeEdges = useMemo(() => new Set(routeInfo?.edges ?? []), [routeInfo])
  const nearby = useMemo(() => new Set(selectedId ? net.graph.neighbours(selectedId) : []), [selectedId, net.graph])

  const nodes = useMemo(
    () =>
      flowNodes(net.assets, (a) => {
        let mode: NodeMode = 'default'
        let tag: string | undefined
        if (!matches(a) || (routeInfo && !routeNodes.has(a.id))) mode = 'dim'
        if (routeInfo && routeNodes.has(a.id)) {
          mode = a.id === 'inet' ? 'source' : a.id === route ? 'target' : 'compromised'
          tag = a.id === 'inet' ? 'Entry' : a.id === route ? 'Target' : undefined
        }
        if (selectedId && nearby.has(a.id) && mode !== 'dim') mode = 'path'
        if (a.id === selectedId) mode = 'selected'
        const emphasis = hlVuln && a.risk >= 55 && a.type !== 'external' ? 'vulnerable' : hlCrit && a.critical ? 'critical' : null
        return { mode, tag, emphasis }
      }),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [q, types, hlVuln, hlCrit, route, selectedId, routeInfo, routeNodes, nearby],
  )

  const edges = useMemo(
    () =>
      flowEdges(net, (l) => {
        if (routeInfo) return routeEdges.has(l.id) ? 'attack' : 'dim'
        if (selectedId && (l.source === selectedId || l.target === selectedId)) return 'selected'
        if (!matches(ASSET_BY_ID[l.source]) || !matches(ASSET_BY_ID[l.target])) return 'dim'
        return l.encrypted ? 'secure' : 'normal'
      }, true),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [q, types, selectedId, routeInfo, routeEdges],
  )

  const onNodeClick: NodeMouseHandler = (_, n) => setSelectedId(n.id === 'inet' ? null : n.id)
  const toggleType = (t: DeviceType) =>
    setTypes((prev) => {
      const next = new Set(prev)
      if (next.has(t)) next.delete(t)
      else next.add(t)
      return next
    })
  const reset = () => {
    setQ('')
    setTypes(new Set())
    setHlVuln(false)
    setHlCrit(false)
    setRoute('none')
    setSelectedId(null)
    rf.fitView({ padding: 0.12, duration: 500 })
  }
  const selected = selectedId ? ASSET_BY_ID[selectedId] : null
  const visible = ASSETS.filter((a) => a.id !== 'inet' && matches(a)).length

  return (
    <>
      <div className="flex flex-wrap items-center gap-2 border-b border-line px-4 py-3">
        <SearchInput value={q} onChange={setQ} placeholder="Search hostname, IP, segment" className="w-[260px]" />
        <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="Filter by device type">
          {typeOptions.map((t) => (
            <Toggle key={t} on={types.has(t)} onClick={() => toggleType(t)}>
              {t === 'critical' ? 'Critical infra' : DEVICE_LABEL[t]}
            </Toggle>
          ))}
        </div>
        <div className="ml-auto flex flex-wrap items-center gap-1.5">
          <Toggle on={hlVuln} onClick={() => setHlVuln((v) => !v)}>Highlight vulnerable</Toggle>
          <Toggle on={hlCrit} onClick={() => setHlCrit((v) => !v)}>Highlight critical</Toggle>
          <Select
            label="Show attack route"
            value={route}
            onChange={setRoute}
            className="h-8 w-[200px] rounded-full text-xs"
            options={[{ value: 'none', label: 'Attack route: off' }, ...net.destinations.map((d) => ({ value: d.id, label: `Route to ${d.hostname}` }))]}
          />
          <button className="btn h-8 px-3 text-xs" onClick={() => rf.fitView({ padding: 0.12, duration: 500 })}>
            <Maximize className="h-3.5 w-3.5" /> Fit view
          </button>
          <button className="btn h-8 px-3 text-xs" onClick={reset}>
            <RotateCcw className="h-3.5 w-3.5" /> Reset
          </button>
        </div>
      </div>
      <div className="relative min-h-0 flex-1">
        <ReactFlow
          nodes={nodes}
          edges={edges}
          nodeTypes={nodeTypes}
          onNodeClick={onNodeClick}
          onPaneClick={() => setSelectedId(null)}
          fitView
          fitViewOptions={{ padding: 0.12 }}
          minZoom={0.25}
          maxZoom={1.6}
          nodesDraggable={false}
          nodesConnectable={false}
          proOptions={{ hideAttribution: true }}
        >
          <Background variant={BackgroundVariant.Dots} gap={22} size={1.2} color="rgba(0,240,255,0.14)" />
          <Controls showInteractive={false} position="bottom-left" />
          <MiniMap pannable zoomable nodeColor={MINIMAP_COLOR} maskColor="rgba(3,7,18,0.78)" position="top-right" style={{ width: 170, height: 110, marginRight: selected ? 340 : 16 }} />
        </ReactFlow>
        <div className="pointer-events-none absolute left-4 top-4 rounded-sm border border-accent/30 bg-bg/80 px-3 py-2 text-xs text-ink-2 backdrop-blur">
          <p className="mb-1.5 text-ink">Connections</p>
          <ul className="space-y-1">
            {[
              ['#3b7fa6', 'Unencrypted link'],
              ['#00ff9d', 'Encrypted link'],
              ['#00f0ff', 'Selected asset'],
              ['#ff0055', 'Potential attack route'],
            ].map(([c, l]) => (
              <li key={l} className="flex items-center gap-2">
                <span className="h-0.5 w-5 rounded-full" style={{ background: c }} />
                {l}
              </li>
            ))}
          </ul>
        </div>
        <div className="pointer-events-none absolute left-4 top-[132px] text-xs text-ink-3">{visible} of {ASSETS.length - 1} assets shown</div>
        {routeInfo && (
          <div className="absolute left-1/2 top-4 -translate-x-1/2 rounded-sm border border-sev-critical/60 bg-bg/85 px-4 py-1.5 text-xs text-ink shadow-alert backdrop-blur">
            Potential route to {ASSET_BY_ID[route].hostname}: {routeInfo.hops} hops, {routeInfo.difficulty.toLowerCase()} difficulty. Modelled, not observed.
          </div>
        )}
        <AnimatePresence>{selected && <Inspector key={selected.id} asset={selected} onClose={() => setSelectedId(null)} />}</AnimatePresence>
      </div>
    </>
  )
}

export default function Topology() {
  const net = useNet()
  return (
    <>
      <PageHeader algo={['dijkstra']}
        title="Network Topology"
        subtitle="Explore the devices found by your scan, how they connect, and the modelled attack routes to your protected hosts."
        actions={<DemoTag>{`Live · ${net.netLabel} · ${net.hosts.length} hosts`}</DemoTag>}
      />
      <Panel className="flex h-[calc(100vh-15.5rem)] min-h-[560px] flex-col overflow-hidden">
        <ReactFlowProvider>
          <TopologyCanvas />
        </ReactFlowProvider>
      </Panel>
    </>
  )
}
