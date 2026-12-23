import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import './cyberspace.css'
import { LiveTopologyPanel } from '@/components/LiveTopologyPanel'
import { CyberScene } from '@/components/three/CyberScene'
import { GlassDonut, hexA, type DonutSlice } from '@/components/ui/GlassDonut'
import { GlassPanel } from '@/components/ui/GlassPanel'
import { PageHeader } from '@/components/ui/Panel'
import { useApp } from '@/context/AppContext'
import { useLive, useNet } from '@/context/NetContext'
import { useCount, useReducedMotion } from '@/hooks/useTween'
import type { DinicResult } from '@/lib/algorithms'
import { MAX_CAP, MIN_CAP, PROFILE_LABEL, baseCapacity, computeIsolation, reachableAfter, type CapacityProfile } from '@/lib/isolation'
import type { NetModel } from '@/lib/network'
import { SEVERITY_COLOR, SEVERITY_LABEL, SEVERITY_ORDER, riskToSeverity } from '@/lib/utils'
import type { Asset, Link } from '@/types'

/* ───────────────────────── palette & helpers ───────────────────────── */
const C = { cyan: '#00f0ff', blue: '#2e86ff', violet: '#a65bff', gold: '#ffaa00', green: '#00ff9d', red: '#ff0055', steel: '#8aa0b8', ghost: '#35506e' }
const nf = (n: number, d = 0) => n.toLocaleString('en-US', { minimumFractionDigits: d, maximumFractionDigits: d })
const bandColor = (a: Asset) => SEVERITY_COLOR[riskToSeverity(a.risk)]
const PROFILES = Object.keys(PROFILE_LABEL) as CapacityProfile[]

type PhaseEvent = { t: 'phase'; n: number; depth: number }
type PathEvent = { t: 'path'; n: number; flow: number; nodes: string[]; edgeIds: string[] }
type FlowEvent = PhaseEvent | PathEvent

/* ───────────────────────── graph ───────────────────────── */
interface GraphProps {
  model: NetModel
  source: string
  targets: string[]
  mode: 'source' | 'target'
  onNode: (id: string) => void
  onEdge: (id: string) => void
  selEdge: string | null
  hoverNode: string | null
  onHover: (id: string | null) => void
  lit: Set<string>
  current: Set<string>
  cutIds: Set<string>
  applied: boolean
  isolated: Set<string>
  caps: Record<string, number>
  accent: string
}

function Graph({ model, source, targets, mode, onNode, onEdge, selEdge, hoverNode, onHover, lit, current, cutIds, applied, isolated, caps, accent }: GraphProps) {
  return (
    <div className="cy-graph-scroll">
      <svg viewBox={model.viewBox} className="cy-graph" role="group" aria-label="Network attack-surface graph">
        {model.links.map((l) => {
          const g = model.geom[l.id]
          const isCut = cutIds.has(l.id)
          const isLit = lit.has(l.id)
          const isCur = current.has(l.id)
          let stroke = model.trustLinks.has(l.id) ? hexA(C.violet, 0.5) : hexA(accent, 0.3)
          let w = 1.3
          let cls = ''
          if (isLit) { stroke = hexA(C.blue, 0.95); w = 2.4; cls = 'cy-edge-flow' }
          if (isCur) { stroke = accent; w = 3.4; cls = 'cy-edge-flow' }
          if (isCut && !applied) { stroke = C.gold; w = 3; cls = 'cy-edge-cut' }
          if (isCut && applied) { stroke = C.red; w = 2.4; cls = 'cy-edge-severed' }
          const showCap = isCut || selEdge === l.id
          const tone = isCut ? (applied ? C.red : C.gold) : accent
          return (
            <g key={l.id}>
              <path d={g.d} fill="none" stroke={stroke} strokeWidth={w} className={cls} style={isCut || isCur ? { filter: `drop-shadow(0 0 5px ${stroke})` } : undefined} />
              <path d={g.d} fill="none" stroke="transparent" strokeWidth="22" style={{ cursor: 'pointer' }} onClick={() => onEdge(l.id)} />
              {selEdge === l.id && <path d={g.d} fill="none" stroke="#fff" strokeOpacity="0.6" strokeWidth="1" strokeDasharray="3 5" />}
              {showCap && (
                <g transform={`translate(${g.mx} ${g.my})`} className={isCut && applied ? 'cy-glitch-g' : ''}>
                  <rect x="-24" y="-13" width="48" height="26" rx="2" fill="#030712" fillOpacity="0.9" stroke={tone} strokeOpacity="0.8" strokeWidth="1" />
                  <text textAnchor="middle" dy="6" className="cy-edge-cap" fill={tone}>{applied && isCut ? '✕ ' : ''}{caps[l.id]}</text>
                </g>
              )}
            </g>
          )
        })}
        {model.assets.map((a) => {
          const band = bandColor(a)
          const iso = isolated.has(a.id)
          const isS = a.id === source
          const isT = targets.includes(a.id)
          const pulsing = !iso && a.id !== 'inet' && riskToSeverity(a.risk) === 'critical'
          const shape = a.critical
            ? <rect x="-15" y="-15" width="30" height="30" transform="rotate(45)" />
            : a.id === 'inet'
              ? <polygon points="0,-19 16.5,-9.5 16.5,9.5 0,19 -16.5,9.5 -16.5,-9.5" />
              : <circle r="16" />
          return (
            <g
              key={a.id}
              transform={`translate(${a.x} ${a.y})`}
              className={`cy-node ${iso ? 'cy-iso' : ''} ${hoverNode === a.id ? 'cy-sel' : ''}`}
              tabIndex={0}
              role="button"
              aria-label={`${a.hostname}, risk ${a.risk}${isS ? ', source' : ''}${isT ? ', target' : ''}${iso ? ', isolated' : ''}. ${mode === 'source' ? 'Set as source' : 'Toggle as target'}`}
              onClick={() => onNode(a.id)}
              onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); onNode(a.id) } }}
              onMouseEnter={() => onHover(a.id)}
              onMouseLeave={() => onHover(null)}
              onFocus={() => onHover(a.id)}
              onBlur={() => onHover(null)}
            >
              {pulsing && <circle r="16" className="cy-node-pulse" stroke={band} fill="none" strokeWidth="1.5" />}
              <g fill={hexA(iso ? C.steel : band, iso ? 0.08 : 0.22)} stroke={iso ? C.ghost : band} strokeWidth="1.5" strokeDasharray={iso ? '3 3' : a.virtual ? '5 3' : undefined} style={iso ? undefined : { filter: `drop-shadow(0 0 6px ${hexA(band, 0.7)})` }}>{shape}</g>
              <circle r="3.2" fill={iso ? C.ghost : band} />
              {(isS || isT) && (
                <g className="cy-reticle" stroke={isS ? accent : C.red} fill="none" strokeWidth="2">
                  <path d="M-28 -18V-28H-18M18 -28H28V-18M28 18V28H18M-18 28H-28V18" />
                </g>
              )}
              {(isS || isT) && <text x="30" y="-24" className="cy-tag" fill={isS ? accent : C.red}>{isS ? 'S' : 'T'}</text>}
              {iso && <text y="5" textAnchor="middle" className="cy-lock">⊘</text>}
              <text y={a.critical ? 42 : 38} textAnchor="middle" className="cy-nlabel" fill={iso ? '#5b7b92' : '#cfeaf5'}>{a.hostname.length > 20 ? `${a.hostname.slice(0, 19)}…` : a.hostname}</text>
            </g>
          )
        })}
      </svg>
    </div>
  )
}

/* ───────────────────────── page ───────────────────────── */
interface DashProps {
  model: NetModel
  lead: ReactNode
  topology?: ReactNode
}

function Dashboard({ model, lead, topology }: DashProps) {
  const { accentHex, toast } = useApp()
  const live = model.kind === 'live'
  const reduced = useReducedMotion()

  const [srcState, setSource] = useState(model.defaultSource)
  const [tgtState, setTargets] = useState<string[]>(model.criticalIds)
  const source = model.byId[srcState] ? srcState : model.defaultSource
  const targets = useMemo(() => tgtState.filter((t) => model.byId[t]), [tgtState, model])
  const [mode, setMode] = useState<'source' | 'target'>('target')
  const [profile, setProfile] = useState<CapacityProfile>('cost')
  const [over, setOver] = useState<Record<string, number>>({})
  const [selEdge, setSelEdge] = useState<string | null>(null)
  const [hoverNode, setHoverNode] = useState<string | null>(null)
  const [result, setResult] = useState<DinicResult | null>(null)
  const [step, setStep] = useState(0)
  const [playing, setPlaying] = useState(false)
  const [applied, setApplied] = useState(false)
  const [glitch, setGlitch] = useState(false)
  const [pulseKey, setPulseKey] = useState(0)
  const logRef = useRef<HTMLDivElement>(null)

  const capOf = useCallback((l: Link) => (l.id !== model.lockedLink && over[l.id] !== undefined ? over[l.id] : baseCapacity(model, l, profile)), [model, over, profile])
  const caps = useMemo(() => Object.fromEntries(model.links.map((l) => [l.id, capOf(l)])) as Record<string, number>, [capOf])
  const tgt = useMemo(() => targets.filter((t) => t !== source), [targets, source])

  const events = useMemo<FlowEvent[]>(() => {
    if (!result) return []
    return result.phases.flatMap((p, i): FlowEvent[] => [
      { t: 'phase', n: i + 1, depth: p.depth },
      ...p.paths.map((pa): PathEvent => ({ t: 'path', n: i + 1, flow: pa.flow, nodes: pa.nodes, edgeIds: pa.edgeIds })),
    ])
  }, [result])
  const complete = !!result && step >= events.length

  // any change to the inputs invalidates the previous run
  useEffect(() => {
    setResult(null)
    setStep(0)
    setPlaying(false)
    setApplied(false)
  }, [model, source, targets, profile, over])

  useEffect(() => {
    if (!playing || !result) return
    if (step >= events.length) { setPlaying(false); return }
    const id = window.setTimeout(() => setStep((s) => s + 1), events[step]?.t === 'phase' ? 520 : 420)
    return () => window.clearTimeout(id)
  }, [playing, step, result, events])
  useEffect(() => { logRef.current?.scrollTo({ top: logRef.current.scrollHeight }) }, [step])

  const run = () => {
    const r = computeIsolation(model, source, tgt, capOf)
    setResult(r)
    setApplied(false)
    const total = r.phases.reduce((n, p) => n + 1 + p.paths.length, 0)
    if (reduced) { setStep(total); setPlaying(false) } else { setStep(0); setPlaying(true) }
  }
  const stepOnce = () => {
    setPlaying(false)
    if (!result) { setResult(computeIsolation(model, source, tgt, capOf)); setStep(1); return }
    setStep((s) => Math.min(events.length, s + 1))
  }
  const skip = () => { setPlaying(false); setStep(events.length) }
  const isolate = () => {
    if (!result || !complete) return
    const cut = new Set(result.cut)
    const left = reachableAfter(model, source, cut)
    setApplied(true)
    setPulseKey((k) => k + 1)
    setGlitch(true)
    window.setTimeout(() => setGlitch(false), 1400)
    const lost = model.assets.length - left.size
    toast(`${cut.size} link${cut.size === 1 ? '' : 's'} severed, ${lost} asset${lost === 1 ? '' : 's'} isolated`, 'warn')
  }

  const onNode = (id: string) => {
    if (mode === 'source') {
      setSource(id)
      setTargets((t) => t.filter((x) => x !== id))
    } else if (id !== source) {
      setTargets((t) => (t.includes(id) ? t.filter((x) => x !== id) : [...t, id]))
    }
  }
  const setCap = (d: number) => {
    if (!selEdge) return
    setOver((o) => ({ ...o, [selEdge]: Math.max(MIN_CAP, Math.min(MAX_CAP, (caps[selEdge] ?? MIN_CAP) + d)) }))
  }

  /* derived exposure */
  const severed = useMemo(() => (applied && result ? new Set(result.cut) : new Set<string>()), [applied, result])
  const reach = useMemo(() => reachableAfter(model, source, severed), [model, source, severed])
  const isolated = useMemo(() => new Set(model.assets.filter((a) => !reach.has(a.id)).map((a) => a.id)), [model, reach])
  const assets = useMemo(() => model.assets.filter((a) => a.id !== 'inet'), [model])
  const exposedAssets = assets.filter((a) => reach.has(a.id))
  const weightAll = assets.reduce((n, a) => n + a.risk * a.impact, 0)
  const exposure = weightAll > 0 ? (exposedAssets.reduce((n, a) => n + a.risk * a.impact, 0) / weightAll) * 100 : (exposedAssets.length / Math.max(1, assets.length)) * 100
  const vulnTotal = assets.reduce((n, a) => n + a.vulns, 0)
  const vulnExposed = exposedAssets.reduce((n, a) => n + a.vulns, 0)

  const sliceA: DonutSlice[] = [
    ...SEVERITY_ORDER.map((s) => ({ label: SEVERITY_LABEL[s], color: SEVERITY_COLOR[s], value: exposedAssets.filter((a) => riskToSeverity(a.risk) === s).length })),
    { label: 'Isolated', color: C.ghost, value: assets.length - exposedAssets.length },
  ]
  const SEG_PALETTE = [C.cyan, C.gold, C.violet, C.green, C.blue]
  const SEG: [string, string][] = !live
    ? [['DMZ', C.cyan], ['Server Farm', C.gold], ['Corporate LAN', C.violet], ['Data Tier', C.green], ['Perimeter', C.blue]]
    : [...new Set(assets.map((a) => a.segment))].sort((x, y) => assets.filter((a) => a.segment === y).length - assets.filter((a) => a.segment === x).length).slice(0, 5).map((n, i) => [n, SEG_PALETTE[i]] as [string, string])
  const segNames = new Set(SEG.map((s) => s[0]))
  const sliceB: DonutSlice[] = [
    ...SEG.map(([n, c]) => ({ label: n, color: c, value: exposedAssets.filter((a) => a.segment === n).reduce((m, a) => m + a.vulns, 0) })),
    { label: 'Other', color: C.steel, value: exposedAssets.filter((a) => !segNames.has(a.segment)).reduce((m, a) => m + a.vulns, 0) },
    { label: 'Contained', color: C.ghost, value: vulnTotal - vulnExposed },
  ]
  const CUT_COLORS = [C.red, C.gold, C.violet, C.cyan, C.green, C.blue, C.steel]
  const sliceC: DonutSlice[] = result && complete
    ? result.cut.map((id, i) => {
        const l = model.links.find((x) => x.id === id) as Link
        return { label: `${model.byId[l.source].hostname} → ${model.byId[l.target].hostname}`, color: CUT_COLORS[i % CUT_COLORS.length], value: caps[id] }
      })
    : []
  const PH_COLORS = [C.cyan, C.gold, C.violet, C.green, C.blue, C.steel]
  const sliceD: DonutSlice[] = result && complete ? result.phases.map((p, i) => ({ label: `Phase ${i + 1} · depth ${p.depth}`, color: PH_COLORS[i % PH_COLORS.length], value: p.pushed })) : []

  const litSet = useMemo(() => {
    const s = new Set<string>()
    for (let i = 0; i < Math.min(step, events.length); i++) {
      const e = events[i]
      if (e.t === 'path') e.edgeIds.forEach((x) => s.add(x))
    }
    return s
  }, [step, events])
  const curSet = useMemo(() => {
    const s = new Set<string>()
    const e = events[step - 1]
    if (playing && e && e.t === 'path') e.edgeIds.forEach((x) => s.add(x))
    return s
  }, [step, events, playing])
  const cutIds = useMemo(() => (result && complete ? new Set(result.cut) : new Set<string>()), [result, complete])

  const status = applied ? 'ISOLATION ENGAGED' : complete ? 'CUT READY' : playing || (result && !complete) ? 'COMPUTING FLOW' : 'STANDBY'
  const statusColor = applied ? C.red : complete ? C.gold : playing ? accentHex : C.green

  const kExposure = useCount(exposure)
  const kFlow = useCount(complete && result ? result.flow : 0)
  const kIso = useCount(isolated.size)
  const info = hoverNode ? model.byId[hoverNode] : null
  const edge = selEdge ? model.links.find((l) => l.id === selEdge) ?? null : null
  const pathEvents = events.filter((e) => e.t === 'path').length

  return (
    <>
      <CyberScene pulseKey={pulseKey} accent={accentHex} reduced={reduced} />
      <div className="cy-root">
        <div className="cy-auto">
          <PageHeader algo={['dinic']}
            title="Cyberspace Dashboard"
            subtitle={live ? "Pick the hosts you want to protect, run Dinic's max-flow on your scanned network, and see which links to cut to isolate them." : "Run Dinic's max-flow to find the cheapest set of links that cuts the internet off from your critical assets, then isolate them."}
            actions={
              <div className="cy-head-row">
                {lead}
                <span className="cy-chip">Live · {assets.length} host{assets.length === 1 ? '' : 's'}</span>
                <span className={`cy-chip cy-status ${glitch ? 'cy-glitching' : ''}`} style={{ borderColor: hexA(statusColor, 0.6), color: statusColor }} role="status">
                  <i style={{ background: statusColor, boxShadow: `0 0 8px ${statusColor}` }} />
                  <span className="cy-glitch" data-text={status}>{status}</span>
                </span>
              </div>
            }
          />
        </div>

        <section className="cy-kpis" aria-label="Headline telemetry">
          <div className="cy-kpi"><span className="cy-k-l">Assets in scope</span><b>{assets.length}</b><em>{model.links.length} links · {model.criticalIds.length} critical</em></div>
          <div className="cy-kpi"><span className="cy-k-l">Risk-weighted exposure</span><b style={{ color: applied ? C.green : undefined }}>{nf(kExposure, 1)}<small>%</small></b><em>{applied ? 'after isolation' : 'baseline · all reachable'}</em></div>
          <div className="cy-kpi"><span className="cy-k-l">Max-flow = min-cut</span><b style={{ color: complete ? C.gold : undefined }}>{complete ? nf(kFlow) : '—'}{complete && <small> cu</small>}</b><em>{complete && result ? `${result.phases.length} phases · ${result.cut.length} links to sever` : 'run Dinic to compute'}</em></div>
          <div className="cy-kpi"><span className="cy-k-l">Assets isolated</span><b style={{ color: applied ? C.red : undefined }}>{nf(kIso)}<small> / {assets.length}</small></b><em>{applied ? `${tgt.length} target${tgt.length === 1 ? '' : 's'} unreachable from ${model.byId[source].hostname}` : 'none yet'}</em></div>
        </section>

        <div className="cy-main">
          <GlassPanel
            title="Attack-surface graph"
            sub={`${model.byId[source].hostname} → ${tgt.length} target${tgt.length === 1 ? '' : 's'} · ${PROFILE_LABEL[profile]} capacities`}
            right={
              <div className="cy-band-key" aria-label="Risk band key">
                {SEVERITY_ORDER.slice(0, 4).map((s) => (<span key={s}><i style={{ borderColor: SEVERITY_COLOR[s], background: hexA(SEVERITY_COLOR[s], 0.3) }} />{SEVERITY_LABEL[s]}</span>))}
                <span><i className="cy-trust" />Trust link</span>
              </div>
            }
          >
            <Graph
              model={model} source={source} targets={tgt} mode={mode} onNode={onNode} onEdge={setSelEdge} selEdge={selEdge} hoverNode={hoverNode} onHover={setHoverNode}
              lit={litSet} current={curSet} cutIds={cutIds} applied={applied} isolated={isolated} caps={caps} accent={accentHex}
            />
            <div className="cy-node-info" aria-live="polite">
              {info ? (
                <>
                  <b>{info.hostname}</b><span>{info.ip}</span><span>{live ? info.owner : info.segment}</span>
                  <span style={{ color: bandColor(info) }}>risk {info.risk}{info.riskEstimated ? ' (est.)' : ''}</span><span>{info.vulns} vulns</span><span>impact {info.impact}/10</span>
                  {isolated.has(info.id) && <span style={{ color: C.red }}>ISOLATED</span>}
                </>
              ) : (
                <span className="cy-dim">Hover a node for detail. Click a node to {mode === 'source' ? 'make it the flow source' : 'toggle it as a protected target'}.</span>
              )}
            </div>
          </GlassPanel>

          <GlassPanel title="Isolation controls" sub="Dinic's algorithm · O(V²E)">
            <div className="cy-ctl">
              <div className="cy-ctl-row">
                <span className="cy-label">Pick on graph</span>
                <div className="cy-seg" role="radiogroup" aria-label="Click mode">
                  <button type="button" role="radio" aria-checked={mode === 'source'} className={mode === 'source' ? 'cy-on' : ''} onClick={() => setMode('source')}>Source s</button>
                  <button type="button" role="radio" aria-checked={mode === 'target'} className={mode === 'target' ? 'cy-on cy-red' : ''} onClick={() => setMode('target')}>Targets t</button>
                </div>
              </div>
              <div className="cy-tags" aria-label="Current terminals">
                <span className="cy-tag cy-s">s · {model.byId[source].hostname}</span>
                {tgt.map((t) => (<button type="button" key={t} className="cy-tag cy-t" title="Remove target" onClick={() => setTargets((x) => x.filter((y) => y !== t))}>t · {model.byId[t].hostname} ×</button>))}
                {!tgt.length && <span className="cy-dim">No targets: {live ? 'switch to "Targets t" and click the hosts you want to protect.' : 'click critical assets to protect them.'}</span>}
                {model.criticalIds.some((c) => !tgt.includes(c) && c !== source) && (
                  <button type="button" className="cy-linkbtn" onClick={() => setTargets(model.criticalIds)}>target all critical</button>
                )}
              </div>
              <div className="cy-ctl-row">
                <label className="cy-label" htmlFor="cy-profile">Capacity profile</label>
                <select id="cy-profile" value={profile} onChange={(e) => { setProfile(e.target.value as CapacityProfile); setOver({}) }}>
                  {PROFILES.map((k) => (<option key={k} value={k}>{PROFILE_LABEL[k]}</option>))}
                </select>
              </div>
              <div className="cy-edge-ed">
                {edge ? (
                  <>
                    <span className="cy-label">Link</span>
                    <b>{model.byId[edge.source].hostname} ⇄ {model.byId[edge.target].hostname}{edge.label ? ` · ${edge.label}` : ''}</b>
                    {edge.id === model.lockedLink ? <span className="cy-dim">ISP uplink, cannot be cut</span> : (
                      <div className="cy-stepper">
                        <button type="button" aria-label="Decrease cost" onClick={() => setCap(-1)}>−</button>
                        <output>{caps[edge.id]}</output>
                        <button type="button" aria-label="Increase cost" onClick={() => setCap(1)}>+</button>
                        <span className="cy-dim">cost to sever</span>
                      </div>
                    )}
                  </>
                ) : <span className="cy-dim">Click a link on the graph to edit what it costs to sever.</span>}
              </div>
              <div className="cy-btns">
                <button type="button" className="cy-btn cy-primary" disabled={!tgt.length || playing} onClick={run}>Run Dinic</button>
                <button type="button" className="cy-btn" disabled={!tgt.length || complete} onClick={stepOnce}>Step</button>
                <button type="button" className="cy-btn" disabled={!result || complete} onClick={skip}>Skip</button>
                <button type="button" className={`cy-btn cy-danger ${complete && !applied ? 'cy-ready' : ''}`} disabled={!complete || applied} onClick={isolate}>Isolate</button>
                <button type="button" className="cy-btn" disabled={!applied} onClick={() => setApplied(false)}>Restore</button>
              </div>
              <div className="cy-log" ref={logRef} role="log" aria-label="Dinic execution log">
                {!result && <p className="cy-dim">&gt; idle. Run Dinic to build level graphs and push blocking flows.</p>}
                {events.slice(0, step).map((e, i) => e.t === 'phase' ? (
                  <p key={i} className="cy-ph">&gt; phase {e.n} · BFS level graph, depth {e.depth}</p>
                ) : (
                  <p key={i}>&nbsp;&nbsp;↳ +{e.flow} via {e.nodes.slice(1).map((n) => model.byId[n].hostname).join(' › ') || 'direct'}</p>
                ))}
                {complete && result && <p className="cy-done">&gt; no augmenting path. max-flow = {result.flow}. sever: {result.cut.join(', ')}</p>}
                {applied && result && <p className="cy-alert">&gt; {result.cut.length} link{result.cut.length === 1 ? '' : 's'} severed. {isolated.size} asset{isolated.size === 1 ? '' : 's'} isolated.</p>}
              </div>
            </div>
          </GlassPanel>
        </div>

        {topology}

        <div className="cy-donuts">
          <GlassPanel tilt title="Exposed assets" sub="By severity">
            <GlassDonut slices={sliceA} accent={accentHex} unit="assets" center={{ value: exposure, text: nf(exposure, 1), suffix: '%', label: '% RISK', sub: 'weighted exposure' }} />
          </GlassPanel>
          <GlassPanel tilt title="Open vulnerabilities" sub="By segment, reachable from source">
            <GlassDonut slices={sliceB} accent={C.violet} unit="vulns" center={{ value: vulnExposed, label: 'OPEN VULNS', sub: `of ${vulnTotal} total` }} />
          </GlassPanel>
          <GlassPanel tilt title="Min-cut ledger" sub="Cost of each severed link">
            <GlassDonut slices={sliceC} accent={C.gold} unit="cut cost" center={{ value: result && complete ? result.cutCapacity : 0, label: 'MIN-CUT LOSS', sub: 'capacity units' }} />
          </GlassPanel>
          <GlassPanel tilt title="Flow per phase" sub="Dinic blocking-flow rounds">
            <GlassDonut slices={sliceD} accent={C.red} unit="max-flow" center={{ value: result && complete ? result.flow : 0, label: 'MAX-FLOW', sub: result && complete ? `${result.phases.length} phases · ${pathEvents} augments` : '' }} />
          </GlassPanel>
        </div>

        <footer className="cy-foot">
          <>Built from your scan. Scanners see hosts, not cables, so links are inferred (star around the gateway) unless you edited them. A link's capacity is the cost of severing it (cu). Risk comes from matched CVEs where available, otherwise an estimate from open ports. The min-cut separates {model.byId[source].hostname} from every selected target.</>
        </footer>
      </div>
    </>
  )
}

/* ───────────────────────── page: always live ───────────────────────── */
export default function CyberDashboard() {
  const { toast } = useApp()
  const live = useLive()
  const data = useNet()
  const { model } = data
  return (
    <Dashboard
      key={`${model.key}:${model.defaultSource}`}
      model={model}
      lead={null}
      topology={<LiveTopologyPanel live={live} toast={toast} />}
    />
  )
}
