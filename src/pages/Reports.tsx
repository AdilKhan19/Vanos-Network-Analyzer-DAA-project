import { ChevronRight, Download, FileJson, FileText, Network, RefreshCw, Route as RouteIcon, ShieldAlert, Wrench, type LucideIcon } from 'lucide-react'
import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { Link } from 'react-router-dom'
import { CvssChip, SeverityBadge, StatusPill } from '@/components/ui/Badges'
import { MiniBar } from '@/components/ui/Charts'
import { DemoTag, EmptyState, PageHeader, Panel, PanelHeader, Skeleton } from '@/components/ui/Panel'
import { useApp } from '@/context/AppContext'
import { useNet, useTrend } from '@/context/NetContext'
import { assetRiskClasses, segmentRisk, severityDistribution, surfaceExposure } from '@/lib/analytics'
import { VULN_STATUSES, type NetData } from '@/lib/liveData'
import { budgetRange, optimisePlan, priorityScore } from '@/lib/patches'
import { rankAssets } from '@/lib/risk'
import { SEVERITY_COLOR, SEVERITY_LABEL, cn, downloadBlob, fmtDate, fmtDateTime, riskToSeverity, toCsv } from '@/lib/utils'

type ReportId = 'executive' | 'vulnerability' | 'paths' | 'exposure' | 'remediation'
type Row = Record<string, string | number | boolean>

interface ReportDef {
  id: ReportId
  title: string
  blurb: string
  icon: LucideIcon
  csvName: string
}

const REPORTS: ReportDef[] = [
  { id: 'executive', title: 'Executive Security Summary', blurb: 'Risk index, headline figures and the actions that matter most.', icon: FileText, csvName: 'vanos-executive-summary' },
  { id: 'vulnerability', title: 'Vulnerability Assessment', blurb: 'Severity breakdown, remediation status and the highest-scoring CVEs.', icon: ShieldAlert, csvName: 'vanos-vulnerability-assessment' },
  { id: 'paths', title: 'Attack Path Report', blurb: 'Least-resistance routes from the internet edge to critical assets.', icon: RouteIcon, csvName: 'vanos-attack-paths' },
  { id: 'exposure', title: 'Network Exposure Report', blurb: 'Attack surface indicators and risk by network segment.', icon: Network, csvName: 'vanos-network-exposure' },
  { id: 'remediation', title: 'Remediation Plan', blurb: 'The optimal patch set for the default budget and its expected effect.', icon: Wrench, csvName: 'vanos-remediation-plan' },
]

type Meta = { status: 'Ready' | 'Draft'; generated: string }

const initialMeta = (): Record<ReportId, Meta> => {
  const now = new Date().toISOString()
  return { executive: { status: 'Ready', generated: now }, vulnerability: { status: 'Ready', generated: now }, paths: { status: 'Ready', generated: now }, exposure: { status: 'Ready', generated: now }, remediation: { status: 'Ready', generated: now } }
}
const fmtH = (n: number) => `${n} h`

interface ExportEntry {
  id: number
  report: string
  file: string
  at: string
}

/* ------------------------------------------------------------------ */
/* Report data, derived from your scan and CVE analysis               */
/* ------------------------------------------------------------------ */

const joinRoute = (net: NetData, nodes: string[], sep: string) => nodes.map((id) => net.byId[id]?.hostname ?? id).join(sep)

function pathRows(net: NetData) {
  return net.destinations.map((d) => ({ dest: d, path: net.graph.analysePaths('inet', d.id).resistance }))
    .filter((x): x is { dest: typeof x.dest; path: NonNullable<typeof x.path> } => x.path !== null)
    .sort((a, b) => b.path.risk - a.path.risk)
}

function remediationPlan(net: NetData) {
  const budget = budgetRange(net.patches).base
  const ids = new Set(optimisePlan(net.patches, budget))
  const plan = net.patches.filter((p) => ids.has(p.id)).sort((a, b) => priorityScore(net.patches, b) - priorityScore(net.patches, a))
  const cost = plan.reduce((s, p) => s + p.cost, 0)
  const gain = plan.reduce((s, p) => s + p.reduction, 0)
  const hours = plan.reduce((s, p) => s + p.effort, 0)
  const before = net.graph.riskIndex()
  return { plan, cost, gain, hours, before, budget, after: Math.max(5, before - gain) }
}

function buildExport(id: ReportId, weights: { exploit: number; exposure: number; impact: number }, net: NetData): { rows: Row[]; json: unknown } {
  const VULNERABILITIES = net.vulns
  const dist = severityDistribution(VULNERABILITIES)
  switch (id) {
    case 'executive': {
      const rows: Row[] = [
        { metric: 'Risk index', value: net.graph.riskIndex() },
        { metric: 'Network hosts', value: net.hosts.length },
        { metric: 'Known CVEs matched', value: VULNERABILITIES.length },
        { metric: 'Critical findings', value: dist[0].count },
        { metric: 'Known exploited (KEV)', value: VULNERABILITIES.filter((v) => v.exploited).length },
        ...rankAssets(net, weights).slice(0, 5).map((r, i) => ({ metric: `Top asset ${i + 1}: ${r.asset.hostname}`, value: r.score.total })),
      ]
      return { rows, json: { metrics: rows } }
    }
    case 'vulnerability': {
      const rows: Row[] = VULNERABILITIES.map((v) => ({
        cve: v.cve,
        title: v.title,
        cvss: v.cvss,
        severity: SEVERITY_LABEL[v.severity],
        category: v.category,
        affected_assets: v.assets.map((a) => net.byId[a]?.hostname ?? a).join('; '),
        detected: v.detected,
        status: v.status,
        known_exploited: v.exploited,
      }))
      return { rows, json: { vulnerabilities: rows } }
    }
    case 'paths': {
      const rows: Row[] = pathRows(net).map(({ dest, path }) => ({
        destination: dest.hostname,
        hops: path.hops,
        difficulty: path.difficulty,
        path_risk: path.risk,
        route: joinRoute(net, path.nodes, ' > '),
      }))
      return { rows, json: { paths: rows } }
    }
    case 'exposure': {
      const rows: Row[] = [
        ...surfaceExposure(net).map((s) => ({ section: 'Attack surface', name: s.name, value: s.count, detail: `${s.share}% of hosts` })),
        ...segmentRisk(net.hosts).map((s) => ({ section: 'Segment risk', name: s.segment, value: s.risk, detail: `${s.assets} assets` })),
      ]
      return { rows, json: { exposure: rows } }
    }
    case 'remediation': {
      const r = remediationPlan(net)
      const rows: Row[] = r.plan.map((p) => ({
        patch: p.title,
        cves: p.cves.join('; '),
        effort_hours: p.effort,
        risk_reduction: p.reduction,
        priority: priorityScore(net.patches, p),
      }))
      return { rows, json: { budget_hours: r.budget, spend_hours: r.cost, risk_before: r.before, risk_after: r.after, patches: rows } }
    }
  }
}

/* ------------------------------------------------------------------ */
/* Document building blocks                                            */
/* ------------------------------------------------------------------ */

function Tile({ label, value, tone }: { label: string; value: ReactNode; tone?: string }) {
  return (
    <div className="rounded-lg border border-line bg-surface-2/60 p-3.5">
      <p className="text-xs text-ink-3">{label}</p>
      <p className="tnum mt-1.5 text-[24px] font-medium leading-none text-ink" style={tone ? { color: tone } : undefined}>
        {value}
      </p>
    </div>
  )
}

function DocSection({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="mt-7 border-t border-line pt-5">
      <h3 className="mb-3 text-[13px] font-medium text-ink">{title}</h3>
      {children}
    </section>
  )
}

function DocTable({ head, children, min = 520 }: { head: { label: string; className?: string }[]; children: ReactNode; min?: number }) {
  return (
    <div className="overflow-x-auto rounded-lg border border-line">
      <table className="w-full text-[13px]" style={{ minWidth: min }}>
        <thead>
          <tr className="border-b border-line bg-white/[0.02] text-left text-xs text-ink-3">
            {head.map((h) => (
              <th key={h.label} className={cn('px-3 py-2 font-normal', h.className)}>{h.label}</th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-line">{children}</tbody>
      </table>
    </div>
  )
}

const Prose = ({ children }: { children: ReactNode }) => <p className="max-w-[68ch] text-[13px] leading-relaxed text-ink-2">{children}</p>

/* ------------------------------------------------------------------ */
/* Report bodies                                                       */
/* ------------------------------------------------------------------ */

function ExecutiveBody() {
  const { settings } = useApp()
  const net = useNet()
  const trend = useTrend()
  const VULNERABILITIES = net.vulns
  const dist = severityDistribution(VULNERABILITIES)
  const classes = assetRiskClasses(net.hosts)
  const CRITICAL_FINDINGS = dist[0].count
  const index = net.graph.riskIndex()
  const top = rankAssets(net, { exploit: settings.weightExploit, exposure: settings.weightExposure, impact: settings.weightImpact }).slice(0, 5)
  const delta = trend.length >= 2 ? Math.round((trend[trend.length - 1].exposure - trend[0].exposure) * 10) / 10 : null
  const actions = [...net.patches].sort((a, b) => priorityScore(net.patches, b) - priorityScore(net.patches, a)).slice(0, 3)
  return (
    <>
      <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
        <Tile label="Risk index" value={index} tone={SEVERITY_COLOR[riskToSeverity(index)]} />
        <Tile label="Network hosts" value={net.hosts.length} />
        <Tile label="Known CVEs matched" value={VULNERABILITIES.length.toLocaleString('en-US')} />
        <Tile label="Critical findings" value={CRITICAL_FINDINGS} tone={SEVERITY_COLOR.critical} />
      </div>

      <DocSection title="Posture">
        <Prose>
          The impact-weighted risk index is {index} out of 100{delta === null ? '' : <>, {delta <= 0 ? 'down' : 'up'} {Math.abs(delta)} points since {trend[0].label}</>}. {CRITICAL_FINDINGS} critical
          findings are open across {classes[0].count} critical-risk hosts. {VULNERABILITIES.filter((v) => v.exploited).length} of the matched CVEs are known to be
          exploited in the wild and should be handled first.{net.vulnAt ? '' : ' No CVE analysis has been run yet, so host risk is estimated from open ports.'}
        </Prose>
      </DocSection>

      <DocSection title="Highest-risk assets">
        <DocTable head={[{ label: 'Asset' }, { label: 'Segment' }, { label: 'Score', className: 'w-[200px]' }]}>
          {top.map(({ asset, score }) => (
            <tr key={asset.id}>
              <td className="px-3 py-2.5 text-ink">{asset.hostname}</td>
              <td className="px-3 py-2.5 text-ink-2">{asset.segment}</td>
              <td className="px-3 py-2.5">
                <div className="flex items-center gap-3">
                  <MiniBar value={score.total} color={SEVERITY_COLOR[riskToSeverity(score.total)]} />
                  <span className="tnum w-9 text-right text-ink">{score.total.toFixed(0)}</span>
                </div>
              </td>
            </tr>
          ))}
        </DocTable>
        <p className="mt-2 text-xs text-ink-3">
          Scored with your risk weights: exploitability {settings.weightExploit}, exposure {settings.weightExposure}, impact {settings.weightImpact}.
        </p>
      </DocSection>

      <DocSection title="Recommended actions">
        <ul className="divide-y divide-line overflow-hidden rounded-lg border border-line">
          {actions.length === 0 && <li className="px-3 py-3 text-[13px] text-ink-3">No patch actions yet. Run a CVE analysis on the Discovery page.</li>}
          {actions.map((p) => (
            <li key={p.id} className="flex items-start justify-between gap-4 px-3 py-2.5">
              <span className="text-[13px] text-ink">{p.title}</span>
              <span className="tnum shrink-0 text-xs text-ink-3">{fmtH(p.cost)} · −{p.reduction} index points</span>
            </li>
          ))}
        </ul>
      </DocSection>
    </>
  )
}

function VulnerabilityBody() {
  const VULNERABILITIES = useNet().vulns
  const bySeverity = (['critical', 'high', 'medium', 'low'] as const).map((s) => ({ s, n: VULNERABILITIES.filter((v) => v.severity === s).length }))
  const byStatus = VULN_STATUSES.map((s) => ({ s, n: VULNERABILITIES.filter((v) => v.status === s).length }))
  const top = [...VULNERABILITIES].sort((a, b) => b.cvss - a.cvss).slice(0, 8)
  return (
    <>
      <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
        {bySeverity.map(({ s, n }) => (
          <Tile key={s} label={SEVERITY_LABEL[s]} value={n} tone={SEVERITY_COLOR[s]} />
        ))}
      </div>

      <DocSection title="Remediation status">
        <ul className="space-y-3">
          {byStatus.map(({ s, n }) => (
            <li key={s} className="grid grid-cols-[110px_1fr_32px] items-center gap-3 text-[13px]">
              <span className="text-ink-2">{s}</span>
              <MiniBar value={(n / Math.max(1, VULNERABILITIES.length)) * 100} color="rgb(var(--accent))" />
              <span className="tnum text-right text-ink">{n}</span>
            </li>
          ))}
        </ul>
        <p className="mt-3 text-xs text-ink-3">Counts cover the {VULNERABILITIES.length} distinct CVEs matched to your hosts. Status is set by you on the Vulnerabilities page.</p>
      </DocSection>

      <DocSection title="Highest CVSS scores">
        <DocTable min={640} head={[{ label: 'CVE' }, { label: 'Vulnerability' }, { label: 'CVSS' }, { label: 'Status' }, { label: 'Assets', className: 'text-right' }]}>
          {top.map((v) => (
            <tr key={v.id}>
              <td className="whitespace-nowrap px-3 py-2.5 font-mono text-xs text-ink">
                <Link to={`/vulnerabilities?cve=${v.cve}`} className="transition hover:text-accent">{v.cve}</Link>
              </td>
              <td className="max-w-[280px] truncate px-3 py-2.5 text-ink">{v.title}</td>
              <td className="px-3 py-2.5"><CvssChip score={v.cvss} /></td>
              <td className="px-3 py-2.5"><StatusPill status={v.status} /></td>
              <td className="tnum px-3 py-2.5 text-right text-ink-2">{v.assets.length}</td>
            </tr>
          ))}
        </DocTable>
      </DocSection>
    </>
  )
}

function PathsBody() {
  const net = useNet()
  const rows = useMemo(() => pathRows(net), [net])
  const tone = { Low: SEVERITY_COLOR.critical, Moderate: SEVERITY_COLOR.medium, High: SEVERITY_COLOR.secure } as const
  return (
    <>
      <Prose>
        Each row is the modelled least-resistance route from the internet to a protected host. Difficulty reflects the average effort an attacker needs per hop, so a
        low difficulty means an easier route. Open the Attack Path Analysis page to compare shortest and highest-impact alternatives.
      </Prose>
      <DocSection title={net.destinationsInferred ? "Routes to your 3 most exposed hosts" : "Routes to critical hosts"}>
        <DocTable min={680} head={[{ label: 'Destination' }, { label: 'Hops', className: 'text-right' }, { label: 'Difficulty' }, { label: 'Path risk', className: 'text-right' }, { label: 'Route' }]}>
          {rows.map(({ dest, path }) => (
            <tr key={dest.id}>
              <td className="whitespace-nowrap px-3 py-2.5 text-ink">{dest.hostname}</td>
              <td className="tnum px-3 py-2.5 text-right text-ink-2">{path.hops}</td>
              <td className="px-3 py-2.5">
                <span className="text-xs font-medium" style={{ color: tone[path.difficulty] }}>{path.difficulty}</span>
              </td>
              <td className="tnum px-3 py-2.5 text-right text-ink">{path.risk}</td>
              <td className="px-3 py-2.5 text-xs text-ink-2">
                <span className="flex flex-wrap items-center gap-x-1 gap-y-0.5">
                  {path.nodes.map((id, i) => (
                    <span key={id} className="inline-flex items-center gap-1">
                      {i > 0 && <ChevronRight className="h-3 w-3 text-ink-3" />}
                      {net.byId[id]?.hostname ?? id}
                    </span>
                  ))}
                </span>
              </td>
            </tr>
          ))}
        </DocTable>
      </DocSection>
    </>
  )
}

function ExposureBody() {
  const net = useNet()
  const SURFACE_EXPOSURE = surfaceExposure(net)
  const SEGMENT_RISK = segmentRisk(net.hosts)
  const max = Math.max(1, ...SURFACE_EXPOSURE.map((s) => s.share))
  return (
    <>
      <DocSection title="Attack surface indicators">
        <ul className="space-y-3.5">
          {SURFACE_EXPOSURE.map((s) => (
            <li key={s.name}>
              <div className="mb-1.5 flex items-baseline justify-between text-[13px]">
                <span className="text-ink">{s.name}</span>
                <span className="tnum text-ink-2">{s.count} <span className="text-ink-3">({s.share}% of hosts)</span></span>
              </div>
              <MiniBar value={(s.share / max) * 100} color="rgb(var(--accent))" />
            </li>
          ))}
        </ul>
      </DocSection>

      <DocSection title="Risk by device group">
        <DocTable min={460} head={[{ label: 'Group' }, { label: 'Hosts', className: 'text-right' }, { label: 'Risk', className: 'text-right' }, { label: 'Rating' }]}>
          {[...SEGMENT_RISK].sort((a, b) => b.risk - a.risk).map((s) => (
            <tr key={s.segment}>
              <td className="px-3 py-2.5 text-ink">{s.segment}</td>
              <td className="tnum px-3 py-2.5 text-right text-ink-2">{s.assets}</td>
              <td className="tnum px-3 py-2.5 text-right text-ink">{s.risk}</td>
              <td className="px-3 py-2.5"><SeverityBadge severity={riskToSeverity(s.risk)} /></td>
            </tr>
          ))}
        </DocTable>
      </DocSection>
    </>
  )
}

function RemediationBody() {
  const net = useNet()
  const r = useMemo(() => remediationPlan(net), [net])
  return (
    <>
      <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
        <Tile label="Time budget" value={fmtH(r.budget)} />
        <Tile label="Planned effort" value={fmtH(r.cost)} />
        <Tile label="Risk index after" value={r.after.toFixed(1)} tone={SEVERITY_COLOR[riskToSeverity(r.after)]} />
        <Tile label="Actions" value={r.plan.length} />
      </div>
      <Prose>
        <span className="mt-4 block">
          Selecting these {r.plan.length} patches lowers the risk index from {r.before} to {r.after.toFixed(1)} for about {fmtH(r.cost)} of analyst time (an estimate). The set maximises total risk
          reduction within the budget. Use Patch Optimization to change the budget or choose your own plan.
        </span>
      </Prose>
      <DocSection title="Patch plan">
        <DocTable min={620} head={[{ label: 'Patch' }, { label: 'Effort', className: 'text-right' }, { label: 'Reduction', className: 'text-right' }, { label: 'Priority', className: 'text-right' }, { label: 'Hours', className: 'text-right' }]}>
          {r.plan.map((p) => (
            <tr key={p.id}>
              <td className="max-w-[300px] px-3 py-2.5 text-ink">{p.title}</td>
              <td className="tnum whitespace-nowrap px-3 py-2.5 text-right text-ink-2">{fmtH(p.cost)}</td>
              <td className="tnum px-3 py-2.5 text-right text-ink-2">−{p.reduction}</td>
              <td className="tnum px-3 py-2.5 text-right text-ink">{priorityScore(net.patches, p)}</td>
              <td className="tnum whitespace-nowrap px-3 py-2.5 text-right text-ink-2">{p.effort} h</td>
            </tr>
          ))}
        </DocTable>
      </DocSection>
      <Link to="/patches" className="btn mt-5 inline-flex">Open Patch Optimization</Link>
    </>
  )
}

const BODY: Record<ReportId, () => JSX.Element> = {
  executive: ExecutiveBody,
  vulnerability: VulnerabilityBody,
  paths: PathsBody,
  exposure: ExposureBody,
  remediation: RemediationBody,
}

/* ------------------------------------------------------------------ */
/* Page                                                                */
/* ------------------------------------------------------------------ */

function ReadyPill({ status }: { status: Meta['status'] }) {
  return (
    <span
      className={cn(
        'inline-flex rounded px-2 py-[3px] text-[11px] font-medium leading-none ring-1 ring-inset',
        status === 'Ready' ? 'bg-sev-secure/10 text-sev-secure ring-sev-secure/30' : 'bg-white/[0.04] text-ink-2 ring-line',
      )}
    >
      {status}
    </span>
  )
}

export default function Reports() {
  const { settings, toast } = useApp()
  const net = useNet()
  const [activeId, setActiveId] = useState<ReportId>('executive')
  const [meta, setMeta] = useState(initialMeta)
  const [busy, setBusy] = useState<ReportId | null>(null)
  const [history, setHistory] = useState<ExportEntry[]>([])
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null)

  useEffect(() => () => void (timer.current && clearTimeout(timer.current)), [])

  const active = REPORTS.find((r) => r.id === activeId) as ReportDef
  const Body = BODY[activeId]
  const generating = busy === activeId

  const regenerate = () => {
    if (busy) return
    setBusy(activeId)
    timer.current = setTimeout(() => {
      setMeta((m) => ({ ...m, [activeId]: { status: 'Ready', generated: new Date().toISOString() } }))
      setBusy(null)
      toast(`${active.title} regenerated`, 'success')
    }, 900)
  }

  const exportAs = (format: 'csv' | 'json') => {
    const data = buildExport(activeId, { exploit: settings.weightExploit, exposure: settings.weightExposure, impact: settings.weightImpact }, net)
    const file = `${active.csvName}.${format}`
    if (format === 'csv') {
      downloadBlob(file, toCsv(data.rows), 'text/csv')
    } else {
      downloadBlob(
        file,
        JSON.stringify({ report: active.title, generatedAt: meta[activeId].generated, dataset: `Live scan of ${net.netLabel}`, ...(data.json as object) }, null, 2),
        'application/json',
      )
    }
    setHistory((h) => [{ id: Date.now(), report: active.title, file, at: new Date().toISOString() }, ...h].slice(0, 6))
    toast(`Exported ${file}`, 'success')
  }

  return (
    <>
      <PageHeader algo={['dijkstra','knapsack']} title="Report Center" subtitle="Preview each report, regenerate it from your latest scan and export the data behind it." />

      <div className="grid grid-cols-[minmax(0,1fr)] gap-4 xl:grid-cols-[360px_minmax(0,1fr)]">
        <div className="space-y-4">
          <Panel>
            <PanelHeader title="Reports" subtitle={`${REPORTS.length} available`} />
            <ul className="space-y-1.5 p-2">
              {REPORTS.map((r) => {
                const selected = r.id === activeId
                const Icon = r.icon
                return (
                  <li key={r.id}>
                    <button
                      onClick={() => setActiveId(r.id)}
                      aria-current={selected ? 'true' : undefined}
                      className={cn(
                        'flex w-full items-start gap-3 rounded-lg border p-3 text-left transition focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-accent/60',
                        selected ? 'border-accent/40 bg-accent/[0.06]' : 'border-transparent hover:bg-white/[0.03]',
                      )}
                    >
                      <span className={cn('mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-md border', selected ? 'border-accent/40 text-accent' : 'border-line text-ink-2')}>
                        <Icon className="h-4 w-4" strokeWidth={1.6} />
                      </span>
                      <span className="min-w-0 flex-1">
                        <span className="flex items-center justify-between gap-2">
                          <span className="truncate text-[13px] font-medium text-ink">{r.title}</span>
                          <ReadyPill status={meta[r.id].status} />
                        </span>
                        <span className="mt-1 block text-xs leading-snug text-ink-2">{r.blurb}</span>
                        <span className="tnum mt-1.5 block text-2xs text-ink-3">Generated {fmtDate(meta[r.id].generated)}</span>
                      </span>
                    </button>
                  </li>
                )
              })}
            </ul>
          </Panel>

          <Panel>
            <PanelHeader title="Export history" subtitle="This session" />
            {history.length === 0 ? (
              <EmptyState title="No exports yet" hint="Use Export CSV or Export JSON on a report and it will be listed here." />
            ) : (
              <ul className="divide-y divide-line">
                {history.map((h) => (
                  <li key={h.id} className="flex items-center justify-between gap-3 px-4 py-2.5">
                    <span className="min-w-0">
                      <span className="block truncate font-mono text-xs text-ink">{h.file}</span>
                      <span className="block truncate text-2xs text-ink-3">{h.report}</span>
                    </span>
                    <span className="tnum shrink-0 text-2xs text-ink-3">{fmtDateTime(h.at)}</span>
                  </li>
                ))}
              </ul>
            )}
          </Panel>
        </div>

        <Panel className="min-w-0">
          <PanelHeader title={active.title} subtitle={`Generated ${fmtDateTime(meta[activeId].generated)}`} actions={<DemoTag>{`Live · ${net.netLabel}`}</DemoTag>} />
          <div className="flex flex-wrap items-center gap-2 border-b border-line px-4 py-3">
            <button className="btn" onClick={regenerate} disabled={busy !== null}>
              <RefreshCw className={cn('h-3.5 w-3.5', generating && 'animate-spin')} strokeWidth={1.8} />
              {generating ? 'Regenerating' : 'Regenerate'}
            </button>
            <button className="btn" onClick={() => exportAs('csv')} disabled={generating}>
              <Download className="h-3.5 w-3.5" strokeWidth={1.8} /> Export CSV
            </button>
            <button className="btn" onClick={() => exportAs('json')} disabled={generating}>
              <FileJson className="h-3.5 w-3.5" strokeWidth={1.8} /> Export JSON
            </button>
          </div>

          <article className="mx-auto w-full max-w-[820px] px-5 py-7 sm:px-8" aria-busy={generating}>
            <h2 className="text-[20px] font-medium leading-tight text-ink">{active.title}</h2>
            <p className="mt-1.5 text-xs text-ink-3">
              Prepared by {settings.displayName} for the {settings.environment} environment on {fmtDate(meta[activeId].generated)}.
            </p>
            <div className="mt-6">
              {generating ? (
                <div className="space-y-4" aria-label="Regenerating report">
                  <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
                    {Array.from({ length: 4 }, (_, i) => <Skeleton key={i} className="h-[76px]" />)}
                  </div>
                  <Skeleton className="h-4 w-2/3" />
                  <Skeleton className="h-[200px]" />
                </div>
              ) : (
                <Body />
              )}
            </div>
            <p className="mt-8 border-t border-line pt-4 text-xs text-ink-3">Built from your scan of {net.netLabel}{net.vulnAt ? ` and the CVE analysis of ${fmtDate(net.vulnAt)}` : '. No CVE analysis has been run, so risk is estimated from open ports'}. Links between devices are inferred unless you edited them; attack paths and simulations are modelled, not observed.</p>
          </article>
        </Panel>
      </div>
    </>
  )
}
