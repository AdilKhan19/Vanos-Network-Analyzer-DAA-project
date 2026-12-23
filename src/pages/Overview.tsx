import { motion } from 'framer-motion'
import { AlertTriangle, Boxes, ChevronDown, Download, Flame, FlaskConical, Network, Radar, Route, ShieldAlert, ShieldCheck, Siren, type LucideIcon } from 'lucide-react'
import { useMemo, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { Area, AreaChart, CartesianGrid, Cell, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { ExposureField, fieldBounds, fieldPct, type FieldMode } from '@/components/graph/ExposureField'
import { Panel, PanelHeader, PageHeader, DemoTag } from '@/components/ui/Panel'
import { HoloRing } from '@/components/ui/HudDecor'
import { MetricCard } from '@/components/ui/MetricCard'
import { Segmented } from '@/components/ui/Controls'
import { ChartTooltip, CHART, MiniBar, axisProps } from '@/components/ui/Charts'
import { SeverityBadge } from '@/components/ui/Badges'
import { useApp } from '@/context/AppContext'
import { useNet, useTrend } from '@/context/NetContext'
import { assetRiskClasses, severityDistribution } from '@/lib/analytics'
import { SEVERITY_COLOR, SEVERITY_LABEL, cn, downloadBlob, fmtDateTime, fmtNumber, riskToSeverity } from '@/lib/utils'

const EXPOSURE_LABEL: Record<string, string> = {
  critical: 'Critical exposure',
  high: 'High exposure',
  medium: 'Moderate exposure',
  low: 'Low exposure',
  secure: 'Minimal exposure',
}

function MiniGauge({ value, max, label, color, sub }: { value: number; max: number; label: string; color: string; sub: string }) {
  const size = 72
  const stroke = 5
  const r = (size - stroke) / 2
  const c = 2 * Math.PI * r
  const pct = Math.min(1, value / max)
  return (
    <div className="flex flex-col items-center text-center">
      <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} className="-rotate-90" aria-hidden>
        <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke="rgba(0,240,255,0.14)" strokeWidth={stroke} />
        <motion.circle
          cx={size / 2}
          cy={size / 2}
          r={r}
          fill="none"
          stroke={color}
          strokeWidth={stroke}
          strokeLinecap="round"
          strokeDasharray={c}
          initial={{ strokeDashoffset: c }}
          animate={{ strokeDashoffset: c * (1 - pct) }}
          transition={{ duration: 1, ease: [0.22, 1, 0.36, 1] }}
        />
      </svg>
      <p className="mt-2 text-xs text-ink-2">{label}</p>
      <p className="tnum mt-0.5 text-[24px] font-medium leading-none text-ink">
        {fmtNumber(value)}
        <span className="ml-1 text-xs font-normal text-ink-3">/ {sub}</span>
      </p>
    </div>
  )
}

const TOOLBAR: { to: string; label: string; icon: LucideIcon }[] = [
  { to: '/topology', label: 'Open topology', icon: Network },
  { to: '/attack-paths', label: 'Analyse attack paths', icon: Route },
  { to: '/simulation', label: 'Open simulation lab', icon: FlaskConical },
  { to: '/discovery', label: 'Start discovery', icon: Radar },
]

export default function Overview() {
  const { accentHex, toast } = useApp()
  const navigate = useNavigate()
  const net = useNet()
  const trend = useTrend()
  const [mode, setMode] = useState<FieldMode>('exposure')
  const [hoverSev, setHoverSev] = useState<number | null>(null)

  const VULNERABILITIES = net.vulns
  const EVENTS = net.events
  const index = useMemo(() => net.graph.riskIndex(), [net])
  const score = Math.round(100 - index)
  const sev = riskToSeverity(index)
  const prev = trend.length >= 2 ? trend[trend.length - 2] : null
  const scoreDelta = prev ? Math.round((prev.exposure - index) * 10) / 10 : null
  const pct = (now: number, before: number | undefined) => (before === undefined ? undefined : before === 0 ? (now === 0 ? 0 : 100) : Math.round(((now - before) / before) * 1000) / 10)
  const SEVERITY_DISTRIBUTION = useMemo(() => severityDistribution(VULNERABILITIES), [VULNERABILITIES])
  const ASSET_RISK_CLASSES = useMemo(() => assetRiskClasses(net.hosts), [net.hosts])
  const remediated = VULNERABILITIES.filter((v) => v.status === 'Resolved' || v.status === 'Mitigated').length
  const withVulns = net.hosts.filter((h) => h.vulns > 0).length
  const ranked = useMemo(() => [...net.hosts].sort((a, b) => b.risk - a.risk), [net.hosts])
  const hot = ranked.slice(0, 4)
  const TOP_RISK = ranked.slice(0, 6)
  const WATCHLIST = net.destinations
  const bounds = useMemo(() => fieldBounds(net.assets), [net.assets])
  const kev = VULNERABILITIES.find((v) => v.exploited)
  const pathAlerts = useMemo(
    () => net.destinations.map((d) => ({ dest: d, path: net.graph.analysePaths('inet', d.id).resistance })).filter((x) => x.path).sort((a, b) => b.path!.risk - a.path!.risk),
    [net],
  )
  const totalVulns = SEVERITY_DISTRIBUTION.reduce((s, d) => s + d.count, 0)
  const activeSev = hoverSev !== null ? SEVERITY_DISTRIBUTION[hoverSev] : null
  const highRisk = net.hosts.filter((h) => h.risk >= 55).length
  const critCount = SEVERITY_DISTRIBUTION[0].count
  const prevTotal = prev ? prev.critical + prev.high + prev.medium + prev.low : undefined

  const exportSnapshot = () => {
    downloadBlob(
      'vanos-overview-snapshot.json',
      JSON.stringify(
        {
          note: `VANOS live snapshot of ${net.netLabel} (${net.hosts.length} hosts). Risk comes from matched CVEs where an analysis exists, otherwise from open ports.`,
          generated: new Date().toISOString(),
          securityScore: score,
          riskIndex: index,
          kpis: { assets: net.hosts.length, vulnerabilities: totalVulns, criticalFindings: critCount, highRiskAssets: highRisk, attackPaths: pathAlerts.length },
          severityDistribution: SEVERITY_DISTRIBUTION,
          assetRiskClasses: ASSET_RISK_CLASSES,
        },
        null,
        2,
      ),
      'application/json',
    )
    toast('Overview snapshot exported as JSON', 'success')
  }

  return (
    <>
      <PageHeader algo={['dijkstra']}
        title="Intelligence Overview"
        subtitle={`Exposure, vulnerability posture and attack surface of ${net.netLabel}, built from your own scan.`}
        actions={
          <>
            <DemoTag>{`Live · ${net.hosts.length} hosts`}</DemoTag>
            <button className="btn" onClick={exportSnapshot}>
              <Download className="h-3.5 w-3.5" strokeWidth={1.8} />
              Export snapshot
            </button>
            <Link to="/attack-paths" className="btn-primary">
              <Route className="h-3.5 w-3.5" strokeWidth={1.8} />
              Analyse attack paths
            </Link>
          </>
        }
      />

      <div className="grid grid-cols-2 gap-4 md:grid-cols-3 xl:grid-cols-5">
        <MetricCard index={0} label="Network hosts" value={net.hosts.length} icon={Boxes} delta={pct(net.hosts.length, prev?.hosts)} note="First recorded scan" />
        <MetricCard index={1} label="Known CVEs matched" value={totalVulns} icon={ShieldAlert} delta={pct(totalVulns, prevTotal)} tone="#4da6ff" note={net.vulnAt ? 'First recorded analysis' : 'No CVE analysis yet'} />
        <MetricCard index={2} label="Critical findings" value={critCount} icon={Siren} delta={pct(critCount, prev?.critical)} tone={SEVERITY_COLOR.critical} note={net.vulnAt ? 'First recorded analysis' : 'No CVE analysis yet'} />
        <MetricCard index={3} label="High-risk hosts" value={highRisk} icon={Flame} tone={SEVERITY_COLOR.high} note="Risk score 55 or more" />
        <MetricCard index={4} label="Modelled attack paths" value={pathAlerts.length} icon={Route} tone="rgb(var(--accent-2))" note={net.destinationsInferred ? 'To your 3 most exposed hosts' : 'To your critical hosts'} />
      </div>

      {/* Hero: network security posture */}
      <Panel className="hero-glow relative mt-4 overflow-hidden">
        <div className="relative h-[460px]">
          <HoloRing size={440} className="pointer-events-none absolute left-1/2 top-1/2 -translate-x-1/2 -translate-y-1/2 opacity-25" />
          <ExposureField mode={mode} assets={net.assets} className="absolute inset-0 [mask-image:linear-gradient(to_bottom,black_70%,transparent)]" />

          <div className="absolute left-6 top-6 max-w-[320px]">
            <h2 className="neon-text font-display text-[20px] font-semibold uppercase leading-tight tracking-[0.14em] text-ink">Network security posture</h2>
            <p className="mt-1.5 text-xs text-ink-3">Density across the topology plan, derived from your {net.hosts.length} scanned hosts. Re-scan to refresh; this is not live traffic monitoring.</p>
          </div>

          <div className="absolute left-6 top-[140px] rounded-sm border border-accent/30 bg-bg/70 px-4 py-3 backdrop-blur">
            <p className="label">Security score</p>
            <p className="mt-1 flex items-baseline gap-2">
              <span className="tnum neon-text font-display text-[40px] font-bold leading-none text-ink">{score}</span>
              <span className="text-xs text-ink-3">/ 100</span>
              {scoreDelta !== null && (
                <span className={cn('tnum text-xs font-medium', scoreDelta >= 0 ? 'text-sev-secure' : 'text-sev-critical')}>
                  {scoreDelta >= 0 ? '+' : ''}
                  {scoreDelta} vs. previous scan
                </span>
              )}
            </p>
            <p className="mt-2 flex items-center gap-1.5 text-xs" style={{ color: SEVERITY_COLOR[sev] }}>
              <span className="h-1.5 w-1.5 rounded-full" style={{ background: SEVERITY_COLOR[sev] }} />
              {EXPOSURE_LABEL[sev]}
            </p>
          </div>

          <div className="absolute right-6 top-6">
            <Segmented
              layoutId="field-mode"
              value={mode}
              onChange={setMode}
              options={[
                { value: 'exposure', label: 'Exposure' },
                { value: 'vulnerabilities', label: 'Vulnerabilities' },
                { value: 'criticality', label: 'Criticality' },
              ]}
            />
          </div>

          <div className="absolute right-6 top-[92px] hidden w-[132px] flex-col gap-6 rounded-sm border border-accent/30 bg-bg/70 px-4 py-5 backdrop-blur lg:flex">
            <MiniGauge value={remediated} max={Math.max(1, VULNERABILITIES.length)} label="Findings remediated" color={SEVERITY_COLOR.secure} sub={String(VULNERABILITIES.length)} />
            <MiniGauge value={withVulns} max={Math.max(1, net.hosts.length)} label="Hosts with CVEs" color={SEVERITY_COLOR.high} sub={String(net.hosts.length)} />
          </div>

          {hot.map((a) => {
            const p = fieldPct(a, bounds)
            const bad = riskToSeverity(a.risk) === 'critical' || riskToSeverity(a.risk) === 'high'
            const Icon = bad ? AlertTriangle : ShieldCheck
            return (
              <button
                key={a.id}
                onClick={() => navigate(`/topology?node=${a.id}`)}
                title={`${a.hostname} · risk ${a.risk}`}
                aria-label={`${a.hostname}, risk ${a.risk}. Open in topology`}
                style={{ left: `${p.x}%`, top: `${p.y}%` }}
                className="absolute flex h-8 w-8 -translate-x-1/2 -translate-y-1/2 items-center justify-center rounded-full bg-surface-2/90 ring-1 ring-white/10 backdrop-blur transition hover:scale-110 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent"
              >
                <Icon className="h-4 w-4" style={{ color: bad ? SEVERITY_COLOR[riskToSeverity(a.risk)] : SEVERITY_COLOR.secure }} strokeWidth={2} />
              </button>
            )
          })}

          {kev && (
          <button
            onClick={() => navigate(`/vulnerabilities?cve=${kev.cve}`)}
            className="absolute bottom-[88px] left-6 hidden items-center gap-2 rounded-sm bg-surface-2/90 py-1.5 pl-2 pr-3 text-xs text-ink ring-1 ring-sev-critical/50 shadow-alert backdrop-blur transition hover:bg-surface-3 md:flex"
          >
            <span className="flex h-6 w-6 items-center justify-center rounded-full bg-sev-critical/15">
              <AlertTriangle className="h-3.5 w-3.5 text-sev-critical" strokeWidth={2} />
            </span>
            Known-exploited {kev.cve} on {net.byId[kev.assets[0]]?.hostname}
            <ChevronDown className="h-3.5 w-3.5 -rotate-90 text-ink-3" />
          </button>
          )}

          <div className="absolute inset-x-0 bottom-5 flex justify-center">
            <nav aria-label="Quick actions" className="flex items-center gap-1 rounded-sm border border-accent/30 bg-bg/80 p-1 backdrop-blur">
              {TOOLBAR.map((t, i) => (
                <Link
                  key={t.to}
                  to={t.to}
                  title={t.label}
                  aria-label={t.label}
                  className={cn(
                    'flex h-9 w-9 items-center justify-center rounded-sm transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent',
                    i === 0 ? 'bg-accent text-bg shadow-neon' : 'text-ink-2 hover:bg-accent/10 hover:text-accent',
                  )}
                >
                  <t.icon className="h-4 w-4" strokeWidth={1.8} />
                </Link>
              ))}
            </nav>
          </div>
        </div>
      </Panel>

      <div className="mt-4 grid grid-cols-1 gap-4 lg:grid-cols-12">
        <Panel className="lg:col-span-8">
          <PanelHeader title="Threat exposure over time" subtitle="Exposure index at each recorded scan / CVE analysis. Lower is better." />
          {trend.length < 2 ? (
            <p className="px-4 py-20 text-center text-[13px] text-ink-3">One data point so far. Every new scan or CVE analysis adds a point, so the trend builds up as you keep using VANOS. It is stored in this browser.</p>
          ) : (
          <div className="h-[280px] px-2 pb-3 pt-4">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={trend} margin={{ top: 8, right: 16, bottom: 0, left: 0 }}>
                <defs>
                  <linearGradient id="expo" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor={accentHex} stopOpacity={0.35} />
                    <stop offset="100%" stopColor={accentHex} stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid vertical={false} stroke={CHART.grid} />
                <XAxis dataKey="label" {...axisProps} />
                <YAxis {...axisProps} domain={[0, 100]} width={36} />
                <Tooltip content={<ChartTooltip />} cursor={{ stroke: 'rgba(0,240,255,0.5)' }} />
                <Area type="monotone" dataKey="exposure" name="Exposure index" stroke={accentHex} strokeWidth={2} fill="url(#expo)" animationDuration={900} activeDot={{ r: 4, strokeWidth: 0, fill: accentHex }} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
          )}
        </Panel>

        <Panel className="lg:col-span-4">
          <PanelHeader title="Vulnerability severity" subtitle="Known CVEs matched to your hosts" />
          <div className="flex flex-col items-center gap-4 p-4">
            <div className="relative h-[190px] w-[190px]">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={SEVERITY_DISTRIBUTION}
                    dataKey="count"
                    nameKey="severity"
                    innerRadius={62}
                    outerRadius={88}
                    paddingAngle={2}
                    stroke="none"
                    animationDuration={800}
                    onMouseEnter={(_, i) => setHoverSev(i)}
                    onMouseLeave={() => setHoverSev(null)}
                  >
                    {SEVERITY_DISTRIBUTION.map((d, i) => (
                      <Cell key={d.severity} fill={SEVERITY_COLOR[d.severity]} opacity={hoverSev === null || hoverSev === i ? 1 : 0.35} />
                    ))}
                  </Pie>
                </PieChart>
              </ResponsiveContainer>
              <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
                <span className="tnum text-[30px] font-medium leading-none text-ink">{fmtNumber(activeSev?.count ?? totalVulns)}</span>
                <span className="mt-1 text-xs text-ink-2">{activeSev ? SEVERITY_LABEL[activeSev.severity] : 'Total findings'}</span>
              </div>
            </div>
            <ul className="grid w-full grid-cols-2 gap-x-6 gap-y-2">
              {SEVERITY_DISTRIBUTION.map((d, i) => (
                <li key={d.severity} onMouseEnter={() => setHoverSev(i)} onMouseLeave={() => setHoverSev(null)} className="flex items-center justify-between text-[13px]">
                  <span className="flex items-center gap-2 text-ink-2">
                    <span className="h-2 w-2 rounded-sm" style={{ background: SEVERITY_COLOR[d.severity] }} />
                    {SEVERITY_LABEL[d.severity]}
                  </span>
                  <span className="tnum text-ink">{fmtNumber(d.count)}</span>
                </li>
              ))}
            </ul>
          </div>
        </Panel>

        <Panel className="lg:col-span-4">
          <PanelHeader title="Asset risk classification" subtitle={`${net.hosts.length} hosts by risk tier`} />
          <div className="space-y-4 p-4">
            <div className="flex h-2.5 overflow-hidden rounded-full bg-white/[0.06]">
              {ASSET_RISK_CLASSES.map((c) => (
                <motion.div
                  key={c.severity}
                  initial={{ width: 0 }}
                  animate={{ width: `${(c.count / Math.max(1, net.hosts.length)) * 100}%` }}
                  transition={{ duration: 0.8, ease: [0.22, 1, 0.36, 1] }}
                  style={{ background: SEVERITY_COLOR[c.severity] }}
                  title={`${SEVERITY_LABEL[c.severity]}: ${c.count}`}
                />
              ))}
            </div>
            <ul className="space-y-2.5">
              {ASSET_RISK_CLASSES.map((c) => (
                <li key={c.severity} className="flex items-center gap-3 text-[13px]">
                  <span className="h-2 w-2 shrink-0 rounded-sm" style={{ background: SEVERITY_COLOR[c.severity] }} />
                  <span className="w-16 text-ink-2">{SEVERITY_LABEL[c.severity]}</span>
                  <MiniBar value={(c.count / Math.max(1, net.hosts.length)) * 100} color={SEVERITY_COLOR[c.severity]} className="flex-1" />
                  <span className="tnum w-8 text-right text-ink">{c.count}</span>
                </li>
              ))}
            </ul>
          </div>
        </Panel>

        <Panel className="lg:col-span-4">
          <PanelHeader title="Attack path alerts" subtitle={net.destinationsInferred ? "Easiest route from the internet to your 3 most exposed hosts (mark critical hosts on the Cyberspace page)" : "Easiest route from the internet to each critical host"} />
          <ul className="divide-y divide-line">
            {pathAlerts.map(({ dest, path }) => (
              <li key={dest.id}>
                <Link to={`/attack-paths?dest=${dest.id}`} className="flex items-center justify-between gap-3 px-4 py-3 transition hover:bg-white/[0.03]">
                  <span className="min-w-0">
                    <span className="block truncate text-[13px] text-ink">{dest.hostname}</span>
                    <span className="mt-0.5 block text-xs text-ink-3">
                      {path!.hops} hops · {path!.difficulty.toLowerCase()} difficulty
                    </span>
                  </span>
                  <span className="text-right">
                    <span className="tnum block text-[18px] font-medium leading-none" style={{ color: SEVERITY_COLOR[riskToSeverity(path!.risk)] }}>
                      {path!.risk}%
                    </span>
                    <span className="text-2xs text-ink-3">path risk</span>
                  </span>
                </Link>
              </li>
            ))}
          </ul>
        </Panel>

        <Panel className="lg:col-span-4">
          <PanelHeader title="Critical asset watchlist" subtitle={net.destinationsInferred ? "None marked critical yet: showing the most exposed hosts" : "Hosts you marked critical"} />
          <ul className="divide-y divide-line">
            {WATCHLIST.map((a) => {
              const s = riskToSeverity(a.risk)
              return (
                <li key={a.id}>
                  <Link to={`/topology?node=${a.id}`} className="flex items-center gap-3 px-4 py-3 transition hover:bg-white/[0.03]">
                    <span className="min-w-0 flex-1">
                      <span className="block truncate text-[13px] text-ink">{a.hostname}</span>
                      <span className="block truncate font-mono text-[11px] text-ink-3">{a.ip}</span>
                    </span>
                    <span className="w-16 shrink-0">
                      <MiniBar value={a.risk} color={SEVERITY_COLOR[s]} />
                    </span>
                    <span className="tnum w-7 text-right text-[13px]" style={{ color: SEVERITY_COLOR[s] }}>{a.risk}</span>
                  </Link>
                </li>
              )
            })}
          </ul>
        </Panel>

        <Panel className="lg:col-span-6">
          <PanelHeader title="Recent security events" subtitle="Derived from your scans and CVE analysis, not live detections" />
          <ul className="divide-y divide-line">
            {EVENTS.length === 0 && <li className="px-4 py-8 text-center text-xs text-ink-3">Nothing yet. Events appear after a scan and a CVE analysis.</li>}
            {EVENTS.slice(0, 6).map((e) => (
              <li key={e.id} className="flex items-start gap-3 px-4 py-3">
                <span className="mt-1.5 h-2 w-2 shrink-0 rounded-full" style={{ background: SEVERITY_COLOR[e.severity] }} />
                <div className="min-w-0 flex-1">
                  <p className="text-[13px] leading-snug text-ink">{e.title}</p>
                  <p className="mt-0.5 text-xs text-ink-3">
                    {net.byId[e.asset]?.hostname ?? e.asset} · {e.source}
                  </p>
                </div>
                <time className="tnum shrink-0 text-xs text-ink-3">{fmtDateTime(e.time)}</time>
              </li>
            ))}
          </ul>
        </Panel>

        <Panel className="lg:col-span-6">
          <PanelHeader title="Highest-risk network assets" subtitle="Ranked by asset risk score" />
          <div className="overflow-x-auto">
            <table className="w-full text-[13px]">
              <thead>
                <tr className="text-left text-xs text-ink-3">
                  <th className="px-4 py-2.5 font-normal">Asset</th>
                  <th className="px-2 py-2.5 font-normal">Segment</th>
                  <th className="px-2 py-2.5 text-right font-normal">Vulns</th>
                  <th className="px-4 py-2.5 text-right font-normal">Risk</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {TOP_RISK.map((a) => (
                  <tr key={a.id} className="data-row cursor-pointer transition hover:bg-white/[0.03]" onClick={() => navigate(`/topology?node=${a.id}`)}>
                    <td className="px-4 py-2.5">
                      <span className="block text-ink">{a.hostname}</span>
                      <span className="block font-mono text-[11px] text-ink-3">{a.ip}</span>
                    </td>
                    <td className="px-2 py-2.5 text-ink-2">{a.segment}</td>
                    <td className="tnum px-2 py-2.5 text-right text-ink-2">{a.vulns}</td>
                    <td className="px-4 py-2.5 text-right">
                      <SeverityBadge severity={riskToSeverity(a.risk)} className="mr-2" />
                      <span className="tnum text-ink">{a.risk}</span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      </div>
    </>
  )
}
