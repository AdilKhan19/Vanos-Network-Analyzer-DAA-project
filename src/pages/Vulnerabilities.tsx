import { ArrowDown, ArrowUp, ArrowUpDown, ChevronLeft, ChevronRight, Download } from 'lucide-react'
import { useEffect, useMemo, useState, type ReactNode } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { CvssChip, SeverityBadge, StatusPill } from '@/components/ui/Badges'
import { Select, SearchInput } from '@/components/ui/Controls'
import { Drawer } from '@/components/ui/Overlays'
import { EmptyState, PageHeader, Panel } from '@/components/ui/Panel'
import { useApp } from '@/context/AppContext'
import { useNet, useVulnStatus } from '@/context/NetContext'
import { VULN_CATEGORIES, VULN_STATUSES } from '@/lib/liveData'
import { SEVERITY_COLOR, SEVERITY_LABEL, SEVERITY_ORDER, cn, downloadBlob, fmtDate, toCsv } from '@/lib/utils'
import type { RemediationStatus, Severity, Vulnerability } from '@/types'

type SortKey = 'cve' | 'cvss' | 'severity' | 'assets' | 'detected' | 'status'

const COLUMNS: { key: SortKey | null; label: string; className?: string }[] = [
  { key: 'cve', label: 'CVE' },
  { key: null, label: 'Vulnerability' },
  { key: 'cvss', label: 'CVSS' },
  { key: 'severity', label: 'Severity' },
  { key: null, label: 'Category' },
  { key: 'assets', label: 'Affected assets' },
  { key: 'detected', label: 'Detected' },
  { key: 'status', label: 'Status' },
]

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section>
      <h3 className="mb-2 text-[13px] font-medium text-ink">{title}</h3>
      <div className="text-[13px] leading-relaxed text-ink-2">{children}</div>
    </section>
  )
}

function CvssBar({ score }: { score: number }) {
  return (
    <div className="flex gap-[3px]" aria-hidden>
      {Array.from({ length: 10 }, (_, i) => {
        const on = i < Math.floor(score) || (i === Math.floor(score) && score % 1 > 0)
        const c = score >= 9 ? SEVERITY_COLOR.critical : score >= 7 ? SEVERITY_COLOR.high : score >= 4 ? SEVERITY_COLOR.medium : SEVERITY_COLOR.low
        return <span key={i} className="h-1.5 flex-1 rounded-sm" style={{ background: on ? c : 'rgba(255,255,255,0.08)' }} />
      })}
    </div>
  )
}

function Detail({ v, status, onStatus }: { v: Vulnerability; status: RemediationStatus; onStatus: (s: RemediationStatus) => void }) {
  const { byId: ASSET_BY_ID } = useNet()
  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center gap-2">
        <SeverityBadge severity={v.severity} />
        <StatusPill status={status} />
        <span className="rounded-full border border-line px-2.5 py-1 text-xs text-ink-2">{v.category}</span>
        {v.exploited && <span className="rounded-full bg-sev-critical/15 px-2.5 py-1 text-xs text-sev-critical">Known exploited</span>}
      </div>

      <div className="grid grid-cols-3 gap-3">
        <div className="col-span-3 rounded-lg border border-line bg-surface p-4 sm:col-span-1">
          <p className="text-xs text-ink-3">CVSS base score</p>
          <p className="tnum mt-1 text-[34px] font-medium leading-none" style={{ color: SEVERITY_COLOR[v.severity] }}>{v.cvss.toFixed(1)}</p>
          <div className="mt-3"><CvssBar score={v.cvss} /></div>
        </div>
        <div className="rounded-lg border border-line bg-surface p-4">
          <p className="text-xs text-ink-3">EPSS (30 days)</p>
          <p className="tnum mt-1 text-[26px] font-medium leading-none text-ink">{Math.round(v.epss * 100)}%</p>
          <p className="mt-2 text-xs text-ink-3">Chance of exploitation</p>
        </div>
        <div className="rounded-lg border border-line bg-surface p-4">
          <p className="text-xs text-ink-3">Detected</p>
          <p className="mt-1 text-[16px] font-medium leading-tight text-ink">{fmtDate(v.detected)}</p>
          <p className="mt-2 text-xs text-ink-3">{v.service}</p>
        </div>
      </div>

      <Section title="Technical description">{v.description}</Section>
      <Section title="Exploitability">{v.exploitability}</Section>
      <Section title="Potential business impact">{v.impact}</Section>
      <Section title="Affected services">
        <span className="rounded-md border border-line bg-surface px-2 py-1 font-mono text-xs text-ink-2">{v.service}</span>
      </Section>
      <Section title="Recommended remediation">{v.remediation}</Section>

      <Section title="Related network assets">
        <ul className="divide-y divide-line overflow-hidden rounded-lg border border-line">
          {v.assets.map((id) => {
            const a = ASSET_BY_ID[id]
            if (!a) return null
            return (
              <li key={id}>
                <Link to={`/topology?node=${id}`} className="flex items-center justify-between px-3 py-2.5 transition hover:bg-white/[0.04]">
                  <span className="text-ink">{a.hostname}</span>
                  <span className="font-mono text-xs text-ink-3">{a.ip} · {a.segment}</span>
                </Link>
              </li>
            )
          })}
        </ul>
      </Section>

      <Section title="Remediation status">
        <Select
          label="Remediation status"
          value={status}
          onChange={(s) => onStatus(s as RemediationStatus)}
          options={VULN_STATUSES.map((s) => ({ value: s, label: s }))}
          className="max-w-[220px]"
        />
        <p className="mt-2 text-xs text-ink-3">Status changes apply to this browser session only.</p>
      </Section>
    </div>
  )
}

export default function Vulnerabilities() {
  const net = useNet()
  const setVulnStatus = useVulnStatus()
  const VULNERABILITIES = net.vulns
  const ASSET_BY_ID = net.byId
  const { toast } = useApp()
  const [params, setParams] = useSearchParams()
  const [q, setQ] = useState('')
  const [severity, setSeverity] = useState<'all' | Severity>('all')
  const [category, setCategory] = useState('all')
  const [statusFilter, setStatusFilter] = useState<'all' | RemediationStatus>('all')
  const [kevOnly, setKevOnly] = useState(false)
  const [sort, setSort] = useState<{ key: SortKey; dir: 'asc' | 'desc' }>({ key: 'cvss', dir: 'desc' })
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState<'10' | '20' | '50'>('10')
  const [overrides, setOverrides] = useState<Record<string, RemediationStatus>>({})
  const [openId, setOpenId] = useState<string | null>(null)

  const cveParam = params.get('cve')
  useEffect(() => {
    if (!cveParam) return
    const v = VULNERABILITIES.find((x) => x.cve === cveParam)
    if (v) setOpenId(v.id)
  }, [cveParam])

  const statusOf = (v: Vulnerability) => overrides[v.id] ?? v.status

  const counts = useMemo(() => {
    const c: Record<string, number> = { critical: 0, high: 0, medium: 0, low: 0 }
    VULNERABILITIES.forEach((v) => (c[v.severity] += 1))
    return c
  }, [])

  const rows = useMemo(() => {
    const s = q.trim().toLowerCase()
    const list = VULNERABILITIES.filter((v) => {
      if (severity !== 'all' && v.severity !== severity) return false
      if (category !== 'all' && v.category !== category) return false
      if (statusFilter !== 'all' && (overrides[v.id] ?? v.status) !== statusFilter) return false
      if (kevOnly && !v.exploited) return false
      if (!s) return true
      return (
        v.cve.toLowerCase().includes(s) ||
        v.title.toLowerCase().includes(s) ||
        v.assets.some((id) => ASSET_BY_ID[id]?.hostname.toLowerCase().includes(s))
      )
    })
    const dir = sort.dir === 'asc' ? 1 : -1
    const cmp: Record<SortKey, (a: Vulnerability, b: Vulnerability) => number> = {
      cve: (a, b) => a.cve.localeCompare(b.cve),
      cvss: (a, b) => a.cvss - b.cvss,
      severity: (a, b) => SEVERITY_ORDER.indexOf(b.severity) - SEVERITY_ORDER.indexOf(a.severity),
      assets: (a, b) => a.assets.length - b.assets.length,
      detected: (a, b) => a.detected.localeCompare(b.detected),
      status: (a, b) => VULN_STATUSES.indexOf(overrides[a.id] ?? a.status) - VULN_STATUSES.indexOf(overrides[b.id] ?? b.status),
    }
    return [...list].sort((a, b) => cmp[sort.key](a, b) * dir || b.cvss - a.cvss)
  }, [q, severity, category, statusFilter, kevOnly, sort, overrides, VULNERABILITIES, ASSET_BY_ID])

  const size = Number(pageSize)
  const pageCount = Math.max(1, Math.ceil(rows.length / size))
  const current = Math.min(page, pageCount)
  const slice = rows.slice((current - 1) * size, current * size)
  const open = VULNERABILITIES.find((v) => v.id === openId) ?? null

  const resetPage = () => setPage(1)
  const toggleSort = (key: SortKey) => setSort((p) => (p.key === key ? { key, dir: p.dir === 'asc' ? 'desc' : 'asc' } : { key, dir: key === 'cve' ? 'asc' : 'desc' }))

  const exportCsv = () => {
    downloadBlob(
      'vanos-vulnerabilities.csv',
      toCsv(
        rows.map((v) => ({
          cve: v.cve,
          title: v.title,
          cvss: v.cvss,
          severity: SEVERITY_LABEL[v.severity],
          category: v.category,
          affected_assets: v.assets.map((id) => ASSET_BY_ID[id]?.hostname ?? id).join('; '),
          detected: v.detected,
          status: overrides[v.id] ?? v.status,
          known_exploited: v.exploited,
        })),
      ),
      'text/csv',
    )
    toast(`Exported ${rows.length} vulnerabilities to CSV`, 'success')
  }

  const closeDrawer = () => {
    setOpenId(null)
    if (cveParam) {
      params.delete('cve')
      setParams(params, { replace: true })
    }
  }

  if (!VULNERABILITIES.length) {
    return (
      <>
        <PageHeader title="Vulnerability Intelligence" subtitle="CVEs matched to the software versions found on your hosts." />
        <Panel>
          <EmptyState
            title={net.vulnAt ? 'No known CVEs matched' : 'No CVE analysis yet'}
            hint={net.vulnAt ? 'The last analysis found no known vulnerabilities for the software versions detected on your hosts. Hosts without a detected version cannot be matched.' : 'Run "Find vulnerabilities" on the Network Discovery page (use the Standard or Deep scan profile so nmap detects software versions).'}
            action={<Link to="/discovery" className="btn">Open Network Discovery</Link>}
          />
        </Panel>
      </>
    )
  }

  return (
    <>
      <PageHeader
        title="Vulnerability Intelligence"
        subtitle={net.vulnAt ? `CVEs matched to the software versions found on your hosts (analysis of ${fmtDate(net.vulnAt)}). Prioritise by severity, known exploitation and the hosts at risk.` : 'No CVE analysis has been run yet.'}
        actions={
          <button className="btn" onClick={exportCsv}>
            <Download className="h-3.5 w-3.5" strokeWidth={1.8} /> Export CSV
          </button>
        }
      />

      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        {(['critical', 'high', 'medium', 'low'] as const).map((s) => {
          const active = severity === s
          return (
            <button
              key={s}
              onClick={() => {
                setSeverity(active ? 'all' : s)
                resetPage()
              }}
              aria-pressed={active}
              className={cn('panel p-4 text-left transition hover:border-accent/50 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-accent/60', active && 'border-accent/70 shadow-glow')}
            >
              <p className="flex items-center gap-2 text-xs text-ink-2">
                <span className="h-2 w-2 rounded-sm" style={{ background: SEVERITY_COLOR[s] }} />
                {SEVERITY_LABEL[s]}
              </p>
              <p className="tnum mt-2 text-[30px] font-medium leading-none text-ink">{counts[s]}</p>
              <p className="mt-2 text-xs text-ink-3">in the tracked CVE list</p>
            </button>
          )
        })}
      </div>

      <Panel className="mt-4">
        <div className="flex flex-wrap items-center gap-2 border-b border-line px-4 py-3">
          <SearchInput
            value={q}
            onChange={(v) => {
              setQ(v)
              resetPage()
            }}
            placeholder="Search CVE, title or asset"
            className="w-[280px]"
          />
          <Select
            label="Category"
            value={category}
            onChange={(v) => {
              setCategory(v)
              resetPage()
            }}
            className="w-[200px]"
            options={[{ value: 'all', label: 'All categories' }, ...VULN_CATEGORIES.map((c) => ({ value: c, label: c }))]}
          />
          <Select
            label="Status"
            value={statusFilter}
            onChange={(v) => {
              setStatusFilter(v as 'all' | RemediationStatus)
              resetPage()
            }}
            className="w-[160px]"
            options={[{ value: 'all', label: 'All statuses' }, ...VULN_STATUSES.map((s) => ({ value: s, label: s }))]}
          />
          <button
            onClick={() => {
              setKevOnly((v) => !v)
              resetPage()
            }}
            aria-pressed={kevOnly}
            className={cn('chip h-9', kevOnly && 'border-accent bg-accent/15 text-accent shadow-[0_0_12px_-3px_rgba(0,240,255,0.6)] hover:text-accent')}
          >
            Known exploited only
          </button>
          <p className="tnum ml-auto text-xs text-ink-3">{rows.length} of {VULNERABILITIES.length} findings</p>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full min-w-[960px] text-[13px]">
            <thead>
              <tr className="border-b border-line text-left text-xs text-ink-3">
                {COLUMNS.map((c) => {
                  const active = c.key && sort.key === c.key
                  return (
                    <th key={c.label} className="px-4 py-2.5 font-normal" aria-sort={active ? (sort.dir === 'asc' ? 'ascending' : 'descending') : undefined}>
                      {c.key ? (
                        <button onClick={() => toggleSort(c.key as SortKey)} className={cn('inline-flex items-center gap-1 transition hover:text-ink', active && 'text-ink')}>
                          {c.label}
                          {active ? sort.dir === 'asc' ? <ArrowUp className="h-3 w-3" /> : <ArrowDown className="h-3 w-3" /> : <ArrowUpDown className="h-3 w-3 opacity-50" />}
                        </button>
                      ) : (
                        c.label
                      )}
                    </th>
                  )
                })}
              </tr>
            </thead>
            <tbody className="divide-y divide-line">
              {slice.map((v) => (
                <tr
                  key={v.id}
                  tabIndex={0}
                  onClick={() => setOpenId(v.id)}
                  onKeyDown={(e) => e.key === 'Enter' && setOpenId(v.id)}
                  className="data-row cursor-pointer transition hover:bg-white/[0.03] focus-visible:bg-white/[0.04] focus-visible:outline-none"
                >
                  <td className="whitespace-nowrap px-4 py-3 font-mono text-[12px] text-ink">{v.cve}</td>
                  <td className="max-w-[300px] px-4 py-3 text-ink">
                    <span className="block truncate">{v.title}</span>
                    {v.exploited && <span className="text-2xs text-sev-critical">Known exploited</span>}
                  </td>
                  <td className="px-4 py-3"><CvssChip score={v.cvss} /></td>
                  <td className="px-4 py-3"><SeverityBadge severity={v.severity} /></td>
                  <td className="whitespace-nowrap px-4 py-3 text-ink-2">{v.category}</td>
                  <td className="whitespace-nowrap px-4 py-3 text-ink-2">
                    {ASSET_BY_ID[v.assets[0]]?.hostname}
                    {v.assets.length > 1 && <span className="ml-1.5 rounded-full bg-white/[0.06] px-1.5 py-0.5 text-2xs text-ink-2">+{v.assets.length - 1}</span>}
                  </td>
                  <td className="tnum whitespace-nowrap px-4 py-3 text-ink-2">{fmtDate(v.detected)}</td>
                  <td className="px-4 py-3"><StatusPill status={statusOf(v)} /></td>
                </tr>
              ))}
            </tbody>
          </table>
          {rows.length === 0 && (
            <EmptyState
              title="No findings match these filters"
              hint="Clear a filter or search for a different CVE, title or hostname."
              action={
                <button className="btn" onClick={() => { setQ(''); setSeverity('all'); setCategory('all'); setStatusFilter('all'); setKevOnly(false) }}>
                  Clear filters
                </button>
              }
            />
          )}
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-line px-4 py-3 text-xs text-ink-2">
          <div className="flex items-center gap-2">
            Rows per page
            <Select label="Rows per page" value={pageSize} onChange={(v) => { setPageSize(v as '10' | '20' | '50'); resetPage() }} className="h-8 w-[76px] text-xs" options={[{ value: '10', label: '10' }, { value: '20', label: '20' }, { value: '50', label: '50' }]} />
          </div>
          <div className="flex items-center gap-2">
            <span className="tnum">Page {current} of {pageCount}</span>
            <button className="btn h-8 w-8 px-0" aria-label="Previous page" disabled={current === 1} onClick={() => setPage(current - 1)}><ChevronLeft className="h-4 w-4" /></button>
            <button className="btn h-8 w-8 px-0" aria-label="Next page" disabled={current === pageCount} onClick={() => setPage(current + 1)}><ChevronRight className="h-4 w-4" /></button>
          </div>
        </div>
      </Panel>

      <Drawer open={!!open} onClose={closeDrawer} title={open?.title ?? ''} eyebrow={open?.cve} width={560}>
        {open && <Detail v={open} status={statusOf(open)} onStatus={(s) => { setOverrides((o) => ({ ...o, [open.id]: s })); setVulnStatus(open.id, s); toast(`${open.cve} marked ${s}`, 'success') }} />}
      </Drawer>
    </>
  )
}

