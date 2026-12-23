import { ChevronDown, ShieldAlert, Square } from 'lucide-react'
import { useCallback, useEffect, useRef, useState } from 'react'
import { EmptyState, Panel, PanelHeader } from '@/components/ui/Panel'
import { scanner, type Priority, type VulnHost, type VulnJobInfo } from '@/lib/scannerApi'
import { downloadBlob, toCsv } from '@/lib/utils'

/** Runs a vulnerability analysis on the server and polls it until it finishes. */
export function useVulnAnalysis() {
  const [job, setJob] = useState<VulnJobInfo | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const timer = useRef<ReturnType<typeof setInterval> | null>(null)
  const id = useRef<string | null>(null)

  const stop = () => {
    if (timer.current) clearInterval(timer.current)
    timer.current = null
  }
  useEffect(() => stop, [])

  const start = useCallback(async (scanId: string) => {
    stop()
    setError(null)
    setJob(null)
    setBusy(true)
    try {
      const { id: jobId } = await scanner.vulnStart(scanId)
      id.current = jobId
      timer.current = setInterval(async () => {
        try {
          const j = await scanner.vulnGet(jobId)
          setJob(j)
          if (j.status !== 'running') {
            stop()
            setBusy(false)
            if (j.status === 'error') setError(j.error ?? 'The analysis failed.')
          }
        } catch {
          stop()
          setBusy(false)
          setError('Lost contact with the scanner. Check that "npm run server" is still running.')
        }
      }, 1500)
    } catch (e) {
      setBusy(false)
      setError((e as Error).message)
    }
  }, [])

  const cancel = () => { if (id.current) void scanner.vulnCancel(id.current).catch(() => undefined) }
  const reset = () => { stop(); setJob(null); setError(null); setBusy(false) }
  return { job, error, busy, start, cancel, reset }
}

const PRIORITY_STYLE: Record<Priority, string> = {
  urgent: 'border-sev-critical/60 bg-sev-critical/15 text-sev-critical',
  high: 'border-sev-high/60 bg-sev-high/15 text-sev-high',
  medium: 'border-sev-medium/50 bg-sev-medium/10 text-sev-medium',
  low: 'border-sev-low/50 bg-sev-low/10 text-sev-low',
}
const SEV_TEXT = { critical: 'text-sev-critical', high: 'text-sev-high', medium: 'text-sev-medium', low: 'text-sev-low', none: 'text-ink-3' } as const

function Chip({ p }: { p: Priority }) {
  return <span className={`inline-block rounded border px-1.5 py-0.5 text-[10px] uppercase tracking-wide ${PRIORITY_STYLE[p]}`}>{p}</span>
}

function HostCard({ h }: { h: VulnHost }) {
  const [open, setOpen] = useState(h.counts.kev > 0 || h.counts.critical > 0)
  const total = h.services.reduce((n, s) => n + s.findings.length, 0)
  return (
    <div className="border-b border-line last:border-0">
      <button className="flex w-full items-center gap-3 px-4 py-3 text-left transition hover:bg-white/[0.03]" onClick={() => setOpen(!open)} aria-expanded={open}>
        <ChevronDown className={`h-4 w-4 shrink-0 text-ink-3 transition ${open ? '' : '-rotate-90'}`} />
        <span className="font-mono text-[13px] text-ink">{h.ip}</span>
        <span className="truncate text-xs text-ink-3">{h.hostnames[0] ?? ''}</span>
        <span className="ml-auto flex items-center gap-3 text-xs">
          {h.counts.kev > 0 && <span className="text-sev-critical">{h.counts.kev} actively exploited</span>}
          <span className="tnum text-ink-2">{total} CVE{total === 1 ? '' : 's'}</span>
          <span className="tnum w-10 text-right text-ink">{h.score}</span>
        </span>
      </button>
      {open && (
        <div className="space-y-4 px-4 pb-4 pl-11">
          {h.services.map((s) => (
            <div key={`${s.port}/${s.protocol}`}>
              <p className="text-xs text-ink-2">
                <span className="font-mono text-ink">{s.port}/{s.protocol}</span> {s.product} {s.version}
                <span className="ml-2 font-mono text-[11px] text-ink-3">{s.cpe.replace('cpe:2.3:a:', '')}</span>
              </p>
              {s.findings.length === 0 ? (
                <p className="mt-1 text-xs text-sev-secure">No known CVEs matched this version.</p>
              ) : (
                <ul className="mt-1.5 space-y-2">
                  {s.findings.slice(0, 12).map((f) => (
                    <li key={f.id} className="text-[12px] leading-relaxed">
                      <div className="flex flex-wrap items-center gap-2">
                        <Chip p={f.priority} />
                        <a className="font-mono text-accent hover:underline" href={`https://nvd.nist.gov/vuln/detail/${f.id}`} target="_blank" rel="noopener noreferrer">{f.id}</a>
                        <span className={`tnum ${SEV_TEXT[f.severity]}`}>CVSS {f.cvss ?? 'n/a'}</span>
                        {f.epss !== null && <span className="tnum text-ink-3">EPSS {(f.epss * 100).toFixed(1)}%</span>}
                        {f.kev && <span className="text-sev-critical">CISA KEV{f.kevDue ? ` · fix by ${f.kevDue}` : ''}{f.ransomware ? ' · ransomware' : ''}</span>}
                      </div>
                      <p className="mt-0.5 text-ink-3">{f.summary}</p>
                    </li>
                  ))}
                  {s.findings.length > 12 && <li className="text-xs text-ink-3">+ {s.findings.length - 12} more in the CSV export</li>}
                </ul>
              )}
            </div>
          ))}
          {h.unmatchedPorts.length > 0 && (
            <p className="text-xs text-ink-3">Not checked (no software version detected): ports {h.unmatchedPorts.join(', ')}.</p>
          )}
        </div>
      )}
    </div>
  )
}

export function VulnPanel({ scanId, vuln, hasResults }: { scanId: string | null; vuln: ReturnType<typeof useVulnAnalysis>; hasResults: boolean }) {
  const { job, error, busy } = vuln
  const hosts = job?.hosts ?? []
  const totals = hosts.reduce((t, h) => ({ cves: t.cves + h.services.reduce((n, s) => n + s.findings.length, 0), kev: t.kev + h.counts.kev, crit: t.crit + h.counts.critical }), { cves: 0, kev: 0, crit: 0 })

  const exportCsv = () => {
    const rows = hosts.flatMap((h) => h.services.flatMap((s) => s.findings.map((f) => ({
      host: h.ip, port: s.port, software: `${s.product} ${s.version}`.trim(), cve: f.id, priority: f.priority, cvss: f.cvss ?? '', severity: f.severity,
      epss: f.epss ?? '', cisa_kev: f.kev ? 'yes' : 'no', kev_due: f.kevDue, ransomware: f.ransomware ? 'yes' : 'no', summary: f.summary,
    }))))
    downloadBlob('vanos-vulnerabilities.csv', toCsv(rows), 'text/csv')
  }

  return (
    <Panel className="mt-4">
      <PanelHeader
        title="Vulnerabilities"
        subtitle={busy ? `${job?.phase ?? 'Starting'} · ${job?.progress ?? 0}%` : job?.status === 'done' ? `${totals.cves} known CVEs across ${hosts.length} hosts · ${totals.kev} actively exploited` : 'Matches detected software versions against NVD, CISA KEV and EPSS'}
        actions={
          busy ? (
            <button className="btn h-9 px-3" onClick={vuln.cancel}><Square className="h-3.5 w-3.5" /> Cancel</button>
          ) : (
            <>
              {hosts.length > 0 && <button className="btn h-9 px-3" onClick={exportCsv}>CSV</button>}
              <button className="btn-primary h-9 px-3" disabled={!scanId || !hasResults} onClick={() => scanId && void vuln.start(scanId)}>
                <ShieldAlert className="h-3.5 w-3.5" /> {job ? 'Analyse again' : 'Find vulnerabilities'}
              </button>
            </>
          )
        }
      />
      {error && <p role="alert" className="border-b border-line px-4 py-3 text-[13px] text-sev-critical">{error}</p>}
      {busy && (
        <div className="px-4 pt-3">
          <div className="h-1.5 overflow-hidden rounded-full bg-white/[0.06]"><div className="h-full rounded-full bg-accent transition-all" style={{ width: `${job?.progress ?? 0}%` }} /></div>
          <p className="mt-2 text-xs text-ink-3">Without an NVD API key, lookups are limited to about one every 6 seconds, so large networks take a few minutes. Results are cached for a week.</p>
        </div>
      )}
      {job && job.warnings.length > 0 && <p className="px-4 py-2 text-xs text-sev-high">{job.warnings.join(' · ')}</p>}
      {hosts.length > 0 ? (
        <div>
          <p className="border-b border-line px-4 py-2 text-xs text-ink-3">
            Matches are by software version, so they are possible issues, not confirmed ones. Linux distributions often patch without changing the version number, which can cause false positives.
          </p>
          {hosts.map((h) => <HostCard key={h.ip} h={h} />)}
        </div>
      ) : (
        !busy && <EmptyState title={job?.status === 'done' ? 'No versioned services to check' : 'No analysis yet'} hint={job?.status === 'done' ? 'Run a Standard or Deep scan so nmap can read software versions.' : hasResults ? 'Press Find vulnerabilities to check the hosts above.' : 'Run a live scan first.'} />
      )}
    </Panel>
  )
}
