import { motion } from 'framer-motion'
import { Download, Info, Play, Square } from 'lucide-react'
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { SearchInput, Segmented, Toggle } from '@/components/ui/Controls'
import { EmptyState, PageHeader, Panel, PanelHeader } from '@/components/ui/Panel'
import { useVulnAnalysis, VulnPanel } from '@/components/VulnPanel'
import { useApp } from '@/context/AppContext'
import { useDemo, useLive } from '@/context/NetContext'
import DemoDiscovery from '@/pages/DemoDiscovery'
import { scanner, type ScannedHost, type ScannerHealth, type ScanJobInfo } from '@/lib/scannerApi'
import { downloadBlob, fmtDateTime, toCsv } from '@/lib/utils'

type ProfileId = 'quick' | 'standard' | 'deep'

const PROFILES: Record<ProfileId, { label: string }> = {
  quick: { label: 'Quick' },
  standard: { label: 'Standard' },
  deep: { label: 'Deep' },
}

const PHASES = ['Host discovery', 'Port scan', 'Service detection', 'Fingerprinting']

const LIVE_BLURB: Record<ProfileId, string> = {
  quick: 'TCP connect scan of the 20 most common ports',
  standard: 'Top 100 ports with service and version detection',
  deep: 'Top 1,000 ports with service and version detection (slow)',
}

/** Turns a real nmap result into the row shape the table already renders. */
function toRow(h: ScannedHost): Host {
  const svc = h.ports.map((p) => (p.product ? `${p.product}${p.version ? ' ' + p.version : ''}` : p.service || String(p.port)))
  return {
    ip: h.ip,
    hostname: h.hostnames[0] ?? '-',
    kind: h.vendor || '-',
    os: h.os || 'Not detected',
    ports: h.ports.map((p) => p.port),
    services: svc.join(', ') || '-',
    mac: h.mac || undefined,
  }
}

interface Host {
  ip: string
  hostname: string
  kind: string
  os: string
  ports: number[]
  services: string
  mac?: string
}

interface HistoryRow {
  id: string
  target: string
  profile: string
  started: string
  duration: string
  hosts: number
  status: string
}

function ipToInt(ip: string) {
  return ip.split('.').reduce((a, o) => a * 256 + Number(o), 0)
}
function intToIp(n: number) {
  return [24, 16, 8, 0].map((s) => Math.floor(n / 2 ** s) % 256).join('.')
}

type Parsed = { ok: true; label: string } | { ok: false; error: string }

/** Quick client-side check; the scanner re-validates everything against its allow-list. */
function parseTarget(raw: string, restrictPrivate: boolean): Parsed {
  const t = raw.trim()
  const m = t.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:\/(\d{1,2}))?$/)
  if (!m) return { ok: false, error: 'Enter an IPv4 address or CIDR range, for example 192.168.1.0/24.' }
  const octets = m.slice(1, 5).map(Number)
  if (octets.some((o) => o > 255)) return { ok: false, error: 'Each octet must be between 0 and 255.' }
  const prefix = m[5] === undefined ? 32 : Number(m[5])
  if (prefix < 16 || prefix > 32) return { ok: false, error: 'Use a prefix between /16 and /32. Larger ranges are not supported.' }
  const [a, b] = octets
  const isPrivate = a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)
  if (restrictPrivate && !isPrivate) {
    return { ok: false, error: 'Only private (RFC 1918) ranges are authorised. Change this under Settings, Scan configuration.' }
  }
  const size = 2 ** (32 - prefix)
  const base = Math.floor(ipToInt(t.split('/')[0]) / size) * size
  return { ok: true, label: prefix === 32 ? intToIp(base) : `${intToIp(base)}/${prefix}` }
}

function LiveDiscovery() {
  const { settings, toast } = useApp()
  const live = useLive()
  const [target, setTarget] = useState('')
  const [profile, setProfile] = useState<ProfileId>('standard')
  const [error, setError] = useState<string | null>(null)
  const [progress, setProgress] = useState(0)
  const [running, setRunning] = useState(false)
  const [results, setResults] = useState<{ label: string; profile: ProfileId; hosts: Host[] } | null>(null)
  const [health, setHealth] = useState<ScannerHealth | 'offline' | null>(null)
  const [liveElapsed, setLiveElapsed] = useState(0)
  const vuln = useVulnAnalysis()
  const [autoVuln, setAutoVuln] = useState(true)
  const [liveScanId, setLiveScanId] = useState<string | null>(null)
  const jobId = useRef<string | null>(null)
  const poll = useRef<ReturnType<typeof setInterval> | null>(null)
  const liveHosts = useRef<Record<string, Host[]>>({})
  const [history, setHistory] = useState<HistoryRow[]>([])
  const [q, setQ] = useState('')
  const startedAt = useRef(0)

  useEffect(() => () => {
    if (poll.current) clearInterval(poll.current)
  }, [])

  const checkHealth = useCallback(async () => {
    setHealth(null)
    try {
      const h = await scanner.health()
      setHealth(h)
      // start from a range the scanner will accept (the network this computer is on, if it is allowed)
      setTarget((t) => t || h.detected.find((d) => h.scopes.includes(d)) || h.scopes[0] || h.detected[0] || '')
    } catch {
      setHealth('offline')
    }
  }, [])

  useEffect(() => { void checkHealth() }, [checkHealth])

  // when a CVE analysis finishes, rebuild every page from the new data
  const vulnDone = vuln.job?.status === 'done'
  useEffect(() => { if (vulnDone) live.refresh() }, [vulnDone]) // eslint-disable-line react-hooks/exhaustive-deps

  const ready = health !== null && health !== 'offline' && health.ok && health.nmapReady

  const phase = Math.min(PHASES.length - 1, Math.floor(progress / 25))

  const finishLive = (j: ScanJobInfo) => {
    if (poll.current) clearInterval(poll.current)
    poll.current = null
    jobId.current = null
    setRunning(false)
    if (j.status === 'done') {
      const hosts = j.hosts.map(toRow)
      const secs = Math.max(1, Math.round(j.elapsedSeconds || (Date.now() - startedAt.current) / 1000))
      liveHosts.current[j.id] = hosts
      setLiveScanId(j.id)
      if (autoVuln && hosts.length > 0) void vuln.start(j.id)
      setResults({ label: j.target, profile: j.profile, hosts })
      setProgress(100)
      setHistory((h) => [
        { id: j.id.slice(0, 8), target: j.target, profile: PROFILES[j.profile].label, started: j.startedAt, duration: `${String(Math.floor(secs / 60)).padStart(2, '0')}m ${String(secs % 60).padStart(2, '0')}s`, hosts: hosts.length, status: 'Completed' },
        ...h,
      ])
      live.refresh()
      toast(`Scan finished: ${hosts.length} host${hosts.length === 1 ? '' : 's'} found on ${j.target}`, 'success')
    } else if (j.status === 'cancelled') {
      setProgress(0)
      toast('Scan cancelled', 'warn')
    } else {
      setProgress(0)
      setError(j.error ?? 'The scan failed.')
    }
  }

  const startLive = async () => {
    const parsed = parseTarget(target, settings.restrictPrivate)
    if (!parsed.ok) {
      setError(parsed.error)
      return
    }
    setError(null)
    setResults(null)
    setProgress(0)
    setLiveElapsed(0)
    vuln.reset()
    setLiveScanId(null)
    setRunning(true)
    startedAt.current = Date.now()
    try {
      const job = await scanner.start(target.trim(), profile)
      jobId.current = job.id
      poll.current = setInterval(async () => {
        try {
          const j = await scanner.get(job.id)
          setProgress(j.progress)
          setLiveElapsed(Math.round((Date.now() - startedAt.current) / 1000))
          if (j.status !== 'running') finishLive(j)
        } catch {
          if (poll.current) clearInterval(poll.current)
          setRunning(false)
          setError('Lost contact with the scanner. Check that "npm run server" is still running.')
        }
      }, 1000)
    } catch (e) {
      setRunning(false)
      setError((e as Error).message)
    }
  }

  const cancel = () => {
    if (jobId.current) void scanner.cancel(jobId.current).catch(() => undefined)
  }

  const loadHistory = (row: HistoryRow) => {
    const key = Object.keys(liveHosts.current).find((k) => k.startsWith(row.id)) ?? ''
    const hosts = liveHosts.current[key]
    if (!hosts) return
    setLiveScanId(key)
    vuln.reset()
    setResults({ label: row.target, profile: 'standard', hosts })
    setQ('')
  }

  const shown = useMemo(() => {
    const s = q.trim().toLowerCase()
    return (results?.hosts ?? []).filter((h) => !s || [h.ip, h.hostname, h.os, h.kind, h.mac ?? ''].some((f) => f.toLowerCase().includes(s)))
  }, [results, q])

  const exportCsv = () => {
    if (!results) return
    downloadBlob(
      'vanos-discovery.csv',
      toCsv(shown.map((h) => ({ ip: h.ip, hostname: h.hostname, vendor: h.kind, mac: h.mac ?? '', os: h.os, open_ports: h.ports.join(' '), services: h.services, source: 'nmap (live scan)' }))),
      'text/csv',
    )
  }

  return (
    <>
      <PageHeader title="Network Discovery" subtitle="Scan your network, watch it progress and review the devices it finds. Every other page is built from these results." />

      <div role="note" className="mb-4 flex items-start gap-3 rounded-xl border border-accent/25 bg-accent/[0.06] px-4 py-3 text-[13px] text-ink-2">
        <Info className="mt-0.5 h-4 w-4 shrink-0 text-accent" strokeWidth={1.7} />
        <p>
          The local scanner sends TCP connection probes from this computer to hosts in the range you enter, and the results are real devices. Scan only networks you own or have written permission to scan.
        </p>
      </div>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        <Panel className="xl:col-span-5">
          <PanelHeader title="Scan configuration" subtitle={settings.restrictPrivate ? 'Limited to private ranges' : 'Private-range restriction is off'} />
          <div className="space-y-5 p-4">
            <p className="text-xs" role="status">
              {health === null && <span className="text-ink-3">Checking scanner...</span>}
              {health === 'offline' && (
                <span className="text-sev-critical">
                  Scanner offline. Start it with <span className="font-mono">npm run server</span>, then{' '}
                  <button className="text-accent hover:underline" onClick={() => void checkHealth()}>check again</button>.
                </span>
              )}
              {health && health !== 'offline' && !health.nmapReady && <span className="text-sev-high">Scanner is running but nmap was not found. Install nmap and restart the server.</span>}
              {health && health !== 'offline' && health.nmapReady && (
                <span className="text-sev-secure">Scanner online · nmap {health.nmap} · scope {health.scopes.join(', ') || 'none'}</span>
              )}
            </p>

            <label className="block">
              <span className="mb-1.5 block text-xs text-ink-2">Target IP address or authorised range</span>
              <input
                className="field font-mono"
                value={target}
                onChange={(e) => {
                  setTarget(e.target.value)
                  setError(null)
                }}
                disabled={running}
                placeholder="192.168.1.0/24"
                aria-invalid={!!error}
                aria-describedby="target-error"
              />
              <span id="target-error" className="mt-1.5 block min-h-[18px] text-xs text-sev-critical" role="alert">{error}</span>
            </label>

            <div>
              <span className="mb-1.5 block text-xs text-ink-2">Scan profile</span>
              <Segmented value={profile} onChange={setProfile} layoutId="scan-profile" options={(Object.keys(PROFILES) as ProfileId[]).map((p) => ({ value: p, label: PROFILES[p].label }))} />
              <p className="mt-2 text-xs text-ink-3">{LIVE_BLURB[profile]}.</p>
            </div>

            <p className="rounded-lg border border-line px-3 py-2.5 text-xs text-ink-3">
              The profile decides what runs. Run the scanner as administrator for better host discovery on your local network (ARP). Use Standard or Deep so nmap detects software versions; without versions no CVEs can be matched.
            </p>
            <Toggle checked={autoVuln} onChange={setAutoVuln} label="Find vulnerabilities after the scan" description="Looks up each detected software version in NVD, CISA KEV and EPSS (needs internet)" />

            <div className="flex items-center gap-2">
              {running ? (
                <button className="btn" onClick={cancel}><Square className="h-3.5 w-3.5" /> Cancel scan</button>
              ) : (
                <button className="btn-primary" onClick={() => void startLive()} disabled={!ready || !target.trim()}>
                  <Play className="h-3.5 w-3.5" /> Start scan
                </button>
              )}
            </div>
          </div>
        </Panel>

        <Panel className="xl:col-span-7">
          <PanelHeader title="Progress" subtitle={running ? PHASES[phase] : results ? 'Scan complete' : 'Idle'} />
          <div className="p-4">
            <div className="flex items-end justify-between">
              <p className="tnum text-[40px] font-medium leading-none text-ink">{Math.round(progress)}<span className="text-lg text-ink-3">%</span></p>
              <p className="tnum text-xs text-ink-3">{running ? `${liveElapsed}s elapsed` : results ? 'Finished' : 'Not started'}</p>
            </div>
            <div className="mt-4 h-2 overflow-hidden rounded-full bg-white/[0.06]">
              <motion.div className="h-full rounded-full bg-accent" animate={{ width: `${progress}%` }} transition={{ duration: 0.1, ease: 'linear' }} />
            </div>
            <ol className="mt-5 grid grid-cols-2 gap-3 md:grid-cols-4">
              {PHASES.map((p, i) => {
                const done = results ? true : progress > (i + 1) * 25
                const current = running && i === phase
                return (
                  <li key={p} className={`rounded-lg border px-3 py-2.5 text-xs ${current ? 'border-accent/50 bg-accent/[0.07] text-ink' : done ? 'border-line text-ink-2' : 'border-line text-ink-3'}`}>
                    <p>{p}</p>
                    <p className="mt-1 text-2xs text-ink-3">{current ? 'Running' : done ? 'Done' : 'Waiting'}</p>
                  </li>
                )
              })}
            </ol>
          </div>
        </Panel>
      </div>

      <Panel className="mt-4">
        <PanelHeader
          title="Discovered assets"
          subtitle={results ? `${results.hosts.length} host${results.hosts.length === 1 ? '' : 's'} found on ${results.label}` : 'Results appear here after a scan'}
          actions={
            results && (
              <>
                <SearchInput value={q} onChange={setQ} placeholder="Filter results" className="w-[200px]" />
                <button className="btn h-9 px-3" onClick={exportCsv}><Download className="h-3.5 w-3.5" /> CSV</button>
              </>
            )
          }
        />
        {results ? (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[760px] text-[13px]">
              <thead>
                <tr className="border-b border-line text-left text-xs text-ink-3">
                  {['IP address', 'Hostname', 'Vendor', 'Operating system', 'Open ports', 'Services'].map((h) => (
                    <th key={h} className="px-4 py-2.5 font-normal">{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {shown.map((h) => (
                  <tr key={h.ip} className="data-row transition hover:bg-white/[0.03]">
                    <td className="px-4 py-2.5 font-mono text-[12px] text-ink">{h.ip}</td>
                    <td className="px-4 py-2.5 text-ink">{h.hostname}</td>
                    <td className="px-4 py-2.5 text-ink-2">{h.kind}</td>
                    <td className="px-4 py-2.5 text-ink-2">{h.os}</td>
                    <td className="px-4 py-2.5 font-mono text-[12px] text-ink-2">{h.ports.join(', ')}</td>
                    <td className="px-4 py-2.5 text-ink-2">{h.services}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {shown.length === 0 && <EmptyState title="No hosts match" hint="Try a different IP, hostname or operating system." />}
          </div>
        ) : (
          <EmptyState title="No scan results yet" hint="Check the range above and press Start scan." />
        )}
      </Panel>

      <VulnPanel scanId={liveScanId} vuln={vuln} hasResults={!!results && results.hosts.length > 0} />

      <Panel className="mt-4">
        <PanelHeader title="Scan history" subtitle="Scans started from this page in this session. The full inventory of every host ever seen is kept by the scanner." />
        {history.length === 0 ? (
          <EmptyState title="No scans in this session" hint="Scans you start here are listed with a link back to their results." />
        ) : (
        <div className="overflow-x-auto">
          <table className="w-full min-w-[700px] text-[13px]">
            <thead>
              <tr className="border-b border-line text-left text-xs text-ink-3">
                {['Scan', 'Target', 'Profile', 'Started', 'Duration', 'Hosts', 'Status', ''].map((h, i) => (
                  <th key={i} className="px-4 py-2.5 font-normal">{h}</th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-line">
              {history.map((r) => (
                <tr key={r.id + r.started} className="data-row transition hover:bg-white/[0.03]">
                  <td className="px-4 py-2.5 font-mono text-[12px] text-ink">{r.id}</td>
                  <td className="px-4 py-2.5 font-mono text-[12px] text-ink-2">{r.target}</td>
                  <td className="px-4 py-2.5 text-ink-2">{r.profile}</td>
                  <td className="tnum px-4 py-2.5 text-ink-2">{fmtDateTime(r.started)}</td>
                  <td className="tnum px-4 py-2.5 text-ink-2">{r.duration}</td>
                  <td className="tnum px-4 py-2.5 text-ink">{r.hosts}</td>
                  <td className="px-4 py-2.5 text-ink-2">{r.status}</td>
                  <td className="px-4 py-2.5 text-right"><button className="text-xs text-accent hover:underline" onClick={() => loadHistory(r)}>View results</button></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        )}
      </Panel>
    </>
  )
}

export default function Discovery() {
  const demo = useDemo()
  return demo.on ? <DemoDiscovery /> : <LiveDiscovery />
}
