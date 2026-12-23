import { useEffect, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import { PageHeader, Panel, PanelHeader } from '@/components/ui/Panel'
import { useDemo } from '@/context/NetContext'
import { DEMO_LABEL, demoInventory, scanLog, vulnLog } from '@/lib/demo'
import { fmtDateTime } from '@/lib/utils'

type Phase = 'idle' | 'scan' | 'vuln'
const btn = 'rounded-md border border-line px-3 py-1.5 text-[12.5px] text-ink hover:border-accent/50 disabled:cursor-not-allowed disabled:opacity-40'
const btnMain = 'rounded-md border border-accent/60 bg-accent/10 px-3 py-1.5 text-[12.5px] text-accent hover:bg-accent/20 disabled:cursor-not-allowed disabled:opacity-40'

/** Network Discovery in Demo mode: replays a scan and a CVE lookup against the simulated campus lab. */
export default function DemoDiscovery() {
  const demo = useDemo()
  const [phase, setPhase] = useState<Phase>('idle')
  const [pct, setPct] = useState(0)
  const [lines, setLines] = useState<string[]>([])
  const timer = useRef<number | undefined>(undefined)
  const term = useRef<HTMLDivElement>(null)

  useEffect(() => () => window.clearInterval(timer.current), [])
  useEffect(() => { term.current?.scrollTo({ top: term.current.scrollHeight }) }, [lines])

  const play = (script: string[], ms: number, ph: Phase, done: () => void) => {
    window.clearInterval(timer.current)
    setPhase(ph); setLines([]); setPct(0)
    let i = 0
    timer.current = window.setInterval(() => {
      i++
      setLines((l) => [...l, script[i - 1]])
      setPct(Math.round((i / script.length) * 100))
      if (i >= script.length) { window.clearInterval(timer.current); setPhase('idle'); done() }
    }, ms)
  }

  const scan = () => play(scanLog(new Date().toISOString()), 110, 'scan', demo.finishScan)
  const vulns = () => play(vulnLog(), 140, 'vuln', demo.finishVulns)
  const busy = phase !== 'idle'
  const hosts = demo.scannedAt ? demoInventory(demo.scannedAt) : []

  return (
    <>
      <PageHeader title="Network Discovery" subtitle="Demo mode: a simulated campus lab. Run the scan and the CVE lookup, then open any page to see the algorithms work on it." />
      <div role="note" className="mb-4 rounded-xl border border-[#ffaa00]/40 bg-[#ffaa00]/10 px-4 py-3 text-[13px] text-ink-2">
        <p className="text-ink">Why demo mode exists</p>
        <p className="mt-1">Scanning a real network (for example the university) needs written permission from its owner. This demo replays the same steps on invented hosts, so nothing is sent and nothing is touched. Use <b>Exit demo</b> in the top bar for a real scan of your own network.</p>
      </div>

      <Panel>
        <PanelHeader
          title={`Target ${DEMO_LABEL}`}
          subtitle="Step 1: discover hosts and open ports. Step 2: match software versions to known CVEs."
          actions={<>
            <button type="button" className={btnMain} disabled={busy || !!demo.scannedAt} onClick={scan}>1. Run demo scan</button>
            <button type="button" className={btnMain} disabled={busy || !demo.scannedAt || !!demo.vulnAt} onClick={vulns}>2. Find vulnerabilities</button>
            <button type="button" className={btn} disabled={busy} onClick={() => { setLines([]); setPct(0); demo.reset() }}>Reset demo</button>
          </>}
        />
        <div className="p-4">
          <div className="mb-3 h-1.5 w-full overflow-hidden bg-line" aria-label="progress"><div className="h-full bg-accent shadow-neon transition-[width]" style={{ width: `${pct}%` }} /></div>
          <div ref={term} className="h-[300px] overflow-y-auto rounded-md border border-line bg-bg p-3 font-mono text-[11.5px] leading-5 text-ink-2" aria-live="polite">
            {lines.length === 0 && <p className="text-ink-3">{demo.scannedAt ? 'Scan finished. Run step 2, or open a page from the sidebar.' : 'Press "1. Run demo scan" to start.'}</p>}
            {lines.map((l, i) => <div key={i} className={l.startsWith('Nmap scan report') || l.startsWith('[KEV') ? 'text-accent' : undefined}>{l}</div>)}
          </div>
        </div>
      </Panel>

      {hosts.length > 0 && (
        <Panel className="mt-4">
          <PanelHeader title={`${hosts.length} hosts found`} subtitle={`Scanned ${fmtDateTime(demo.scannedAt as string)}${demo.vulnAt ? ' · CVE lookup done' : ''}`} />
          <div className="overflow-x-auto">
            <table className="w-full text-left text-[12px]">
              <thead className="text-2xs uppercase tracking-[0.1em] text-ink-3"><tr>{['IP', 'Host', 'Vendor', 'OS', 'Open ports'].map((h) => <th key={h} className="px-4 py-2 font-normal">{h}</th>)}</tr></thead>
              <tbody>{hosts.map((h) => (
                <tr key={h.ip} className="border-t border-line text-ink-2">
                  <td className="px-4 py-1.5 text-ink">{h.ip}</td><td className="px-4 py-1.5">{h.hostnames[0]}</td><td className="px-4 py-1.5">{h.vendor}</td><td className="px-4 py-1.5">{h.os}</td><td className="px-4 py-1.5">{h.ports.map((p) => p.port).join(', ')}</td>
                </tr>))}</tbody>
            </table>
          </div>
          {demo.vulnAt && (
            <div className="flex flex-wrap gap-2 border-t border-line p-4">
              <span className="mr-2 self-center text-[12px] text-ink-2">Now open:</span>
              {[['/attack-paths', 'Attack Paths (Dijkstra)'], ['/backbone', 'Backbone (Kruskal)'], ['/cyberspace', 'Cyberspace (Dinic)'], ['/patches', 'Patches (Knapsack)'], ['/simulation', 'Simulation']].map(([to, label]) => <Link key={to} to={to} className={btn}>{label}</Link>)}
            </div>
          )}
        </Panel>
      )}
    </>
  )
}
