import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react'
import { useLiveNetwork, type LiveSource, type LiveState } from '@/hooks/useLiveNetwork'
import { clearDemoEdits, DEMO_EDITS, demoInventory, demoVulns } from '@/lib/demo'
import { deriveNetData, type NetData } from '@/lib/liveData'
import { loadTrend, recordTrend, type TrendPoint } from '@/lib/snapshots'
import type { RemediationStatus } from '@/types'

/**
 * The one source of truth for every page: the hosts from your scanner inventory, the latest CVE analysis, and
 * the links (inferred star + your edits). Pages never read a dataset; they read this.
 */
export interface DemoState { on: boolean; scannedAt: string | null; vulnAt: string | null }
export interface DemoApi extends DemoState {
  setOn: (on: boolean) => void
  finishScan: () => void
  finishVulns: () => void
  reset: () => void
}

interface NetCtx {
  demo: DemoApi
  live: LiveState
  data: NetData | null
  trend: TrendPoint[]
  setVulnStatus: (cve: string, s: RemediationStatus) => void
}

const Ctx = createContext<NetCtx | null>(null)
const STATUS_KEY = 'vanos.vulnstatus.v1'
const DEMO_KEY = 'vanos.demo.v1'
const DEMO_OFF: DemoState = { on: false, scannedAt: null, vulnAt: null }

function loadDemo(): DemoState {
  try { return { ...DEMO_OFF, ...JSON.parse(localStorage.getItem(DEMO_KEY) ?? '{}') } } catch { return DEMO_OFF }
}

function loadStatuses(): Record<string, RemediationStatus> {
  try { return JSON.parse(localStorage.getItem(STATUS_KEY) ?? '{}') } catch { return {} }
}

export function NetProvider({ children }: { children: ReactNode }) {
  const [demoState, setDemoState] = useState<DemoState>(loadDemo)
  const updateDemo = useCallback((fn: (d: DemoState) => DemoState) => {
    setDemoState((prev) => {
      const next = fn(prev)
      try { localStorage.setItem(DEMO_KEY, JSON.stringify(next)) } catch { /* storage unavailable */ }
      return next
    })
  }, [])
  const demo = useMemo<DemoApi>(() => ({
    ...demoState,
    setOn: (on) => updateDemo((d) => ({ ...d, on })),
    finishScan: () => updateDemo((d) => ({ ...d, scannedAt: new Date().toISOString() })),
    finishVulns: () => updateDemo((d) => ({ ...d, vulnAt: new Date().toISOString() })),
    reset: () => { clearDemoEdits(); updateDemo((d) => ({ ...d, scannedAt: null, vulnAt: null })) },
  }), [demoState, updateDemo])
  const source = useMemo<LiveSource | null>(
    () => (demoState.on ? { inventory: demoState.scannedAt ? demoInventory(demoState.scannedAt) : [], vulns: demoState.vulnAt ? demoVulns() : null, vulnAt: demoState.vulnAt, edits: DEMO_EDITS } : null),
    [demoState],
  )
  const live = useLiveNetwork(true, source)
  const [statuses, setStatuses] = useState<Record<string, RemediationStatus>>(loadStatuses)
  const [trend, setTrend] = useState<TrendPoint[]>([])

  const setVulnStatus = useCallback((cve: string, s: RemediationStatus) => {
    setStatuses((prev) => {
      const next = { ...prev, [cve]: s }
      try { localStorage.setItem(STATUS_KEY, JSON.stringify(next)) } catch { /* storage unavailable */ }
      return next
    })
  }, [])

  const data = useMemo(
    () => (live.build && live.group && live.netKey ? deriveNetData(live.build, live.hosts, live.vulnHosts, live.vulnAt, statuses, live.netKey, live.group.label) : null),
    [live.build, live.group, live.netKey, live.hosts, live.vulnHosts, live.vulnAt, statuses],
  )

  // One trend point per scan + CVE analysis, kept in this browser.
  useEffect(() => {
    if (!data) { setTrend([]); return }
    const newest = data.inventory.reduce((m, h) => (h.lastSeen > m ? h.lastSeen : m), '')
    const sev = { critical: 0, high: 0, medium: 0, low: 0 }
    for (const v of data.vulns) if (v.severity in sev) sev[v.severity as keyof typeof sev]++
    setTrend(recordTrend(data.netKey, { t: data.vulnAt ?? newest, key: `${newest}|${data.vulnAt ?? 'none'}`, exposure: data.graph.riskIndex(), hosts: data.hosts.length, ...sev }))
  }, [data?.netKey, data?.vulnAt, data?.inventory]) // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => { if (data) setTrend(loadTrend(data.netKey)) }, [data?.netKey]) // eslint-disable-line react-hooks/exhaustive-deps

  return <Ctx.Provider value={{ demo, live, data, trend, setVulnStatus }}>{children}</Ctx.Provider>
}

function useCtx() {
  const c = useContext(Ctx)
  if (!c) throw new Error('NetProvider missing')
  return c
}

/** The live network. Only call inside <LiveGate>, which guarantees it exists. */
export function useNet(): NetData {
  const { data } = useCtx()
  if (!data) throw new Error('useNet used outside <LiveGate>')
  return data
}
export const useLive = () => useCtx().live
export const useDemo = () => useCtx().demo
export const useNetMaybe = () => useCtx().data
export const useTrend = () => useCtx().trend
export const useVulnStatus = () => useCtx().setVulnStatus
