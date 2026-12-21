import { useCallback, useEffect, useMemo, useState } from 'react'
import { buildLiveNetwork, EMPTY_EDITS, groupNetworks, loadEdits, pickHosts, saveEdits, type LiveBuild, type NetGroup, type TopoEdits } from '@/lib/liveNetwork'
import { scanner, type InventoryHost, type VulnHost } from '@/lib/scannerApi'

export interface LiveSource {
  inventory: InventoryHost[]
  vulns: VulnHost[] | null
  vulnAt: string | null
  edits: TopoEdits
}

export interface LiveState {
  status: 'idle' | 'loading' | 'ready' | 'error'
  error: string | null
  groups: NetGroup[]
  netKey: string | null
  group: NetGroup | null
  hostCount: number
  hosts: InventoryHost[]
  vulnHosts: VulnHost[] | null
  includeOlder: boolean
  edits: TopoEdits
  build: LiveBuild | null
  vulnAt: string | null
  setNet: (key: string) => void
  setIncludeOlder: (v: boolean) => void
  setEdits: (fn: (e: TopoEdits) => TopoEdits) => void
  refresh: () => void
}

/** Loads the scanner inventory (and the latest CVE analysis) and turns one network of it into a graph model. */
export function useLiveNetwork(enabled: boolean, source: LiveSource | null = null): LiveState {
  const [inv, setInv] = useState<InventoryHost[] | null>(null)
  const [vulns, setVulns] = useState<VulnHost[] | null>(null)
  const [vulnAt, setVulnAt] = useState<string | null>(null)
  const [status, setStatus] = useState<LiveState['status']>('idle')
  const [error, setError] = useState<string | null>(null)
  const [pick, setPick] = useState<string | null>(null)
  const [includeOlder, setIncludeOlder] = useState(false)
  const [edits, setEditsRaw] = useState<TopoEdits>(EMPTY_EDITS)
  const [tick, setTick] = useState(0)

  useEffect(() => {
    if (!enabled) return
    if (source) {
      setInv(source.inventory); setVulns(source.vulns); setVulnAt(source.vulnAt); setError(null); setStatus('ready')
      return
    }
    let dead = false
    setStatus('loading')
    ;(async () => {
      try {
        const hosts = await scanner.inventory()
        const job = await scanner.vulnLatest().catch(() => null)
        if (dead) return
        setInv(hosts)
        setVulns(job && job.status === 'done' ? job.hosts : null)
        setVulnAt(job && job.status === 'done' ? job.finishedAt ?? job.startedAt : null)
        setError(null)
        setStatus('ready')
      } catch (e) {
        if (dead) return
        setError((e as Error).message)
        setStatus('error')
      }
    })()
    return () => { dead = true }
  }, [enabled, tick, source])

  const groups = useMemo(() => groupNetworks(inv ?? []), [inv])
  const netKey = pick && groups.some((g) => g.key === pick) ? pick : groups[0]?.key ?? null
  const group = groups.find((g) => g.key === netKey) ?? null

  useEffect(() => {
    const saved = netKey ? loadEdits(netKey) : EMPTY_EDITS
    setEditsRaw(source && saved === EMPTY_EDITS ? source.edits : saved)
  }, [netKey, source?.edits]) // eslint-disable-line react-hooks/exhaustive-deps

  const setEdits = useCallback((fn: (e: TopoEdits) => TopoEdits) => {
    setEditsRaw((prev) => {
      const next = fn(prev)
      if (netKey) saveEdits(netKey, next)
      return next
    })
  }, [netKey])

  const hosts = useMemo(() => (group ? pickHosts(group, includeOlder) : []), [group, includeOlder])
  const build = useMemo(
    () => (netKey && group && hosts.length ? buildLiveNetwork({ netKey, label: group.label, hosts, edits, vulns }) : null),
    [netKey, group, hosts, edits, vulns],
  )

  return { status, error, groups, netKey, group, hostCount: hosts.length, hosts, vulnHosts: vulns, includeOlder, edits, build, vulnAt, setNet: setPick, setIncludeOlder, setEdits, refresh: () => setTick((t) => t + 1) }
}
