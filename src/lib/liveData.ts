import { createGraph, type Graph } from '@/lib/graph'
import type { LiveBuild } from '@/lib/liveNetwork'
import type { NetModel } from '@/lib/network'
import type { InventoryHost, VulnFinding, VulnHost } from '@/lib/scannerApi'
import { cvssToSeverity } from '@/lib/utils'
import type { Asset, Patch, RemediationStatus, SecurityEvent, Severity, Vulnerability } from '@/types'

/**
 * Everything the pages show, derived from the real scan (inventory) and the real CVE analysis.
 * Nothing here is invented: fields with no real source are either left out or are documented estimates.
 */
export interface NetData {
  model: NetModel
  /** All nodes, including the "internet" node. */
  assets: Asset[]
  /** Real hosts (and devices you added), without the internet node. */
  hosts: Asset[]
  byId: Record<string, Asset>
  links: NetModel['links']
  graph: Graph
  /** Assets treated as attack targets: the ones you marked critical, or else the three highest-exposure hosts. */
  destinations: Asset[]
  destinationsInferred: boolean
  vulns: Vulnerability[]
  patches: Patch[]
  events: SecurityEvent[]
  inventory: InventoryHost[]
  gateway: string
  netKey: string
  netLabel: string
  /** When the CVE analysis finished, or null when none has been run. */
  vulnAt: string | null
  matched: number
  estimated: number
}

export const VULN_CATEGORIES = ['Remote Code Execution', 'Privilege Escalation', 'Authentication Bypass', 'Injection', 'Information Disclosure', 'Denial of Service', 'Other'] as const
export const VULN_STATUSES: RemediationStatus[] = ['Open', 'In Progress', 'Mitigated', 'Resolved']

/** Best-effort class from the CVE description (keyword rules; "Other" when nothing fits). */
export function classifyVuln(text: string): string {
  const t = text.toLowerCase()
  if (/(privilege|elevat)/.test(t)) return 'Privilege Escalation'
  if (/(authentication bypass|bypass.{0,30}authenticat|without authenticat|unauthenticated.{0,40}(access|admin|create))/.test(t)) return 'Authentication Bypass'
  if (/(sql injection|command injection|code injection|injection)/.test(t)) return 'Injection'
  if (/(remote code|execute arbitrary|code execution|arbitrary code|rce|buffer overflow|heap overflow|use[- ]after[- ]free)/.test(t)) return 'Remote Code Execution'
  if (/(denial of service|crash|infinite loop|resource exhaustion|dos\b)/.test(t)) return 'Denial of Service'
  if (/(disclos|leak|read.{0,20}(memory|files?)|expos|information)/.test(t)) return 'Information Disclosure'
  return 'Other'
}

const PRIORITY_WEIGHT: Record<string, number> = { urgent: 40, high: 15, medium: 5, low: 1 }

const firstSentence = (s: string, max = 96) => {
  const one = s.replace(/\s+/g, ' ').trim().split(/(?<=[.!?])\s/)[0] ?? s
  return one.length > max ? `${one.slice(0, max - 1)}…` : one
}

export function deriveVulns(vulnHosts: VulnHost[], hostByIp: Record<string, Asset>, detected: string, statuses: Record<string, RemediationStatus>): Vulnerability[] {
  const map = new Map<string, { f: VulnFinding; assets: Set<string>; services: Set<string> }>()
  for (const vh of vulnHosts) {
    if (!hostByIp[vh.ip]) continue
    for (const s of vh.services) {
      for (const f of s.findings) {
        const cur = map.get(f.id) ?? { f, assets: new Set<string>(), services: new Set<string>() }
        if ((f.cvss ?? 0) > (cur.f.cvss ?? 0)) cur.f = f
        cur.assets.add(vh.ip)
        cur.services.add(`${s.product || s.service || s.port}${s.version ? ' ' + s.version : ''}`)
        map.set(f.id, cur)
      }
    }
  }
  return [...map.values()]
    .map(({ f, assets, services }): Vulnerability => {
      const cvss = f.cvss ?? 0
      const ips = [...assets].sort()
      const names = ips.map((ip) => hostByIp[ip].hostname)
      const epss = f.epss ?? 0
      const bits = [
        f.kev ? `Listed in CISA's Known Exploited Vulnerabilities catalogue${f.kevDue ? ` (remediation due ${f.kevDue})` : ''}${f.ransomware ? ', used in ransomware campaigns' : ''}.` : 'Not in the CISA KEV catalogue.',
        f.epss !== null ? `EPSS exploitation probability ${(epss * 100).toFixed(1)}%${f.epssPercentile !== null ? ` (percentile ${(f.epssPercentile * 100).toFixed(0)})` : ''}.` : 'No EPSS score available.',
        f.vector ? `CVSS vector ${f.vector}.` : '',
      ]
      return {
        id: f.id,
        cve: f.id,
        title: firstSentence(f.summary) || f.id,
        cvss,
        severity: cvss ? cvssToSeverity(cvss) : 'low',
        category: classifyVuln(f.summary),
        assets: ips,
        service: [...services].join(', '),
        detected,
        status: statuses[f.id] ?? 'Open',
        epss,
        exploited: f.kev,
        description: f.summary,
        exploitability: bits.filter(Boolean).join(' '),
        impact: `Affects ${ips.length} host${ips.length === 1 ? '' : 's'}: ${names.slice(0, 6).join(', ')}${names.length > 6 ? ` and ${names.length - 6} more` : ''}.`,
        remediation: `Update ${[...services].join(', ')} to a release that fixes ${f.id} (check the vendor advisory and the NVD entry), then re-scan to confirm.`,
      }
    })
    .sort((a, b) => Number(b.exploited) - Number(a.exploited) || b.cvss - a.cvss || a.cve.localeCompare(b.cve))
}

/** One candidate patch per vulnerable service on a host. Effort is an estimate (hours); the risk reduction is computed from the real score. */
export function derivePatches(vulnHosts: VulnHost[], hosts: Asset[], graph: Graph): Patch[] {
  const hostByIp = Object.fromEntries(hosts.map((h) => [h.id, h]))
  const base = graph.riskIndex()
  const out: Patch[] = []
  for (const vh of vulnHosts) {
    const a = hostByIp[vh.ip]
    if (!a) continue
    const raw = vh.services.reduce((n, s) => n + s.findings.reduce((m, f) => m + (PRIORITY_WEIGHT[f.priority] ?? 1), 0), 0)
    for (const s of vh.services) {
      if (!s.findings.length) continue
      const svc = s.findings.reduce((m, f) => m + (PRIORITY_WEIGHT[f.priority] ?? 1), 0)
      const after = Math.min(100, Math.max(0, raw - svc))
      const reduction = Math.round((base - graph.riskIndex({ [a.id]: after })) * 100) / 100
      const kev = s.findings.some((f) => f.kev)
      const effort = 1 + Math.ceil(s.findings.length / 2) + (kev ? 1 : 0)
      out.push({
        id: `p:${vh.ip}:${s.port}`,
        title: `Update ${s.product || s.service || `port ${s.port}`}${s.version ? ' ' + s.version : ''} on ${a.hostname}`,
        cves: s.findings.map((f) => f.id),
        assets: [a.id],
        cost: effort,
        reduction: Math.max(0.01, reduction),
        effort,
      })
    }
  }
  return out.sort((x, y) => y.reduction / y.cost - x.reduction / x.cost)
}

export function deriveEvents(vulnHosts: VulnHost[], hosts: Asset[], inventory: InventoryHost[], vulnAt: string | null): SecurityEvent[] {
  const ev: SecurityEvent[] = []
  const byIp = Object.fromEntries(hosts.map((h) => [h.id, h]))
  if (vulnAt) {
    for (const vh of vulnHosts) {
      const a = byIp[vh.ip]
      const kev = vh.services.flatMap((s) => s.findings).filter((f) => f.kev)
      if (!a || !kev.length) continue
      ev.push({ id: `kev:${vh.ip}`, time: vulnAt, severity: 'critical', title: `${kev.length === 1 ? `Known-exploited ${kev[0].id}` : `${kev.length} known-exploited CVEs`} matched on ${a.hostname}`, asset: a.id, source: 'Vulnerability correlation' })
    }
  }
  const newest = inventory.reduce((m, h) => (h.firstSeen > m ? h.firstSeen : m), '')
  const cutoff = newest ? new Date(new Date(newest).getTime() - 24 * 3600_000).toISOString() : ''
  for (const h of inventory) {
    if (!cutoff || h.firstSeen < cutoff || !byIp[h.ip]) continue
    ev.push({ id: `new:${h.ip}`, time: h.firstSeen, severity: 'low', title: `New host discovered: ${byIp[h.ip].hostname}`, asset: h.ip, source: 'Discovery' })
  }
  return ev.sort((a, b) => (a.time < b.time ? 1 : a.time > b.time ? -1 : 0)).slice(0, 12)
}

export function deriveNetData(build: LiveBuild, inventory: InventoryHost[], vulnHosts: VulnHost[] | null, vulnAt: string | null, statuses: Record<string, RemediationStatus>, netKey: string, netLabel: string): NetData {
  const model = build.model
  const hosts = model.assets.filter((a) => a.id !== 'inet')
  const graph = createGraph(model.assets, model.links)
  const hostByIp = Object.fromEntries(hosts.map((h) => [h.id, h]))
  const vh = vulnHosts ?? []
  const vulns = deriveVulns(vh, hostByIp, vulnAt ?? '', statuses)
  const marked = hosts.filter((h) => h.critical)
  const inferred = marked.length === 0
  const destinations = inferred
    ? hosts.filter((h) => h.id !== build.gateway).sort((a, b) => b.risk * b.impact - a.risk * a.impact).slice(0, 3)
    : marked
  return {
    model, assets: model.assets, hosts, byId: model.byId, links: model.links, graph, destinations, destinationsInferred: inferred,
    vulns, patches: derivePatches(vh, hosts, graph), events: deriveEvents(vh, hosts, inventory, vulnAt),
    inventory, gateway: build.gateway, netKey, netLabel, vulnAt, matched: build.matched, estimated: build.estimated,
  }
}

export const countBySeverity = (vulns: Vulnerability[]): Record<Severity, number> => {
  const c: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, secure: 0 }
  for (const v of vulns) c[v.severity]++
  return c
}
