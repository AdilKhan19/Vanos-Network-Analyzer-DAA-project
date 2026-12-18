import type { NetData } from '@/lib/liveData'
import type { Asset, Severity, Vulnerability } from '@/types'
import { riskToSeverity } from '@/lib/utils'

/** Aggregates for the Risk, Overview and Reports pages, computed from the live network only. */

export const SEVERITY_ORDER: Severity[] = ['critical', 'high', 'medium', 'low', 'secure']

export function severityDistribution(vulns: Vulnerability[]) {
  return (['critical', 'high', 'medium', 'low'] as Severity[]).map((severity) => ({ severity, count: vulns.filter((v) => v.severity === severity).length }))
}

export function assetRiskClasses(hosts: Asset[]) {
  return SEVERITY_ORDER.map((severity) => ({ severity, count: hosts.filter((a) => riskToSeverity(a.risk) === severity).length }))
}

const mean = (xs: number[]) => (xs.length ? Math.round(xs.reduce((s, x) => s + x, 0) / xs.length) : 0)

export function segmentRisk(hosts: Asset[]) {
  return [...new Set(hosts.map((h) => h.segment))].map((segment) => {
    const m = hosts.filter((h) => h.segment === segment)
    return { segment, risk: mean(m.map((h) => h.risk)), assets: m.length }
  }).sort((a, b) => b.risk - a.risk)
}

const CATEGORY_OF: Record<string, string> = { router: 'Gateway / routers', switch: 'Network devices', server: 'Servers', database: 'Databases', workstation: 'Workstations & devices', firewall: 'Network devices', cloud: 'Cloud', critical: 'Critical' }
export function categoryRisk(hosts: Asset[]) {
  const names = [...new Set(hosts.map((h) => CATEGORY_OF[h.type] ?? h.type))]
  return names.map((category) => {
    const m = hosts.filter((h) => (CATEGORY_OF[h.type] ?? h.type) === category)
    return { category, risk: mean(m.map((h) => h.risk)), assets: m.length }
  }).sort((a, b) => b.risk - a.risk)
}

export const HEATMAP_COLUMNS = ['RCE', 'Priv. Esc.', 'Auth Bypass', 'Injection', 'Info Leak', 'DoS', 'Other']
const COL_OF: Record<string, number> = { 'Remote Code Execution': 0, 'Privilege Escalation': 1, 'Authentication Bypass': 2, Injection: 3, 'Information Disclosure': 4, 'Denial of Service': 5, Other: 6 }

/** Cell = highest CVSS (x10) of that vulnerability class among the hosts of that segment; 0 when none. */
export function heatmap(hosts: Asset[], vulns: Vulnerability[]) {
  const segs = [...new Set(hosts.map((h) => h.segment))]
  return segs.map((segment) => {
    const ids = new Set(hosts.filter((h) => h.segment === segment).map((h) => h.id))
    const values = HEATMAP_COLUMNS.map((_, c) => {
      const m = vulns.filter((v) => (COL_OF[v.category] ?? 6) === c && v.assets.some((a) => ids.has(a)))
      return m.length ? Math.round(Math.max(...m.map((v) => v.cvss)) * 10) : 0
    })
    return { segment, values }
  })
}

const MGMT = [22, 23, 3389, 5900, 5985, 161]
const LEGACY = [21, 23, 69, 110, 139, 513]

export function surfaceExposure(d: NetData) {
  const n = Math.max(1, d.inventory.filter((h) => d.byId[h.ip]).length)
  const has = (ports: number[]) => d.inventory.filter((h) => d.byId[h.ip] && h.ports.some((p) => ports.includes(p.port))).length
  const open = d.inventory.filter((h) => d.byId[h.ip] && h.ports.length).length
  const kevHosts = new Set(d.vulns.filter((v) => v.exploited).flatMap((v) => v.assets)).size
  const rows = [
    { name: 'Hosts with open ports', count: open },
    { name: 'Exposed management ports', count: has(MGMT) },
    { name: 'Legacy protocols open', count: has(LEGACY) },
    { name: 'Hosts with known-exploited CVEs', count: kevHosts },
    { name: 'Hosts without version info', count: d.estimated },
  ]
  return rows.map((r) => ({ ...r, share: Math.round((r.count / n) * 1000) / 10 }))
}
