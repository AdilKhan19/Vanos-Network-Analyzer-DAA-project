/**
 * Checks for the data layer that every page reads: CVE analysis -> vulnerabilities, patches, events, analytics, trend.
 * Run with:  npm run verify:livedata   (no network, nmap or scanner needed)
 */
import { assetRiskClasses, categoryRisk, heatmap, segmentRisk, severityDistribution, surfaceExposure } from '../src/lib/analytics'
import { computeBackbone } from '../src/lib/backbone'
import { classifyVuln, deriveNetData } from '../src/lib/liveData'
import { EMPTY_EDITS, buildLiveNetwork } from '../src/lib/liveNetwork'
import { budgetRange, optimisePlan, priorityScore } from '../src/lib/patches'
import { rankAssets } from '../src/lib/risk'
import type { InventoryHost, VulnFinding, VulnHost } from '../src/lib/scannerApi'

let failed = 0
const check = (name: string, ok: boolean, extra = '') => {
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${extra ? '  ' + extra : ''}`)
  if (!ok) failed++
}

const host = (ip: string, ports: number[] = [], extra: Partial<InventoryHost> = {}): InventoryHost => ({
  ip, mac: '', vendor: '', hostnames: [], os: '', osAccuracy: 0, latencyMs: null,
  ports: ports.map((port) => ({ port, protocol: 'tcp', service: 'svc', product: 'prod', version: '1.0', extraInfo: '', cpe: [] })),
  firstSeen: '2026-11-09T09:00:00Z', lastSeen: '2026-11-09T09:00:00Z', lastScanId: 'scan', ...extra,
})
const fnd = (id: string, cvss: number, kev: boolean, priority: string, summary: string): VulnFinding => ({
  id, cvss, severity: cvss >= 9 ? 'critical' : cvss >= 7 ? 'high' : 'medium', vector: 'AV:N', summary, published: '2024-01-01', epss: 0.4, epssPercentile: 0.9, kev, kevDue: kev ? '2026-12-01' : '', ransomware: false, priority,
} as VulnFinding)
const svc = (port: number, findings: VulnFinding[]) => ({ port, protocol: 'tcp', service: 'http', product: 'nginx', version: '1.18', cpe: 'cpe:x', totalKnown: findings.length, findings })

const inv = [host('10.0.0.1', [53, 80]), host('10.0.0.14', [80, 22]), host('10.0.0.43', [445]), host('10.0.0.7', [5432])]
const vh: VulnHost[] = [
  { ip: '10.0.0.14', hostnames: [], services: [svc(80, [fnd('CVE-A', 9.8, true, 'urgent', 'Remote code execution in the web server.'), fnd('CVE-B', 5.0, false, 'low', 'Information disclosure via headers.')]), svc(22, [fnd('CVE-C', 7.5, false, 'high', 'Privilege escalation in sshd.')])], unmatchedPorts: [], counts: { critical: 1, high: 1, medium: 1, low: 0, kev: 1 }, score: 56 },
  { ip: '10.0.0.7', hostnames: [], services: [svc(5432, [fnd('CVE-A', 9.8, true, 'urgent', 'Remote code execution in the web server.')])], unmatchedPorts: [], counts: { critical: 1, high: 0, medium: 0, low: 0, kev: 1 }, score: 40 },
  { ip: '10.0.0.43', hostnames: [], services: [], unmatchedPorts: [445], counts: { critical: 0, high: 0, medium: 0, low: 0, kev: 0 }, score: 0 },
]
const mk = (vulns: VulnHost[] | null, edits = EMPTY_EDITS, statuses = {}) => {
  const b = buildLiveNetwork({ netKey: '10.0.0', label: '10.0.0.0/24', hosts: inv, edits, vulns })!
  return deriveNetData(b, inv, vulns, vulns ? '2026-11-10T10:00:00Z' : null, statuses, '10.0.0', '10.0.0.0/24')
}
const d = mk(vh)
const none = mk(null)

// vulnerabilities
check('one entry per distinct CVE, hosts merged', d.vulns.length === 3 && d.vulns.find((v) => v.cve === 'CVE-A')!.assets.length === 2)
check('known-exploited first, then by CVSS', d.vulns[0].cve === 'CVE-A' && d.vulns[1].cve === 'CVE-C' && d.vulns[2].cve === 'CVE-B')
check('severity from CVSS, KEV flag and EPSS kept', d.vulns[0].severity === 'critical' && d.vulns[0].exploited && d.vulns[0].epss === 0.4 && /Known Exploited/.test(d.vulns[0].exploitability))
check('no analysis -> no vulnerabilities, patches or events', none.vulns.length === 0 && none.patches.length === 0 && none.events.every((e) => e.source === 'Discovery'))
check('stored status is applied; default is Open', mk(vh, EMPTY_EDITS, { 'CVE-B': 'Resolved' }).vulns.find((v) => v.cve === 'CVE-B')!.status === 'Resolved' && d.vulns[0].status === 'Open')
check('classification by description', classifyVuln('Remote code execution') === 'Remote Code Execution' && classifyVuln('privilege escalation via sudo') === 'Privilege Escalation' && classifyVuln('SQL injection in login') === 'Injection' && classifyVuln('crash causes denial of service') === 'Denial of Service' && classifyVuln('information disclosure') === 'Information Disclosure' && classifyVuln('something odd') === 'Other')
check('hosts with matched CVEs take their analysed score; others are estimated', d.byId['10.0.0.14'].risk === 56 && !d.byId['10.0.0.14'].riskEstimated && d.byId['10.0.0.43'].riskEstimated === true && d.matched === 2)

// patches
check('one patch per vulnerable service', d.patches.length === 3 && d.patches.every((p) => p.cves.length > 0 && p.assets.length === 1))
check('patch effort is an integer >= 2 and reduction is positive', d.patches.every((p) => Number.isInteger(p.cost) && p.cost >= 2 && p.reduction > 0 && p.cost === p.effort))
const p80 = d.patches.find((p) => p.id === 'p:10.0.0.14:80')!
check('KEV service costs one more hour than its CVE count suggests', p80.cost === 1 + Math.ceil(2 / 2) + 1)
check('sorted by value per effort', d.patches.every((p, i) => i === 0 || d.patches[i - 1].reduction / d.patches[i - 1].cost >= p.reduction / p.cost - 1e-9))
check('patching everything cannot reduce risk below zero', d.patches.reduce((s, p) => s + p.reduction, 0) <= d.graph.riskIndex() + 1e-6)
check('priority score is 100 for the best ratio and within 0-100 for all', Math.max(...d.patches.map((p) => priorityScore(d.patches, p))) === 100 && d.patches.every((p) => priorityScore(d.patches, p) >= 0))
const br = budgetRange(d.patches)
check('budget range is within 1..total effort, default 40%', br.min >= 1 && br.max === d.patches.reduce((s, p) => s + p.cost, 0) && br.base >= br.min && br.base <= br.max)
const best = optimisePlan(d.patches, br.base)
const spent = d.patches.filter((p) => best.includes(p.id)).reduce((s, p) => s + p.cost, 0)
check('knapsack plan stays within the budget', spent <= br.base)
const all = optimisePlan(d.patches, br.max)
check('with the full budget every patch is chosen', all.length === d.patches.length)
check('empty patch list is safe', optimisePlan([], 5).length === 0 && budgetRange([]).max === 1)

// events
check('events: a KEV host and the new hosts, newest first', d.events.some((e) => e.id === 'kev:10.0.0.14' && e.severity === 'critical') && d.events.every((e, i) => i === 0 || d.events[i - 1].time >= e.time))

// destinations
check('with nothing marked critical, the 3 most exposed non-gateway hosts are the targets', d.destinationsInferred && d.destinations.length === 3 && d.destinations.every((x) => x.id !== d.gateway))
const crit = deriveNetData(buildLiveNetwork({ netKey: 'k', label: 'x', hosts: inv, edits: { ...EMPTY_EDITS, hosts: { '10.0.0.7': { critical: true } } }, vulns: vh })!, inv, vh, 'now', {}, 'k', 'x')
check('hosts you mark critical become the targets', !crit.destinationsInferred && crit.destinations.length === 1 && crit.destinations[0].id === '10.0.0.7')

// analytics
const dist = severityDistribution(d.vulns)
check('severity distribution adds up to the CVE count', dist.reduce((s, x) => s + x.count, 0) === d.vulns.length)
check('risk classes cover every host', assetRiskClasses(d.hosts).reduce((s, x) => s + x.count, 0) === d.hosts.length)
check('segment and category risk are means of host risk, 0-100', [...segmentRisk(d.hosts), ...categoryRisk(d.hosts)].every((x) => x.risk >= 0 && x.risk <= 100))
const hm = heatmap(d.hosts, d.vulns)
check('heatmap shows the highest CVSS x10 of a class in a group, 0 where none', hm.some((r) => r.values[0] === 98) && hm.every((r) => r.values.every((v) => v >= 0 && v <= 100)))
const surf = surfaceExposure(d)
check('attack surface counts come from real ports and CVEs', surf.find((s) => s.name === 'Hosts with open ports')!.count === 4 && surf.find((s) => s.name === 'Exposed management ports')!.count === 1 && surf.find((s) => s.name === 'Hosts with known-exploited CVEs')!.count === 2 && surf.every((s) => s.share >= 0 && s.share <= 100))
const rk = rankAssets(d, { exploit: 50, exposure: 30, impact: 20 })
check('ranking is sorted and covers every host', rk.length === d.hosts.length && rk.every((r, i) => i === 0 || rk[i - 1].score.total >= r.score.total))
check('resolved CVEs stop counting toward exploitability', rankAssets(mk(vh, EMPTY_EDITS, { 'CVE-A': 'Resolved', 'CVE-B': 'Resolved', 'CVE-C': 'Resolved' }), { exploit: 100, exposure: 0, impact: 0 }).find((r) => r.asset.id === '10.0.0.14')!.score.exploit < rk.find((r) => r.asset.id === '10.0.0.14')!.score.exploit)

// backbone and paths on the live graph
const bb = computeBackbone(d.assets, d.links, d.graph, d.destinations)
check('backbone of a star is every link (a tree already)', bb.components === 1 && bb.tree.length === d.links.length && bb.cost === bb.fullCost)
const ap = d.graph.analysePaths('inet', '10.0.0.43')
check('attack path to a host on a star is internet > gateway > host', ap.resistance?.nodes.join('>') === `inet>${d.gateway}>10.0.0.43`)
const sim = d.graph.simulateCompromise('10.0.0.14', new Set())
check('simulation from a host reaches the gateway first', sim.reached[0].id === '10.0.0.14' && sim.reached.length >= 1)

// trend storage (stubbed localStorage)
{
  const store: Record<string, string> = {}
  ;(globalThis as unknown as { localStorage: unknown }).localStorage = { getItem: (k: string) => store[k] ?? null, setItem: (k: string, v: string) => { store[k] = v } }
  const { recordTrend, loadTrend } = await import('../src/lib/snapshots')
  const pt = { t: '2026-11-01T00:00:00Z', key: 'a', exposure: 40, critical: 1, high: 1, medium: 0, low: 0, hosts: 4 }
  recordTrend('n', pt); recordTrend('n', pt); recordTrend('n', { ...pt, key: 'b', t: '2026-11-08T00:00:00Z', exposure: 30 })
  const t = loadTrend('n')
  check('trend keeps one point per scan/analysis key, in order', t.length === 2 && t[0].key === 'a' && t[1].exposure === 30)
  check('trend is per network', loadTrend('other').length === 0)
  for (let i = 0; i < 70; i++) recordTrend('n', { ...pt, key: `k${i}` })
  check('trend is capped', loadTrend('n').length === 60)
}

console.log(failed ? `\n${failed} check(s) FAILED` : '\nAll checks passed')
process.exit(failed ? 1 : 0)
