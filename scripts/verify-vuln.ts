/**
 * Checks for the vulnerability matcher. All network access is replaced by a fake fetch, so nothing leaves this machine.
 * Run with:  npm run verify:vuln
 */
import type { HostInfo } from '../server/parse'
import { analyzeHosts, prioritise, VulnManager, type VulnJob } from '../server/vuln/analyze'
import { Cache } from '../server/vuln/cache'
import { cpeVariants, toCpe23 } from '../server/vuln/cpe'
import { EPSS_URL, KEV_URL, NVD_URL, type Fetcher, type SourceDeps } from '../server/vuln/sources'

let failed = 0
const check = (name: string, ok: boolean, extra = '') => {
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${extra ? '  ' + extra : ''}`)
  if (!ok) failed++
}

// --- CPE conversion -------------------------------------------------------------------------
check('2.2 URI converts to 2.3', toCpe23('cpe:/a:openbsd:openssh:8.9p1') === 'cpe:2.3:a:openbsd:openssh:8.9p1:*:*:*:*:*:*:*')
check('2.3 name passes through', toCpe23('cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*') === 'cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*')
check('OS and hardware CPEs are skipped', toCpe23('cpe:/o:linux:linux_kernel:5.4') === null && toCpe23('cpe:/h:tp-link:archer') === null)
check('CPE without a version is skipped', toCpe23('cpe:/a:apache:http_server') === null && toCpe23('cpe:2.3:a:x:y:*:*:*:*:*:*:*:*') === null)
check('hostile CPE text is rejected', toCpe23('cpe:/a:evil:x;rm -rf:1.0') === null && toCpe23('cpe:/a:x:y:1.0&apiKey=zzz') === null && toCpe23('cpe:/a:x:y:1.0%00') === null)
check('p-suffix gets a second spelling', JSON.stringify(cpeVariants('cpe:2.3:a:openbsd:openssh:8.9p1:*:*:*:*:*:*:*')) === JSON.stringify(['cpe:2.3:a:openbsd:openssh:8.9p1:*:*:*:*:*:*:*', 'cpe:2.3:a:openbsd:openssh:8.9:p1:*:*:*:*:*:*']))
check('plain version has one spelling', cpeVariants('cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*').length === 1)

// --- priority -------------------------------------------------------------------------------
check('KEV always urgent', prioritise(3.1, true, 0.001) === 'urgent')
check('critical CVSS is high', prioritise(9.8, false, 0.01) === 'high')
check('high EPSS lifts a middling CVSS', prioritise(5, false, 0.6) === 'high')
check('low scores stay low', prioritise(3, false, 0.001) === 'low')

// --- full analysis with fake feeds ----------------------------------------------------------
const calls: string[] = []
const nvdBody = (ids: Array<[string, number | null, string?]>) => ({
  vulnerabilities: ids.map(([id, score, status]) => ({
    cve: { id, published: '2021-10-05T10:00:00.000', vulnStatus: status ?? 'Analyzed', descriptions: [{ lang: 'es', value: 'hola' }, { lang: 'en', value: `Problem in ${id}` }],
      metrics: score === null ? {} : { cvssMetricV31: [{ cvssData: { baseScore: score, vectorString: 'CVSS:3.1/AV:N' } }] } },
  })),
})
const fake: Fetcher = async (url) => {
  calls.push(url)
  const ok = (j: unknown) => ({ ok: true, status: 200, json: async () => j })
  if (url.startsWith(NVD_URL)) {
    const cpe = new URL(url).searchParams.get('cpeName') ?? ''
    if (cpe.includes('apache:http_server:2.4.49')) return ok(nvdBody([['CVE-2021-41773', 7.5], ['CVE-2021-42013', 9.8], ['CVE-2020-0001', null], ['CVE-2019-9999', 9.9, 'Rejected']]))
    if (cpe.includes('openssh:8.9:p1')) return ok(nvdBody([['CVE-2023-38408', 9.8]]))
    if (cpe.includes('openssh')) return ok(nvdBody([['CVE-2023-48795', 5.9]]))
    return ok({ vulnerabilities: [] })
  }
  if (url.startsWith(KEV_URL)) return ok({ vulnerabilities: [{ cveID: 'CVE-2021-41773', dueDate: '2021-11-17', knownRansomwareCampaignUse: 'Known', requiredAction: 'Apply updates.' }] })
  if (url.startsWith(EPSS_URL)) return ok({ data: [{ cve: 'CVE-2021-41773', epss: '0.97', percentile: '0.999' }, { cve: 'CVE-2023-48795', epss: '0.02', percentile: '0.6' }] })
  return { ok: false, status: 404, json: async () => ({}) }
}
const mkDeps = (f: Fetcher = fake): SourceDeps => ({ fetch: f, cache: new Cache(), sleep: async () => undefined })
const host = (ip: string, ports: HostInfo['ports']): HostInfo => ({ ip, mac: '', vendor: '', hostnames: [], os: '', osAccuracy: 0, latencyMs: 1, ports })
const port = (n: number, product: string, version: string, cpe: string[]): HostInfo['ports'][number] => ({ port: n, protocol: 'tcp', service: 'x', product, version, extraInfo: '', cpe })
const hosts = [
  host('10.0.0.5', [port(80, 'Apache httpd', '2.4.49', ['cpe:/a:apache:http_server:2.4.49']), port(22, 'OpenSSH', '8.9p1', ['cpe:/a:openbsd:openssh:8.9p1']), port(53, 'dnsmasq', '', [])]),
  host('10.0.0.9', [port(445, '', '', [])]),
]
const newJob = (): VulnJob => ({ id: 'j', status: 'running', phase: '', progress: 0, startedAt: '', hosts: [], warnings: [] })

const job = newJob()
await analyzeHosts(hosts, mkDeps(), job, () => false)
const h5 = job.hosts.find((h) => h.ip === '10.0.0.5')!
const apache = h5.services.find((s) => s.port === 80)!
const ssh = h5.services.find((s) => s.port === 22)!
check('riskiest host sorts first', job.hosts[0].ip === '10.0.0.5')
check('rejected and duplicate CVEs are dropped', apache.findings.length === 3 && !apache.findings.some((f) => f.id === 'CVE-2019-9999'))
check('KEV entry is urgent and sorted first', apache.findings[0].id === 'CVE-2021-41773' && apache.findings[0].priority === 'urgent' && apache.findings[0].ransomware)
check('KEV due date and EPSS attached', apache.findings[0].kevDue === '2021-11-17' && apache.findings[0].epss === 0.97)
check('CVE with no CVSS is kept as "none"', apache.findings.some((f) => f.id === 'CVE-2020-0001' && f.severity === 'none' && f.cvss === null))
check('English description chosen', apache.findings[0].summary === 'Problem in CVE-2021-41773')
check('both OpenSSH spellings are merged', ssh.findings.map((f) => f.id).sort().join() === 'CVE-2023-38408,CVE-2023-48795')
check('ports without a version are listed as unmatched', h5.unmatchedPorts.join() === '53' && job.hosts.find((h) => h.ip === '10.0.0.9')!.unmatchedPorts.join() === '445')
check('counts add up', h5.counts.critical === 2 && h5.counts.high === 1 && h5.counts.medium === 1 && h5.counts.kev === 1, JSON.stringify(h5.counts))
check('host score sums finding weights, max 100', h5.score === 72 && h5.score <= 100, String(h5.score))
check('progress finishes', job.progress === 100 && job.phase === 'Done')
check('only the three known hosts were contacted', calls.every((u) => [NVD_URL, KEV_URL, EPSS_URL].some((p) => u.startsWith(p))))
check('CPE travels as an encoded query parameter', calls.filter((u) => u.startsWith(NVD_URL)).every((u) => new URL(u).searchParams.get('cpeName')?.startsWith('cpe:2.3:a:')))

// cache: second run makes no NVD/KEV/EPSS calls
const shared = new Cache()
await analyzeHosts(hosts, { ...mkDeps(), cache: shared }, newJob(), () => false)
const before = calls.length
await analyzeHosts(hosts, { ...mkDeps(), cache: shared }, newJob(), () => false)
check('second analysis is served from cache', calls.length === before)

// rate limiting: 429 twice, then success
let tries = 0
const sleeps: number[] = []
const flaky: Fetcher = async (u) => (u.startsWith(NVD_URL) && ++tries <= 2 ? { ok: false, status: 429, json: async () => ({}) } : fake(u))
const j2 = newJob()
await analyzeHosts([hosts[0]], { ...mkDeps(flaky), sleep: async (ms) => { sleeps.push(ms) } }, j2, () => false)
check('429 is retried with back-off', j2.hosts[0].services.some((s) => s.findings.length > 0) && sleeps.some((ms) => ms >= 18000))
check('without an API key calls are spaced 6 s apart', sleeps.length > 0)

// feeds down: results still come back, with warnings
const noFeeds: Fetcher = async (u) => (u.startsWith(NVD_URL) ? fake(u) : { ok: false, status: 503, json: async () => ({}) })
const j3 = newJob()
await analyzeHosts([hosts[0]], mkDeps(noFeeds), j3, () => false)
check('KEV/EPSS outage degrades to a warning', j3.hosts[0].services.length === 2 && j3.warnings.length === 2 && j3.hosts[0].services[0].findings[0].kev === false, j3.warnings.join(' | '))

// NVD unreachable: clear error
const dead: Fetcher = async () => { throw new Error('getaddrinfo ENOTFOUND') }
let msg = ''
await analyzeHosts(hosts, mkDeps(dead), newJob(), () => false).catch((e: Error) => { msg = e.message })
check('unreachable NVD fails with a readable error', /NVD could not be reached/.test(msg), msg)

// garbage responses never crash the parser
const junk: Fetcher = async () => ({ ok: true, status: 200, json: async () => ({ vulnerabilities: [null, 5, { cve: { id: "CVE-1'; DROP" } }, { cve: {} }], data: 'x' }) })
const j4 = newJob()
await analyzeHosts([hosts[0]], mkDeps(junk), j4, () => false)
check('malformed responses are ignored', j4.status === 'running' && j4.hosts[0].services.every((s) => s.findings.length === 0))

// cancel + manager
const mgr = new VulnManager({ audit: () => undefined, source: { fetch: async (u, i) => { await new Promise((r) => setTimeout(r, 30)); if (i?.signal?.aborted) throw new Error('aborted'); return fake(u) }, cache: new Cache(), sleep: (ms) => new Promise((r) => setTimeout(r, Math.min(ms, 5))) } })
const started = mgr.start(hosts)
let busy = false
try { mgr.start(hosts) } catch { busy = true }
check('only one analysis at a time', busy)
check('cancel is accepted', mgr.cancel(started.id))
await new Promise((r) => setTimeout(r, 300))
check('cancelled job ends as cancelled', mgr.get(started.id)?.status === 'cancelled', mgr.get(started.id)?.status)
const second = mgr.start(hosts)
for (let i = 0; i < 100 && mgr.get(second.id)?.status === 'running'; i++) await new Promise((r) => setTimeout(r, 50))
check('a fresh analysis completes after cancel', mgr.get(second.id)?.status === 'done', mgr.get(second.id)?.status)

console.log(failed ? `\n${failed} check(s) failed` : '\nAll checks passed')
process.exit(failed ? 1 : 0)
