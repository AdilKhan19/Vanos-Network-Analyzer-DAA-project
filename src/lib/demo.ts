import type { TopoEdits } from '@/lib/liveNetwork'
import type { InventoryHost, Priority, ScannedPort, VulnFinding, VulnHost, VulnService } from '@/lib/scannerApi'

/**
 * Demo network: a simulated campus lab. Nothing is scanned and no packet leaves this computer.
 * Host layout is invented; CVE ids are real, but EPSS values and KEV flags are illustrative.
 */
export const DEMO_NET = '172.16.40'
export const DEMO_LABEL = `${DEMO_NET}.0/24`
const ip = (n: number) => `${DEMO_NET}.${n}`

const port = (p: number, service: string, product = '', version = '', cpe: string[] = []): ScannedPort => ({ port: p, protocol: 'tcp', service, product, version, extraInfo: '', cpe })
const SSH = (v: string) => port(22, 'ssh', 'OpenSSH', v, [`cpe:/a:openbsd:openssh:${v}`])
const SMB = port(445, 'microsoft-ds', 'Microsoft Windows SMB')
const RDP = port(3389, 'ms-wbt-server', 'Microsoft Terminal Services')

interface Spec { n: number; host: string; vendor: string; os: string; ports: ScannedPort[]; fresh?: boolean }
const SPECS: Spec[] = [
  { n: 1, host: 'gw-campus', vendor: 'MikroTik', os: 'RouterOS 6.x', ports: [port(53, 'domain'), SSH('8.2p1'), port(8291, 'winbox')] },
  { n: 2, host: 'sw-core', vendor: 'Cisco', os: 'Cisco IOS 15.x', ports: [port(22, 'ssh'), port(80, 'http'), port(4786, 'smart-install', 'Cisco Smart Install')] },
  { n: 10, host: 'web-portal', vendor: 'Dell', os: 'Ubuntu 20.04', ports: [SSH('8.2p1'), port(80, 'http', 'Apache httpd', '2.4.49', ['cpe:/a:apache:http_server:2.4.49']), port(443, 'https', 'Apache httpd', '2.4.49', ['cpe:/a:apache:http_server:2.4.49'])] },
  { n: 11, host: 'db-students', vendor: 'Dell', os: 'Ubuntu 18.04', ports: [SSH('7.6p1'), port(3306, 'mysql', 'MySQL', '5.7.30', ['cpe:/a:mysql:mysql:5.7.30'])] },
  { n: 12, host: 'cache-01', vendor: 'Dell', os: 'Debian 10', ports: [SSH('7.9p1'), port(6379, 'redis', 'Redis key-value store', '5.0.7', ['cpe:/a:redislabs:redis:5.0.7'])] },
  { n: 20, host: 'admin-pc-01', vendor: 'HP', os: 'Windows 7 SP1', ports: [port(135, 'msrpc'), SMB, RDP] },
  { n: 21, host: 'accounts-srv', vendor: 'Dell', os: 'Windows Server 2008 R2', ports: [SMB, RDP, port(1433, 'ms-sql-s', 'Microsoft SQL Server', '2008 R2')] },
  { n: 31, host: 'lab-pc-01', vendor: 'Lenovo', os: 'Windows 10', ports: [port(135, 'msrpc'), port(445, 'microsoft-ds')] },
  { n: 32, host: 'lab-pc-02', vendor: 'Lenovo', os: 'Windows 10', ports: [port(135, 'msrpc'), port(445, 'microsoft-ds')] },
  { n: 33, host: 'lab-pc-03', vendor: 'Lenovo', os: 'Windows 10', ports: [port(135, 'msrpc'), port(445, 'microsoft-ds')] },
  { n: 34, host: 'lab-pc-04', vendor: 'Lenovo', os: 'Windows 7 SP1', ports: [port(135, 'msrpc'), SMB, RDP] },
  { n: 50, host: 'cctv-gate', vendor: 'Hikvision', os: 'Embedded Linux', ports: [port(80, 'http', 'Hikvision IP camera httpd'), port(554, 'rtsp')] },
  { n: 60, host: 'printer-library', vendor: 'HP', os: 'HP JetDirect', ports: [port(80, 'http'), port(631, 'ipp'), port(9100, 'jetdirect')] },
  { n: 77, host: 'rpi-unknown', vendor: 'Raspberry Pi Foundation', os: 'Linux 5.x', ports: [SSH('7.4'), port(23, 'telnet', 'Linux telnetd')], fresh: true },
]

export function demoInventory(at: string): InventoryHost[] {
  const old = new Date(new Date(at).getTime() - 9 * 24 * 3600_000).toISOString()
  return SPECS.map((s) => ({
    ip: ip(s.n), mac: `00:1A:2B:3C:4D:${s.n.toString(16).padStart(2, '0').toUpperCase()}`, vendor: s.vendor, hostnames: [s.host], os: s.os, osAccuracy: 94,
    latencyMs: 1 + (s.n % 7), ports: s.ports, firstSeen: s.fresh ? at : old, lastSeen: at, lastScanId: 'demo-scan',
  }))
}

/* ───────── CVE findings (hard-coded, as the NVD/KEV/EPSS lookup would return them) ───────── */
const V = (a: string) => `CVSS:3.1/${a}`
const NET_HIGH = V('AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H')
interface Cve { id: string; cvss: number; vector: string; summary: string; published: string; epss: number; kev: boolean; ransomware?: boolean }
const CVE = {
  apache1: { id: 'CVE-2021-41773', cvss: 7.5, vector: V('AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N'), summary: 'A flaw in path normalization in Apache HTTP Server 2.4.49 lets an attacker map URLs to files outside the document root (path traversal) and, with CGI enabled, run code.', published: '2021-10-05', epss: 0.94, kev: true },
  apache2: { id: 'CVE-2021-42013', cvss: 9.8, vector: NET_HIGH, summary: 'The fix for CVE-2021-41773 in Apache HTTP Server 2.4.50 was insufficient; path traversal and remote code execution are possible if mod_cgi is enabled.', published: '2021-10-07', epss: 0.94, kev: true },
  sshEnum: { id: 'CVE-2018-15473', cvss: 5.3, vector: V('AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N'), summary: 'OpenSSH through 7.7 is prone to user enumeration because it does not delay bailout for an invalid authenticating user.', published: '2018-08-17', epss: 0.62, kev: false },
  sshAgent: { id: 'CVE-2023-38408', cvss: 9.8, vector: NET_HIGH, summary: 'The PKCS#11 feature in ssh-agent in OpenSSH before 9.3p2 has an insufficiently trustworthy search path, leading to remote code execution if an agent is forwarded to an attacker-controlled system.', published: '2023-07-20', epss: 0.12, kev: false },
  redis: { id: 'CVE-2022-0543', cvss: 10, vector: V('AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H'), summary: 'Redis as packaged for Debian and Ubuntu allows a Lua sandbox escape and remote code execution.', published: '2022-02-18', epss: 0.89, kev: true },
  smb: { id: 'CVE-2017-0144', cvss: 8.1, vector: V('AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H'), summary: 'The SMBv1 server in Microsoft Windows allows remote attackers to execute arbitrary code via crafted packets (EternalBlue).', published: '2017-03-16', epss: 0.97, kev: true, ransomware: true },
  rdp: { id: 'CVE-2019-0708', cvss: 9.8, vector: NET_HIGH, summary: 'A remote code execution vulnerability exists in Remote Desktop Services when an unauthenticated attacker connects over RDP and sends crafted requests (BlueKeep).', published: '2019-05-16', epss: 0.96, kev: true },
  smartInstall: { id: 'CVE-2018-0171', cvss: 9.8, vector: NET_HIGH, summary: 'A vulnerability in the Smart Install feature of Cisco IOS and IOS XE Software could allow an unauthenticated, remote attacker to trigger a reload or to execute arbitrary code on an affected device.', published: '2018-03-28', epss: 0.97, kev: true },
  hik: { id: 'CVE-2021-36260', cvss: 9.8, vector: NET_HIGH, summary: 'A command injection vulnerability in the web server of some Hikvision products allows an attacker to run arbitrary commands with crafted messages.', published: '2021-09-22', epss: 0.95, kev: true },
} satisfies Record<string, Cve>

export function prioritise(cvss: number, kev: boolean, epss: number): Priority {
  if (kev) return 'urgent'
  if (cvss >= 9 || epss >= 0.5) return 'high'
  if (cvss >= 7 || epss >= 0.1) return 'medium'
  return 'low'
}
const WEIGHT: Record<Priority, number> = { urgent: 40, high: 15, medium: 5, low: 1 }
const finding = (c: Cve): VulnFinding => ({
  id: c.id, cvss: c.cvss, severity: c.cvss >= 9 ? 'critical' : c.cvss >= 7 ? 'high' : c.cvss >= 4 ? 'medium' : 'low', vector: c.vector, summary: c.summary, published: c.published,
  epss: c.epss, epssPercentile: Math.min(0.999, 0.5 + c.epss / 2), kev: c.kev, kevDue: '', ransomware: !!c.ransomware, priority: prioritise(c.cvss, c.kev, c.epss),
})

/** host number -> port -> CVEs the lookup would match for that service */
const MATCHES: Record<number, Record<number, Cve[]>> = {
  1: { 22: [CVE.sshAgent] },
  2: { 4786: [CVE.smartInstall] },
  10: { 22: [CVE.sshAgent], 80: [CVE.apache1, CVE.apache2], 443: [CVE.apache1, CVE.apache2] },
  11: { 22: [CVE.sshEnum, CVE.sshAgent], 3306: [] },
  12: { 22: [CVE.sshAgent], 6379: [CVE.redis] },
  20: { 445: [CVE.smb], 3389: [CVE.rdp] },
  21: { 445: [CVE.smb], 3389: [CVE.rdp] },
  34: { 445: [CVE.smb], 3389: [CVE.rdp] },
  50: { 80: [CVE.hik] },
  77: { 22: [CVE.sshEnum, CVE.sshAgent] },
}

export function demoVulns(): VulnHost[] {
  const out: VulnHost[] = []
  for (const s of SPECS) {
    const m = MATCHES[s.n]
    if (!m) continue
    const services: VulnService[] = s.ports.filter((p) => p.port in m).map((p) => ({
      port: p.port, protocol: 'tcp', service: p.service, product: p.product, version: p.version, cpe: p.cpe[0] ?? '', totalKnown: m[p.port].length,
      findings: m[p.port].map(finding).sort((a, b) => WEIGHT[b.priority] - WEIGHT[a.priority] || (b.cvss ?? 0) - (a.cvss ?? 0)),
    }))
    const all = services.flatMap((x) => x.findings)
    const counts = { critical: 0, high: 0, medium: 0, low: 0, kev: 0 }
    for (const f of all) { if (f.severity !== 'none') counts[f.severity]++; if (f.kev) counts.kev++ }
    out.push({ ip: ip(s.n), hostnames: [s.host], services, unmatchedPorts: s.ports.filter((p) => !(p.port in m)).map((p) => p.port), counts, score: Math.min(100, all.reduce((n, f) => n + WEIGHT[f.priority], 0)) })
  }
  return out.sort((a, b) => b.score - a.score)
}

/* ───────── topology: switches the scanner cannot see ───────── */
export const DEMO_EDITS: TopoEdits = {
  added: [
    { a: ip(2), b: ip(10), label: 'dmz' }, { a: ip(2), b: ip(11) }, { a: ip(2), b: ip(12) }, { a: ip(2), b: ip(50) }, { a: ip(2), b: ip(60) },
    { a: ip(2), b: 'sw-admin', label: 'trunk' }, { a: 'sw-admin', b: ip(20) }, { a: 'sw-admin', b: ip(21) },
    { a: ip(2), b: 'sw-lab', label: 'trunk' }, { a: 'sw-lab', b: ip(31) }, { a: 'sw-lab', b: ip(32) }, { a: 'sw-lab', b: ip(33) }, { a: 'sw-lab', b: ip(34) }, { a: 'sw-lab', b: ip(77) },
    { a: ip(10), b: ip(11), label: 'app to db', trust: true }, { a: ip(20), b: ip(21), label: 'admin session', trust: true },
  ],
  removed: [10, 11, 12, 20, 21, 31, 32, 33, 34, 50, 60, 77].map((n) => `${ip(1)}|${ip(n)}`.split('|').sort().join('|')),
  hosts: { [ip(2)]: { type: 'switch' }, [ip(11)]: { critical: true }, [ip(21)]: { critical: true } },
}

/** Clears topology edits saved for the demo network (used by "Reset demo"). */
export function clearDemoEdits() {
  try {
    const all = JSON.parse(localStorage.getItem('vanos.livetopo.v1') ?? '{}') as Record<string, unknown>
    delete all[DEMO_NET]
    localStorage.setItem('vanos.livetopo.v1', JSON.stringify(all))
  } catch { /* storage unavailable */ }
}

/* ───────── text the fake scan prints, in nmap's style ───────── */
export function scanLog(at: string): string[] {
  const hosts = demoInventory(at)
  const l = ['Starting Nmap 7.94 ( https://nmap.org ) [DEMO: simulated, no packets sent]', `Initiating Ping Scan, 256 hosts in ${DEMO_LABEL}`, `Completed Ping Scan: ${hosts.length} hosts up`, 'Initiating Connect Scan (-sT), top 100 ports', 'Initiating Service scan (-sV --version-light)']
  for (const h of hosts) {
    l.push(`Nmap scan report for ${h.hostnames[0]} (${h.ip})`, `Host is up (${h.latencyMs}ms latency).  MAC ${h.mac} (${h.vendor})`)
    for (const p of h.ports) l.push(`  ${p.port}/tcp  open  ${p.service.padEnd(13)} ${[p.product, p.version].filter(Boolean).join(' ')}`)
  }
  l.push(`Nmap done: 256 IP addresses (${hosts.length} hosts up) scanned`)
  return l
}

export function vulnLog(): string[] {
  const v = demoVulns()
  const svc = v.flatMap((h) => h.services.filter((s) => s.cpe).map((s) => ({ h, s })))
  const l = [`[NVD ] ${svc.length} versioned services to look up`]
  for (const { h, s } of svc) {
    l.push(`[NVD ] ${h.hostnames[0]}:${s.port}  ${s.cpe.replace('cpe:/a:', '')}  ->  ${s.findings.length} CVE${s.findings.length === 1 ? '' : 's'}`)
    for (const f of s.findings) { if (f.kev) l.push(`[KEV ] ${f.id} is in CISA's Known Exploited Vulnerabilities list`); l.push(`[EPSS] ${f.id}  exploit probability ${((f.epss ?? 0) * 100).toFixed(0)}%`) }
  }
  const n = new Set(v.flatMap((h) => h.services.flatMap((s) => s.findings.map((f) => f.id)))).size
  l.push(`[DONE] ${n} distinct CVEs on ${v.filter((h) => h.counts.critical + h.counts.high + h.counts.medium + h.counts.low > 0).length} hosts`)
  return l
}
