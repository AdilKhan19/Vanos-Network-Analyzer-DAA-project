/**
 * Checks for the VANOS scanner backend. No real nmap or network is needed: scans run against a fake runner.
 * Run with:  npm run verify:server
 */
import { request as httpRequest } from 'node:http'
import type { AddressInfo } from 'node:net'
import { createApp } from '../server/app'
import { buildArgs, PROFILES } from '../server/nmap'
import { parseNmapXml } from '../server/parse'
import { ScanManager } from '../server/scans'
import { checkTarget, detectLocalSubnets, loadConfig, parseCidr, parseIPv4, type Cidr } from '../server/scope'
import { Inventory } from '../server/store'
import { VulnManager } from '../server/vuln/analyze'
import { Cache } from '../server/vuln/cache'

let failed = 0
const check = (name: string, ok: boolean, extra = '') => {
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${extra ? '  ' + extra : ''}`)
  if (!ok) failed++
}

const FIXTURE = `<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -sT --top-ports 100 -sV 192.168.1.0/24" version="7.95">
<taskprogress task="Connect Scan" time="1" percent="42.5" remaining="3" etc="1"/>
<host><status state="up" reason="syn-ack"/>
 <address addr="192.168.1.1" addrtype="ipv4"/><address addr="AA:BB:CC:00:11:22" addrtype="mac" vendor="TP-Link"/>
 <hostnames><hostname name="router.lan" type="PTR"/></hostnames>
 <ports>
  <port protocol="tcp" portid="443"><state state="open"/><service name="https" product="lighttpd" version="1.4.59"><cpe>cpe:/a:lighttpd:lighttpd:1.4.59</cpe></service></port>
  <port protocol="tcp" portid="53"><state state="open"/><service name="domain" product="dnsmasq" version="2.85"/></port>
  <port protocol="tcp" portid="8080"><state state="closed"/><service name="http-proxy"/></port>
 </ports>
 <times srtt="2400" rttvar="300" to="100000"/></host>
<host><status state="up" reason="syn-ack"/><address addr="192.168.1.20" addrtype="ipv4"/>
 <ports><port protocol="tcp" portid="445"><state state="open"/><service name="microsoft-ds"/></port></ports>
 <os><osmatch name="Windows 10" accuracy="92"/><osmatch name="Windows 11" accuracy="96"/></os></host>
<host><status state="down" reason="no-response"/><address addr="192.168.1.99" addrtype="ipv4"/></host>
<host><status state="up" reason="conn-refused"/><address addr="192.168.1.30" addrtype="ipv4"/></host>
<runstats><finished elapsed="12.34"/><hosts up="3" down="1" total="4"/></runstats>
</nmaprun>`

// 1 ─ address parsing
{
  const good = ['10.0.0.1', '192.168.1.0/24', '172.16.5.4/32', '0.0.0.0']
  const bad = ['', '1.2.3', '256.1.1.1', '01.2.3.4', '10.0.0.1/33', '10.0.0.1/', '10.0.0.0/8/8', '10.0.0.1; ls', '192.168.1.1 -oN x', '$(whoami)', 'localhost', '192.168.1.1-20', '::1', '1.2.3.4\n5.6.7.8', '10.0.0.1/ 24']
  check('Parser accepts plain IPv4 / CIDR', good.every((g) => parseCidr(g) !== null))
  check('Parser rejects hostnames, ranges, options, injection and malformed input', bad.every((b) => parseCidr(b) === null), bad.filter((b) => parseCidr(b) !== null).join(' | '))
  check('Address maths', parseIPv4('192.168.1.1') === 3232235777 && parseCidr('192.168.1.77/24')?.base === parseIPv4('192.168.1.0'))
}

// 2 ─ scope rules
{
  const home = parseCidr('192.168.1.0/24') as Cidr
  const allowed = [home]
  const ok = ['192.168.1.0/24', '192.168.1.50', '192.168.1.128/25']
  const no = ['192.168.2.0/24', '8.8.8.8', '192.168.0.0/16', '192.168.0.0/23', '127.0.0.1', '224.0.0.1', '255.255.255.255', '0.0.0.0/32', '10.0.0.1', 'x', 42, null]
  check('Targets inside the home subnet are allowed', ok.every((t) => checkTarget(t, allowed).ok))
  check('Public, loopback, multicast, oversized and out-of-scope targets are refused', no.every((t) => !checkTarget(t, allowed).ok), no.filter((t) => checkTarget(t, allowed).ok).join(' | '))
  check('A scan larger than /22 is refused even inside an allowed scope', !checkTarget('10.0.0.0/21', [parseCidr('10.0.0.0/8') as Cidr]).ok && checkTarget('10.0.4.0/22', [parseCidr('10.0.0.0/8') as Cidr]).ok)

  const ifaces = {
    Wi_Fi: [{ address: '192.168.1.14', netmask: '255.255.255.0', family: 'IPv4', internal: false, mac: '', cidr: null }],
    lo: [{ address: '127.0.0.1', netmask: '255.0.0.0', family: 'IPv4', internal: true, mac: '', cidr: null }],
    VPN: [{ address: '203.0.113.9', netmask: '255.255.255.0', family: 'IPv4', internal: false, mac: '', cidr: null }],
  } as unknown as Parameters<typeof detectLocalSubnets>[0]
  const det = detectLocalSubnets(ifaces)
  check('Only private, non-loopback interface subnets are auto-detected', det.length === 1 && det[0].base === parseIPv4('192.168.1.0') && det[0].prefix === 24)

  const base = loadConfig({}, ifaces)
  const unconfirmed = loadConfig({ SCAN_ALLOWED_CIDRS: '10.20.0.0/22' }, ifaces)
  const confirmed = loadConfig({ SCAN_ALLOWED_CIDRS: '10.20.0.0/22,127.0.0.0/8,junk', SCAN_PERMISSION_CONFIRMED: 'yes' }, ifaces)
  check('Extra scopes are ignored without SCAN_PERMISSION_CONFIRMED=yes', unconfirmed.allowed.length === base.allowed.length && unconfirmed.warnings.length > 0)
  check('With confirmation extra scopes are added, but loopback and junk entries are still dropped', confirmed.allowed.length === 2 && confirmed.warnings.length === 2 && checkTarget('10.20.0.0/24', confirmed.allowed).ok)
}

// 3 ─ nmap arguments
{
  const sets = PROFILES.map((p) => buildArgs(p, '192.168.1.0/24'))
  check('Each profile ends with the target, writes XML to stdout and uses connect scans', sets.every((a) => a[a.length - 1] === '192.168.1.0/24' && a.includes('-oX') && a.includes('-sT')))
  check('Arguments never contain a second target-looking value', sets.every((a) => a.filter((x) => /^\d+\.\d+\.\d+\.\d+/.test(x)).length === 1))
  let threw = false
  try { buildArgs('evil' as never, '192.168.1.1') } catch { threw = true }
  check('Unknown profile throws', threw)
}

// 4 ─ XML parsing
{
  const r = parseNmapXml(FIXTURE)
  const router = r.hosts.find((h) => h.ip === '192.168.1.1')
  const pc = r.hosts.find((h) => h.ip === '192.168.1.20')
  check('Only hosts that are up are returned', r.hosts.length === 3 && !r.hosts.some((h) => h.ip === '192.168.1.99'), `${r.hosts.length} hosts, up=${r.hostsUp}, total=${r.hostsTotal}`)
  check('Router: MAC, vendor, hostname, latency', router?.mac === 'AA:BB:CC:00:11:22' && router.vendor === 'TP-Link' && router.hostnames[0] === 'router.lan' && router.latencyMs === 2.4)
  check('Router: open ports only, sorted, with product/version/CPE', router?.ports.length === 2 && router.ports[0].port === 53 && router.ports[1].product === 'lighttpd' && router.ports[1].version === '1.4.59' && router.ports[1].cpe[0] === 'cpe:/a:lighttpd:lighttpd:1.4.59')
  check('A single port or OS match (non-array XML) parses; best OS match wins', pc?.ports.length === 1 && pc.os === 'Windows 11' && pc.osAccuracy === 96)
  check('A host with no open ports is kept', r.hosts.find((h) => h.ip === '192.168.1.30')?.ports.length === 0)
  check('Elapsed time is read', r.elapsedSeconds === 12.34)
  let threw = false
  try { parseNmapXml('<html></html>') } catch { threw = true }
  check('Non-nmap XML is rejected', threw)
}

// 5 ─ HTTP API against a fake runner
async function http() {
  const config = loadConfig({}, { eth: [{ address: '192.168.1.14', netmask: '255.255.255.0', family: 'IPv4', internal: false, mac: '', cidr: null }] } as never)
  const events: { event: string }[] = []
  let release: () => void = () => {}
  let seenSignal: AbortSignal | null = null
  const runner = (_p: string, _t: string, onProgress: (n: number) => void, signal: AbortSignal) =>
    new Promise<string>((resolve, reject) => {
      seenSignal = signal
      onProgress(40)
      release = () => resolve(FIXTURE)
      signal.addEventListener('abort', () => reject(new Error('cancelled')))
    })
  const inventory = new Inventory()
  const audit = (e: { event: string }) => { events.push(e) }
  const manager = new ScanManager({ runner, inventory, audit })
  const vulns = new VulnManager({ audit, source: { fetch: async () => ({ ok: false, status: 500, json: async () => ({}) }), cache: new Cache(), sleep: async () => undefined } })
  const server = createApp({ config, manager, inventory, audit, vulns, nmap: { path: 'nmap', version: '7.95' } })
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r))
  const port = (server.address() as AddressInfo).port
  const app = createApp({ config, manager, inventory, audit, vulns, nmap: { path: 'nmap', version: '7.95' } }, port) // host checks use the real port
  server.close()
  await new Promise<void>((r) => app.listen(port, '127.0.0.1', r))
  const base = `http://127.0.0.1:${port}`
  const H = { 'Content-Type': 'application/json', 'X-VANOS-Client': '1' }
  const call = async (path: string, init: RequestInit = {}) => {
    const r = await fetch(base + path, init)
    const text = await r.text()
    return { status: r.status, body: text ? JSON.parse(text) : null, headers: r.headers }
  }

  const health = await call('/api/health')
  check('GET /api/health reports nmap and scopes', health.status === 200 && health.body.nmapReady && health.body.scopes[0] === '192.168.1.0/24')
  const noHdr = await call('/api/scans', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{"target":"192.168.1.0/24","profile":"quick"}' })
  check('POST without X-VANOS-Client is refused', noHdr.status === 403)
  const evil = await call('/api/scans', { method: 'POST', headers: { ...H, Origin: 'https://evil.example' }, body: '{"target":"192.168.1.0/24","profile":"quick"}' })
  check('Requests from another website (Origin) are refused', evil.status === 403)
  const dev = await call('/api/health', { headers: { Origin: 'http://localhost:5173' } })
  check('The Vite dev origin is allowed and gets CORS headers', dev.status === 200 && dev.headers.get('access-control-allow-origin') === 'http://localhost:5173')
  const pre = await call('/api/scans', { method: 'OPTIONS', headers: { Origin: 'http://localhost:5173', 'Access-Control-Request-Method': 'POST' } })
  check('CORS preflight succeeds for the dev origin', pre.status === 204)
  const rebind = await new Promise<number>((resolve) => {
    // fetch() will not let a script override Host, so use a raw request
    const rq = httpRequest({ host: '127.0.0.1', port, path: '/api/health', headers: { Host: 'evil.example' } }, (r) => { r.resume(); resolve(r.statusCode ?? 0) })
    rq.on('error', () => resolve(0))
    rq.end()
  })
  check('Wrong Host header (DNS rebinding) is refused', rebind === 403, `status ${rebind}`)
  const badTarget = await call('/api/scans', { method: 'POST', headers: H, body: '{"target":"8.8.8.8","profile":"quick"}' })
  check('Public target is rejected with 400 and audited', badTarget.status === 400 && events.some((e) => e.event === 'scan_rejected'))
  const inject = await call('/api/scans', { method: 'POST', headers: H, body: '{"target":"192.168.1.1; calc","profile":"quick"}' })
  check('Command-injection style target is rejected', inject.status === 400)
  const badProfile = await call('/api/scans', { method: 'POST', headers: H, body: '{"target":"192.168.1.0/24","profile":"nuke"}' })
  check('Unknown profile is rejected', badProfile.status === 400)
  const bigBody = await fetch(base + '/api/scans', { method: 'POST', headers: H, body: JSON.stringify({ target: 'x'.repeat(5000), profile: 'quick' }) }).then((r) => r.status).catch(() => 413)
  check('Oversized body is rejected', bigBody === 413)
  const badJson = await call('/api/scans', { method: 'POST', headers: H, body: '{nope' })
  check('Invalid JSON gives 400', badJson.status === 400)
  const wrongType = await call('/api/scans', { method: 'POST', headers: { 'X-VANOS-Client': '1', 'Content-Type': 'text/plain' }, body: '{}' })
  check('Non-JSON content type gives 415', wrongType.status === 415)

  const start = await call('/api/scans', { method: 'POST', headers: H, body: '{"target":"192.168.1.0/24","profile":"standard"}' })
  check('A valid scan is accepted (202)', start.status === 202 && typeof start.body.id === 'string')
  const second = await call('/api/scans', { method: 'POST', headers: H, body: '{"target":"192.168.1.0/24","profile":"quick"}' })
  check('A second scan while one runs gives 409', second.status === 409)
  const mid = await call(`/api/scans/${start.body.id}`)
  check('Running scan reports progress', mid.body.status === 'running' && mid.body.progress === 40)
  release()
  await new Promise((r) => setTimeout(r, 50))
  const done = await call(`/api/scans/${start.body.id}`)
  check('Finished scan returns parsed hosts', done.body.status === 'done' && done.body.hosts.length === 3 && done.body.progress === 100)
  const inv = await call('/api/inventory')
  check('Inventory is filled and sorted by IP', inv.body.length === 3 && inv.body[0].ip === '192.168.1.1' && inv.body[0].firstSeen === inv.body[0].lastSeen)

  const vNoHdr = await call('/api/vulns', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' })
  check('POST /api/vulns without X-VANOS-Client is refused', vNoHdr.status === 403)
  const vUnknown = await call('/api/vulns', { method: 'POST', headers: H, body: '{"scanId":"does-not-exist"}' })
  check('Analysis of an unknown scan gives 404', vUnknown.status === 404)
  const vStart = await call('/api/vulns', { method: 'POST', headers: H, body: JSON.stringify({ scanId: start.body.id }) })
  check('Analysis of a finished scan is accepted (202)', vStart.status === 202 && typeof vStart.body.id === 'string')
  let vJob = await call(`/api/vulns/${vStart.body.id}`)
  for (let i = 0; i < 50 && vJob.body.status === 'running'; i++) { await new Promise((r) => setTimeout(r, 40)); vJob = await call(`/api/vulns/${vStart.body.id}`) }
  check('Analysis finishes and reports every scanned host', vJob.body.status === 'done' && vJob.body.hosts.length === 3 && vJob.body.warnings.length > 0, `${vJob.body.status} ${vJob.body.warnings?.length}`)
  const vLatest = await call('/api/vulns/latest')
  check('Latest analysis can be fetched', vLatest.status === 200 && vLatest.body.id === vStart.body.id)

  const s3 = await call('/api/scans', { method: 'POST', headers: H, body: '{"target":"192.168.1.0/24","profile":"quick"}' })
  const cancel = await call(`/api/scans/${s3.body.id}`, { method: 'DELETE', headers: H })
  await new Promise((r) => setTimeout(r, 30))
  const cancelled = await call(`/api/scans/${s3.body.id}`)
  check('A running scan can be cancelled and the runner is signalled', cancel.status === 202 && cancelled.body.status === 'cancelled' && (seenSignal as AbortSignal | null)?.aborted === true)
  const list = await call('/api/scans')
  check('Scan list omits host payloads', list.body.length === 2 && list.body.every((j: { hosts: unknown[] }) => j.hosts.length === 0))
  const clear = await call('/api/inventory', { method: 'DELETE', headers: H })
  const after = await call('/api/inventory')
  check('Inventory can be cleared', clear.status === 200 && after.body.length === 0 && events.some((e) => e.event === 'inventory_cleared'))
  check('Start, end and cancel events were audited', ['scan_start', 'scan_end', 'scan_cancelled'].every((k) => events.some((e) => e.event === k)))
  const nf = await call('/api/nope')
  check('Unknown route gives 404', nf.status === 404)

  // nmap missing: scan refused with 503 (not a crash)
  const app2 = createApp({ config, manager, inventory, audit, vulns, nmap: { path: null, version: null } }, port + 1)
  await new Promise<void>((r) => app2.listen(port + 1, '127.0.0.1', r))
  const noNmap = await fetch(`http://127.0.0.1:${port + 1}/api/scans`, { method: 'POST', headers: H, body: '{"target":"192.168.1.0/24","profile":"quick"}' })
  check('Missing nmap gives a clear 503', noNmap.status === 503)
  app2.close()
  app.close()
}

await http()
console.log(failed ? `\n${failed} check(s) FAILED` : '\nAll checks passed')
process.exit(failed ? 1 : 0)
