/**
 * Checks for Step 3 (real topology): graph building from scan hosts, link edits, import/export, and Dinic on the result.
 * Run with:  npm run verify:live   (no network, nmap or scanner needed)
 */
import { dinic } from '../src/lib/algorithms'
import { PROFILE_LABEL, baseCapacity, computeIsolation, reachableAfter, type CapacityProfile } from '../src/lib/isolation'
import {
  EMPTY_EDITS, INET, addLink, applyImport, buildLiveNetwork, estimateRisk, exportLinks, groupNetworks, inferGateway, inferType, linkIdOf, moveHost, parseLinkImport, pickHosts, removeLink, validName,
  type TopoEdits,
} from '../src/lib/liveNetwork'
import type { InventoryHost, VulnHost } from '../src/lib/scannerApi'

let failed = 0
const check = (name: string, ok: boolean, extra = '') => {
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${extra ? '  ' + extra : ''}`)
  if (!ok) failed++
}

const host = (ip: string, ports: number[] = [], extra: Partial<InventoryHost> = {}): InventoryHost => ({
  ip, mac: '', vendor: '', hostnames: [], os: '', osAccuracy: 0, latencyMs: null,
  ports: ports.map((port) => ({ port, protocol: 'tcp', service: '', product: '', version: '', extraInfo: '', cpe: [] })),
  firstSeen: '2026-11-09T09:00:00Z', lastSeen: '2026-11-09T09:00:00Z', lastScanId: 'scan-new', ...extra,
})

const hosts = [
  host('192.168.100.14', [80]),
  host('192.168.100.1', [53, 80]),
  host('192.168.100.43', [445]),
  host('192.168.100.7', [5432]),
  host('192.168.100.16', [], { lastScanId: 'scan-old', lastSeen: '2026-11-08T09:00:00Z' }),
  host('10.20.0.5', [22], { lastScanId: 'scan-uni', lastSeen: '2026-11-01T09:00:00Z' }),
]
const GW = '192.168.100.1'
const ids = (m: ReturnType<typeof buildLiveNetwork>) => new Set(m?.model.links.map((l) => l.id))

// 1 ─ grouping and host selection
{
  const g = groupNetworks(hosts)
  check('hosts are grouped per /24, most recently seen network first', g.length === 2 && g[0].key === '192.168.100' && g[1].key === '10.20.0')
  check('only the newest scan is used unless older hosts are requested', pickHosts(g[0], false).length === 4 && pickHosts(g[0], true).length === 5)
}

// 2 ─ gateway and type inference
{
  const home = hosts.slice(0, 4)
  check('gateway defaults to .1', inferGateway(home, '192.168.100') === GW)
  check('a chosen gateway wins; an unknown one falls back', inferGateway(home, '192.168.100', '192.168.100.43') === '192.168.100.43' && inferGateway(home, '192.168.100', '1.2.3.4') === GW)
  check('without .1 or .254 the DNS host, then the lowest IP, is used', inferGateway([host('10.0.0.9'), host('10.0.0.5', [53])], '10.0.0') === '10.0.0.5' && inferGateway([host('10.0.0.9'), host('10.0.0.5')], '10.0.0') === '10.0.0.5')
  check('types: gateway router, database, windows workstation, web server, silent host workstation', inferType(hosts[1], true) === 'router' && inferType(hosts[3], false) === 'database' && inferType(hosts[2], false) === 'workstation' && inferType(hosts[0], false) === 'server' && inferType(host('1.1.1.1'), false) === 'workstation')
  check('port-based risk estimate is capped and grows with open ports', estimateRisk(0) < estimateRisk(2) && estimateRisk(40) === 35)
}

// 3 ─ star topology
const home = hosts.slice(0, 4)
const star = buildLiveNetwork({ netKey: '192.168.100', label: '192.168.100.0/24', hosts: home, edits: EMPTY_EDITS, vulns: null })!
{
  const m = star.model
  check('star: internet + 4 hosts, a locked uplink and one link per non-gateway host', m.assets.length === 5 && m.links.length === 4 && m.lockedLink === linkIdOf(INET, GW))
  check('star: every host is directly linked to the gateway', home.filter((h) => h.ip !== GW).every((h) => ids(star).has(linkIdOf(GW, h.ip))))
  check('layout gives every node a finite position and the view box is valid', m.assets.every((a) => Number.isFinite(a.x) && Number.isFinite(a.y)) && m.viewBox.split(' ').every((n) => Number.isFinite(Number(n))))
  check('no vulnerability data: every risk is an estimate and nothing claims CVEs', star.matched === 0 && star.estimated === 4 && m.assets.filter((a) => a.id !== INET).every((a) => a.riskEstimated && a.vulns === 0))
}

// 4 ─ Dinic on the star: the answer is one link
for (const profile of ['cost', 'segmentation', 'uniform'] as CapacityProfile[]) {
  const m = star.model
  const target = '192.168.100.43'
  const r = computeIsolation(m, GW, [target], (l) => baseCapacity(m, l, profile))
  const reach = reachableAfter(m, GW, new Set(r.cut))
  check(`star + Dinic (${PROFILE_LABEL[profile]}): isolating one host cuts exactly its own link`, r.cut.length === 1 && r.cut[0] === linkIdOf(GW, target) && !reach.has(target) && reach.has('192.168.100.14'))
}
{
  const m = star.model
  const r = computeIsolation(m, INET, ['192.168.100.43'], (l) => baseCapacity(m, l, 'cost'))
  check('internet as source still cuts only the host link (the locked uplink is never chosen)', r.cut.length === 1 && r.cut[0] === linkIdOf(GW, '192.168.100.43'))
}

// 5 ─ edits: virtual switch, move host, remove, re-add
const hostSet = new Set(home.map((h) => h.ip))
let edits: TopoEdits = EMPTY_EDITS
edits = { ...edits, hosts: { sw1: { type: 'switch' } } }
edits = addLink(edits, { a: GW, b: 'sw1' }, GW, hostSet)
edits = moveHost(edits, '192.168.100.43', 'sw1', GW, hostSet)
edits = moveHost(edits, '192.168.100.7', 'sw1', GW, hostSet)
const multi = buildLiveNetwork({ netKey: '192.168.100', label: 'x', hosts: home, edits, vulns: null })!
{
  const m = multi.model
  check('virtual switch appears as a node named only in a link', !!m.byId['sw1'] && m.byId['sw1'].virtual === true && m.byId['sw1'].type === 'switch')
  check('moved hosts hang off the switch and lose their gateway link', ids(multi).has(linkIdOf('sw1', '192.168.100.43')) && !ids(multi).has(linkIdOf(GW, '192.168.100.43')) && !ids(multi).has(linkIdOf(GW, '192.168.100.7')))
  check('gateway-to-switch is a trunk (both ends are network devices)', m.trunkLinks.has(linkIdOf(GW, 'sw1')) && !m.trunkLinks.has(linkIdOf('sw1', '192.168.100.43')))

  // multi-switch: protecting two hosts behind the switch is cheaper at the shared trunk than at the two host links
  const cap = (l: { id: string }) => (l.id === linkIdOf(GW, 'sw1') ? 3 : 4)
  const r = computeIsolation(m, GW, ['192.168.100.43', '192.168.100.7'], cap)
  const reach = reachableAfter(m, GW, new Set(r.cut))
  check('multi-switch: Dinic cuts the shared trunk (3) instead of two host links (8)', r.flow === 3 && r.cut.length === 1 && r.cut[0] === linkIdOf(GW, 'sw1') && !reach.has('192.168.100.43') && !reach.has('192.168.100.7') && reach.has('192.168.100.14'))
  const only = computeIsolation(m, GW, ['192.168.100.43'], cap)
  check('multi-switch: one host behind a shared trunk is still isolated by the cheapest single link', only.flow === 3 && only.cut[0] === linkIdOf(GW, 'sw1'))
}
{
  const back = moveHost(edits, '192.168.100.43', GW, GW, hostSet)
  const m2 = buildLiveNetwork({ netKey: 'k', label: 'x', hosts: home, edits: back, vulns: null })!
  check('moving a host back behind the gateway restores the star link', ids(m2).has(linkIdOf(GW, '192.168.100.43')) && !ids(m2).has(linkIdOf('sw1', '192.168.100.43')))
  const rm = removeLink(EMPTY_EDITS, GW, '192.168.100.14', GW, hostSet)
  const m3 = buildLiveNetwork({ netKey: 'k', label: 'x', hosts: home, edits: rm, vulns: null })!
  const orphan = dinic(m3.model.nodeIds, m3.model.links.map((l) => ({ id: l.id, u: l.source, v: l.target, cap: 3 })), GW, ['192.168.100.14'])
  check('removing a link leaves the host unreachable (flow 0, nothing to cut)', !ids(m3).has(linkIdOf(GW, '192.168.100.14')) && orphan.flow === 0)
  check('adding the removed star link back un-removes it', ids(buildLiveNetwork({ netKey: 'k', label: 'x', hosts: home, edits: addLink(rm, { a: '192.168.100.14', b: GW }, GW, hostSet), vulns: null })!).has(linkIdOf(GW, '192.168.100.14')))
  const dup = addLink(addLink(EMPTY_EDITS, { a: 'a1', b: 'b1' }, GW, hostSet), { a: 'b1', b: 'a1', label: 'x' }, GW, hostSet)
  check('the same pair added twice (either order) is stored once', dup.added.length === 1)
}

// 6 ─ edits survive a re-scan (new hosts get the default star link, old edits stay)
{
  const more = [...home, host('192.168.100.99', [22])]
  const m = buildLiveNetwork({ netKey: 'k', label: 'x', hosts: more, edits, vulns: null })!
  check('after a re-scan: the new host joins the gateway, earlier edits stay', ids(m).has(linkIdOf(GW, '192.168.100.99')) && ids(m).has(linkIdOf('sw1', '192.168.100.43')))
}

// 7 ─ import / export
{
  const csv = parseLinkImport('a,b,label,trust\n192.168.100.1,sw-lab-1\nsw-lab-1,192.168.100.14,uplink,trust\n# comment\n\nsw-lab-1 -> 192.168.100.7')
  check('CSV import reads arrows, labels, trust flags, comments and the header', csv.errors.length === 0 && csv.links.length === 3 && csv.links[1].label === 'uplink' && csv.links[1].trust === true)
  const json = parseLinkImport('[{"a":"x1","b":"x2"},["x2","x3","l",true],{"source":"x3","target":"x4"}]')
  check('JSON import accepts objects, tuples and source/target', json.errors.length === 0 && json.links.length === 3 && json.links[1].trust === true)
  check('JSON {"links": [...]} wrapper works', parseLinkImport('{"links":[{"a":"p","b":"q"}]}').links.length === 1)
  const bad = parseLinkImport('onlyone\nok1,ok2\nbad name,ok3\nsame,same\n"><script>,x')
  check('bad lines are reported and skipped, good ones kept', bad.links.length === 1 && bad.errors.length === 4, bad.errors.join(' | '))
  check('names are validated (no spaces, pipes, html, empty, "inet", long)', !!validName('a b') && !!validName('a|b') && !!validName('<x>') && !!validName('') && !!validName(INET) && !!validName('x'.repeat(41)) && validName('sw-lab_1.x:2') === null)
  check('invalid JSON and empty input give errors, not exceptions', parseLinkImport('[{').errors.length === 1 && parseLinkImport('   ').errors.length === 1)

  const imported = applyImport(EMPTY_EDITS, csv.links, GW, hostSet, true)
  const mi = buildLiveNetwork({ netKey: 'k', label: 'x', hosts: home, edits: imported, vulns: null })!
  check('import: host placed behind sw-lab-1 loses its gateway link; gateway-to-switch link is added', !ids(mi).has(linkIdOf(GW, '192.168.100.14')) && ids(mi).has(linkIdOf('sw-lab-1', '192.168.100.14')) && ids(mi).has(linkIdOf(GW, 'sw-lab-1')))
  check('import: untouched hosts keep their star link', ids(mi).has(linkIdOf(GW, '192.168.100.43')))
  const keep = applyImport(EMPTY_EDITS, csv.links, GW, hostSet, false)
  check('import without "replace uplinks" keeps the gateway link too', buildLiveNetwork({ netKey: 'k', label: 'x', hosts: home, edits: keep, vulns: null })!.model.links.some((l) => l.id === linkIdOf(GW, '192.168.100.14')))
  const out = exportLinks(mi.model)
  const round = parseLinkImport(out)
  check('export then import gives the same link set', round.errors.length === 0 && round.links.length === mi.model.links.length - 1)
}

// 8 ─ CVE data feeds the risk score
{
  const v: VulnHost[] = [{ ip: '192.168.100.14', hostnames: [], services: [{ port: 80, protocol: 'tcp', service: 'http', product: 'x', version: '1', cpe: 'cpe:x', totalKnown: 3, findings: [{ id: 'CVE-1', cvss: 9, severity: 'critical', vector: '', summary: '', published: '', epss: 0.5, epssPercentile: 0.9, kev: true, kevDue: '', ransomware: false, priority: 'urgent' }, { id: 'CVE-2', cvss: 5, severity: 'medium', vector: '', summary: '', published: '', epss: null, epssPercentile: null, kev: false, kevDue: '', ransomware: false, priority: 'low' }] }], unmatchedPorts: [], counts: { critical: 1, high: 0, medium: 1, low: 0, kev: 1 }, score: 78 },
    { ip: '192.168.100.43', hostnames: [], services: [], unmatchedPorts: [445], counts: { critical: 0, high: 0, medium: 0, low: 0, kev: 0 }, score: 0 }]
  const m = buildLiveNetwork({ netKey: 'k', label: 'x', hosts: home, edits: EMPTY_EDITS, vulns: v })!.model
  const a = m.byId['192.168.100.14']
  const b = m.byId['192.168.100.43']
  check('matched CVEs set the risk, the CVE count and clear the estimate flag', a.risk === 78 && a.vulns === 2 && !a.riskEstimated)
  check('a host analysed but with no matched software is still estimated, not shown as risk 0', b.riskEstimated === true && b.risk > 0 && b.risk <= 35)
}

// 9 ─ critical marks and degenerate inputs
{
  const e: TopoEdits = { ...EMPTY_EDITS, hosts: { '192.168.100.7': { critical: true } } }
  const m = buildLiveNetwork({ netKey: 'k', label: 'x', hosts: home, edits: e, vulns: null })!.model
  check('critical mark sets criticalIds and impact 10', m.criticalIds.length === 1 && m.criticalIds[0] === '192.168.100.7' && m.byId['192.168.100.7'].impact === 10)
  check('an empty host list builds nothing', buildLiveNetwork({ netKey: 'k', label: 'x', hosts: [], edits: EMPTY_EDITS, vulns: null }) === null)
  const single = buildLiveNetwork({ netKey: 'k', label: 'x', hosts: [host('10.0.0.1')], edits: EMPTY_EDITS, vulns: null })!.model
  check('a single-host network (just the gateway) builds without errors', single.assets.length === 2 && single.links.length === 1)
  const big = buildLiveNetwork({ netKey: 'k', label: 'x', hosts: Array.from({ length: 120 }, (_, i) => host(`10.0.0.${i + 1}`)), edits: EMPTY_EDITS, vulns: null })!.model
  const spots = new Set(big.assets.map((a) => `${a.x}|${a.y}`))
  check('120 hosts: no two nodes share a position', big.assets.length === 121 && spots.size === 121)
}

console.log(failed ? `\n${failed} check(s) FAILED` : '\nAll checks passed')
process.exit(failed ? 1 : 0)
