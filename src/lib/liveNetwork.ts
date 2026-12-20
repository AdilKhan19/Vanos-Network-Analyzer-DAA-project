import { buildModel, type NetModel } from '@/lib/network'
import type { InventoryHost, VulnHost } from '@/lib/scannerApi'
import type { Asset, DeviceType, Link } from '@/types'

/**
 * Builds the Cyberspace graph from a real scan.
 *
 * A scanner sees hosts, not cables, so the base topology is a star: the gateway sits in the middle and
 * every host hangs off it. That is right for most home networks. Where it is wrong (a switch or a second
 * router in between) the analyst edits the links; the edits are stored per network and re-applied
 * on top of every new scan, so a re-scan never wipes them.
 */

export type LiveType = 'router' | 'switch' | 'server' | 'database' | 'workstation'
export const LIVE_TYPES: LiveType[] = ['router', 'switch', 'server', 'database', 'workstation']
export const TYPE_LABEL: Record<LiveType, string> = { router: 'Router', switch: 'Switch', server: 'Server', database: 'Database', workstation: 'Workstation / device' }

export interface LinkSpec {
  a: string
  b: string
  label?: string
  trust?: boolean
}
export interface HostOverride {
  type?: LiveType
  critical?: boolean
}
export interface TopoEdits {
  gateway?: string
  /** Links the analyst added (or imported). */
  added: LinkSpec[]
  /** Default gateway-to-host links the analyst removed, as pair keys. */
  removed: string[]
  hosts: Record<string, HostOverride>
}
export const EMPTY_EDITS: TopoEdits = { added: [], removed: [], hosts: {} }

export const INET = 'inet'
export const NAME_RE = /^[A-Za-z0-9._:-]{1,40}$/
const MAX_IMPORT = 500

export const pairKey = (a: string, b: string) => (a < b ? `${a}|${b}` : `${b}|${a}`)
export const linkIdOf = (a: string, b: string) => `L:${pairKey(a, b)}`

/* ───────────────────────── networks in the inventory ───────────────────────── */
export interface NetGroup {
  key: string
  label: string
  hosts: InventoryHost[]
  lastSeen: string
}

const IPV4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/
const ipNum = (ip: string) => ip.split('.').reduce((n, o) => n * 256 + Number(o), 0)
export const byIp = (a: string, b: string) => (IPV4.test(a) && IPV4.test(b) ? ipNum(a) - ipNum(b) : a.localeCompare(b))

/** Groups inventory hosts by /24, most recently seen network first. */
export function groupNetworks(hosts: InventoryHost[]): NetGroup[] {
  const map = new Map<string, InventoryHost[]>()
  for (const h of hosts) {
    const m = IPV4.exec(h.ip)
    if (!m) continue
    const key = `${m[1]}.${m[2]}.${m[3]}`
    map.set(key, [...(map.get(key) ?? []), h])
  }
  return [...map.entries()]
    .map(([key, hs]) => ({ key, label: `${key}.0/24`, hosts: hs, lastSeen: hs.reduce((m, h) => (h.lastSeen > m ? h.lastSeen : m), '') }))
    .sort((x, y) => (x.lastSeen < y.lastSeen ? 1 : x.lastSeen > y.lastSeen ? -1 : 0))
}

/** Hosts from the newest scan of this network, or every host ever seen there. */
export function pickHosts(g: NetGroup, includeOlder: boolean): InventoryHost[] {
  if (includeOlder) return g.hosts
  const newest = g.hosts.reduce((a, h) => (h.lastSeen > a.lastSeen ? h : a), g.hosts[0])
  return g.hosts.filter((h) => h.lastScanId === newest.lastScanId)
}

/* ───────────────────────── inference ───────────────────────── */
const DB_PORTS = new Set([1433, 1521, 3306, 5432, 6379, 27017, 9200])
const WIN_PORTS = new Set([135, 139, 445, 3389])
const SRV_PORTS = new Set([21, 22, 23, 25, 53, 80, 110, 143, 443, 8080, 8443])

export function inferGateway(hosts: InventoryHost[], netKey: string, chosen?: string): string | null {
  if (!hosts.length) return null
  if (chosen && hosts.some((h) => h.ip === chosen)) return chosen
  for (const last of ['1', '254']) {
    const ip = `${netKey}.${last}`
    if (hosts.some((h) => h.ip === ip)) return ip
  }
  const dns = hosts.find((h) => h.ports.some((p) => p.port === 53))
  return (dns ?? [...hosts].sort((a, b) => byIp(a.ip, b.ip))[0]).ip
}

export function inferType(h: InventoryHost, isGateway: boolean): LiveType {
  if (isGateway) return 'router'
  const ports = new Set(h.ports.map((p) => p.port))
  if ([...ports].some((p) => DB_PORTS.has(p))) return 'database'
  if ([...ports].some((p) => WIN_PORTS.has(p))) return 'workstation'
  if ([...ports].some((p) => SRV_PORTS.has(p))) return 'server'
  return 'workstation'
}

const SEGMENT: Record<LiveType, string> = { router: 'Gateway', switch: 'Network gear', server: 'Servers', database: 'Servers', workstation: 'Hosts' }
const IMPACT: Record<LiveType, number> = { router: 9, switch: 8, database: 9, server: 6, workstation: 3 }

/** Rough exposure when no software version was matched: more open ports, more surface. Capped at 35. */
export const estimateRisk = (openPorts: number) => Math.min(35, openPorts === 0 ? 8 : 14 + openPorts * 5)

function portLabel(p: InventoryHost['ports'][number]) {
  return p.product ? `${p.product}${p.version ? ' ' + p.version : ''}` : p.service || String(p.port)
}

/* ───────────────────────── layout ───────────────────────── */
const TYPE_RANK: Record<string, number> = { external: 0, router: 1, switch: 2, server: 3, database: 4, workstation: 5 }

/** Layered left-to-right layout by hop distance from the internet; wide layers wrap into sub-columns. */
export function layout(assets: Asset[], links: Link[], root: string): void {
  const adj = new Map<string, string[]>(assets.map((a) => [a.id, []]))
  for (const l of links) { adj.get(l.source)?.push(l.target); adj.get(l.target)?.push(l.source) }
  const depth = new Map<string, number>([[root, 0]])
  const q = [root]
  for (let h = 0; h < q.length; h++) for (const n of adj.get(q[h]) ?? []) if (!depth.has(n)) { depth.set(n, (depth.get(q[h]) ?? 0) + 1); q.push(n) }
  const maxD = Math.max(0, ...depth.values())
  const layers = new Map<number, Asset[]>()
  for (const a of assets) {
    const d = depth.get(a.id) ?? maxD + 1 // not connected to anything: its own column on the right
    layers.set(d, [...(layers.get(d) ?? []), a])
  }
  const PER_COL = 10
  const STEP_Y = 76
  const COL_W = 140
  let x = 0
  for (const d of [...layers.keys()].sort((p, q2) => p - q2)) {
    const nodes = (layers.get(d) ?? []).sort((p, r) => (TYPE_RANK[p.type] ?? 9) - (TYPE_RANK[r.type] ?? 9) || byIp(p.ip, r.ip) || p.id.localeCompare(r.id))
    const cols = Math.ceil(nodes.length / PER_COL)
    nodes.forEach((a, i) => {
      const col = Math.floor(i / PER_COL)
      const inCol = Math.min(PER_COL, nodes.length - col * PER_COL)
      const row = i % PER_COL
      a.x = x + col * COL_W
      a.y = (row - (inCol - 1) / 2) * STEP_Y + (col % 2 ? STEP_Y / 2 : 0)
    })
    x += Math.max(1, cols) * COL_W + 130
  }
}

/* ───────────────────────── build ───────────────────────── */
export interface LiveBuildInput {
  netKey: string
  label: string
  hosts: InventoryHost[]
  edits: TopoEdits
  vulns: VulnHost[] | null
}
export interface LiveBuild {
  model: NetModel
  gateway: string
  /** Hosts whose risk comes from matched CVEs / estimated from ports. */
  matched: number
  estimated: number
}

export function buildLiveNetwork(input: LiveBuildInput): LiveBuild | null {
  const { netKey, hosts, edits, vulns } = input
  const gateway = inferGateway(hosts, netKey, edits.gateway)
  if (!gateway) return null
  const vBy = new Map((vulns ?? []).map((v) => [v.ip, v]))

  let matched = 0
  let estimated = 0
  const assets: Asset[] = [
    { id: INET, hostname: 'internet', ip: 'Untrusted', type: 'external', segment: 'External', os: 'n/a', risk: 62, impact: 1, vulns: 0, services: [], critical: false, owner: 'ISP', x: 0, y: 0 },
  ]
  for (const h of [...hosts].sort((a, b) => byIp(a.ip, b.ip))) {
    const isGw = h.ip === gateway
    const type = edits.hosts[h.ip]?.type ?? inferType(h, isGw)
    const critical = !!edits.hosts[h.ip]?.critical
    const v = vBy.get(h.ip)
    const hasMatch = !!v && v.services.length > 0
    const count = v ? v.services.reduce((n, s) => n + s.findings.length, 0) : 0
    const risk = hasMatch ? v.score : estimateRisk(h.ports.length)
    if (hasMatch) matched++
    else estimated++
    assets.push({
      id: h.ip,
      hostname: h.hostnames[0] ?? h.ip,
      ip: h.ip,
      type,
      segment: SEGMENT[type],
      os: h.os || 'Not detected',
      risk,
      impact: critical ? 10 : IMPACT[type],
      vulns: count,
      services: h.ports.map(portLabel),
      critical,
      owner: h.vendor || 'Unknown vendor',
      x: 0,
      y: 0,
      riskEstimated: !hasMatch,
    })
  }

  // virtual devices: named only in a link (e.g. a switch that never answers a scan)
  const known = new Set(assets.map((a) => a.id))
  for (const l of edits.added) for (const n of [l.a, l.b]) {
    if (known.has(n)) continue
    known.add(n)
    const sw = edits.hosts[n]?.type ?? 'switch'
    assets.push({ id: n, hostname: n, ip: IPV4.test(n) ? n : '-', type: sw, segment: SEGMENT[sw], os: 'Not scanned', risk: 10, impact: edits.hosts[n]?.critical ? 10 : IMPACT[sw], vulns: 0, services: [], critical: !!edits.hosts[n]?.critical, owner: 'Added by you', x: 0, y: 0, virtual: true, riskEstimated: true })
  }

  const links: Link[] = [{ id: linkIdOf(INET, gateway), source: INET, target: gateway, encrypted: false, label: 'uplink' }]
  const seen = new Set<string>([pairKey(INET, gateway)])
  const removed = new Set(edits.removed)
  const trust = new Set<string>()
  for (const h of hosts) {
    if (h.ip === gateway) continue
    const k = pairKey(gateway, h.ip)
    if (removed.has(k)) continue
    seen.add(k)
    links.push({ id: linkIdOf(gateway, h.ip), source: gateway, target: h.ip, encrypted: false })
  }
  for (const l of edits.added) {
    const k = pairKey(l.a, l.b)
    if (seen.has(k) || l.a === l.b) continue
    seen.add(k)
    links.push({ id: linkIdOf(l.a, l.b), source: l.a, target: l.b, encrypted: false, label: l.label })
    if (l.trust) trust.add(linkIdOf(l.a, l.b))
  }

  const infra = new Set<DeviceType>(['router', 'switch', 'firewall'])
  const byId = new Map(assets.map((a) => [a.id, a]))
  const trunk = new Set(links.filter((l) => infra.has(byId.get(l.source)?.type as DeviceType) && infra.has(byId.get(l.target)?.type as DeviceType) && l.source !== INET && l.target !== INET).map((l) => l.id))

  layout(assets, links, INET)
  const model = buildModel({ key: `live:${netKey}`, kind: 'live', assets, links, defaultSource: gateway, lockedLink: linkIdOf(INET, gateway), trustLinks: trust, trunkLinks: trunk })
  return { model, gateway, matched, estimated }
}

/* ───────────────────────── edits ───────────────────────── */
export function validName(n: string): string | null {
  if (!n) return 'Enter a device.'
  if (n === INET) return 'Use the gateway for the internet uplink.'
  if (!NAME_RE.test(n)) return 'Use letters, digits, dot, dash, colon or underscore (max 40).'
  return null
}

const isStar = (a: string, b: string, gateway: string, hosts: ReadonlySet<string>) =>
  (a === gateway && hosts.has(b)) || (b === gateway && hosts.has(a))

export function addLink(e: TopoEdits, spec: LinkSpec, gateway: string, hosts: ReadonlySet<string>): TopoEdits {
  const k = pairKey(spec.a, spec.b)
  if (isStar(spec.a, spec.b, gateway, hosts)) return { ...e, removed: e.removed.filter((x) => x !== k) }
  const rest = e.added.filter((l) => pairKey(l.a, l.b) !== k)
  return { ...e, added: [...rest, spec] }
}

export function removeLink(e: TopoEdits, a: string, b: string, gateway: string, hosts: ReadonlySet<string>): TopoEdits {
  const k = pairKey(a, b)
  if (isStar(a, b, gateway, hosts)) return e.removed.includes(k) ? e : { ...e, removed: [...e.removed, k] }
  return { ...e, added: e.added.filter((l) => pairKey(l.a, l.b) !== k) }
}

/** Puts `host` behind `parent`: its gateway link and any link you added to it are dropped, then parent-host is added. */
export function moveHost(e: TopoEdits, host: string, parent: string, gateway: string, hosts: ReadonlySet<string>): TopoEdits {
  let next: TopoEdits = { ...e, added: e.added.filter((l) => l.a !== host && l.b !== host) }
  if (hosts.has(host) && host !== gateway) next = removeLink(next, gateway, host, gateway, hosts)
  return addLink(next, { a: parent, b: host }, gateway, hosts)
}

/* ───────────────────────── import / export ───────────────────────── */
export interface ImportResult {
  links: LinkSpec[]
  errors: string[]
}

const TRUE_WORDS = new Set(['trust', 'true', '1', 'yes'])
const HEADER_WORDS = new Set(['a', 'from', 'source', 'src', 'host', 'device'])

export function parseLinkImport(text: string): ImportResult {
  const out: ImportResult = { links: [], errors: [] }
  const t = text.trim()
  if (!t) { out.errors.push('Nothing to import.'); return out }
  const push = (a: unknown, b: unknown, label: unknown, trust: unknown, where: string) => {
    const x = String(a ?? '').trim()
    const y = String(b ?? '').trim()
    const err = validName(x) ?? validName(y)
    if (err) { out.errors.push(`${where}: ${err}`); return }
    if (x === y) { out.errors.push(`${where}: a device cannot link to itself.`); return }
    const lab = String(label ?? '').trim().slice(0, 24)
    out.links.push({ a: x, b: y, ...(lab ? { label: lab } : {}), ...(trust === true || TRUE_WORDS.has(String(trust ?? '').trim().toLowerCase()) ? { trust: true } : {}) })
  }
  if (t.startsWith('[') || t.startsWith('{')) {
    let data: unknown
    try { data = JSON.parse(t) } catch { out.errors.push('Not valid JSON.'); return out }
    const arr = Array.isArray(data) ? data : (data as { links?: unknown }).links
    if (!Array.isArray(arr)) { out.errors.push('Expected an array of links or {"links": [...]}.'); return out }
    arr.slice(0, MAX_IMPORT).forEach((r, i) => {
      if (Array.isArray(r)) push(r[0], r[1], r[2], r[3], `item ${i + 1}`)
      else if (r && typeof r === 'object') {
        const o = r as Record<string, unknown>
        push(o.a ?? o.source ?? o.from, o.b ?? o.target ?? o.to, o.label, o.trust, `item ${i + 1}`)
      } else out.errors.push(`item ${i + 1}: not a link.`)
    })
    if (arr.length > MAX_IMPORT) out.errors.push(`Only the first ${MAX_IMPORT} links were read.`)
    return out
  }
  const lines = t.split(/\r?\n/)
  let read = 0
  lines.forEach((raw, i) => {
    const line = raw.trim()
    if (!line || line.startsWith('#')) return
    if (read >= MAX_IMPORT) { if (read === MAX_IMPORT) { out.errors.push(`Only the first ${MAX_IMPORT} lines were read.`); read++ } return }
    const parts = /<?->/.test(line) ? line.split(/\s*<?->\s*/) : /[,;\t]/.test(line) ? line.split(/\s*[,;\t]\s*/) : line.split(/\s+/)
    if (parts.length < 2) { out.errors.push(`line ${i + 1}: need two devices.`); return }
    if (i === 0 && HEADER_WORDS.has(parts[0].toLowerCase())) return
    read++
    push(parts[0], parts[1], parts[2], parts[3], `line ${i + 1}`)
  })
  return out
}

/** Applies imported links. Hosts that the import attaches somewhere else lose their default gateway link. */
export function applyImport(e: TopoEdits, links: LinkSpec[], gateway: string, hosts: ReadonlySet<string>, replaceUplinks: boolean): TopoEdits {
  let next = e
  const touched = new Set<string>()
  const toGateway = new Set<string>()
  for (const l of links) {
    next = addLink(next, l, gateway, hosts)
    for (const n of [l.a, l.b]) if (hosts.has(n) && n !== gateway) touched.add(n)
    if (l.a === gateway) toGateway.add(l.b)
    if (l.b === gateway) toGateway.add(l.a)
  }
  if (replaceUplinks) for (const h of touched) if (!toGateway.has(h)) next = removeLink(next, gateway, h, gateway, hosts)
  return next
}

export function exportLinks(m: NetModel): string {
  const rows = m.links.filter((l) => l.id !== m.lockedLink).map((l) => [l.source, l.target, l.label ?? '', m.trustLinks.has(l.id) ? 'trust' : ''])
  return ['a,b,label,trust', ...rows.map((r) => r.join(','))].join('\n')
}

/* ───────────────────────── persistence ───────────────────────── */
const KEY = 'vanos.livetopo.v1'

export function loadEdits(netKey: string): TopoEdits {
  try {
    const all = JSON.parse(localStorage.getItem(KEY) ?? '{}') as Record<string, Partial<TopoEdits>>
    const e = all[netKey]
    if (!e) return EMPTY_EDITS
    return {
      gateway: typeof e.gateway === 'string' ? e.gateway : undefined,
      added: Array.isArray(e.added) ? e.added.filter((l) => l && !validName(String(l.a)) && !validName(String(l.b))) : [],
      removed: Array.isArray(e.removed) ? e.removed.filter((x) => typeof x === 'string') : [],
      hosts: e.hosts && typeof e.hosts === 'object' ? e.hosts : {},
    }
  } catch {
    return EMPTY_EDITS
  }
}

export function saveEdits(netKey: string, e: TopoEdits) {
  try {
    const all = JSON.parse(localStorage.getItem(KEY) ?? '{}') as Record<string, TopoEdits>
    all[netKey] = e
    localStorage.setItem(KEY, JSON.stringify(all))
  } catch {
    /* storage unavailable */
  }
}
