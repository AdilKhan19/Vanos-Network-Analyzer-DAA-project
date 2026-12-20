/**
 * Client for the local VANOS scanner (server/, started with `npm run server`).
 * In `npm run dev` Vite proxies /api to http://127.0.0.1:8787.
 */

export type ScanProfileId = 'quick' | 'standard' | 'deep'

export interface ScannedPort {
  port: number
  protocol: string
  service: string
  product: string
  version: string
  extraInfo: string
  cpe: string[]
}

export interface ScannedHost {
  ip: string
  mac: string
  vendor: string
  hostnames: string[]
  os: string
  osAccuracy: number
  latencyMs: number | null
  ports: ScannedPort[]
}

export interface ScanJobInfo {
  id: string
  target: string
  profile: ScanProfileId
  status: 'running' | 'done' | 'error' | 'cancelled'
  progress: number
  startedAt: string
  finishedAt?: string
  elapsedSeconds?: number
  hostsUp?: number
  hosts: ScannedHost[]
  error?: string
}

export interface ScannerHealth {
  ok: boolean
  nmap: string | null
  nmapReady: boolean
  scopes: string[]
  detected: string[]
  warnings: string[]
  running: string | null
}

export interface InventoryHost extends ScannedHost {
  firstSeen: string
  lastSeen: string
  lastScanId: string
}

export type Priority = 'urgent' | 'high' | 'medium' | 'low'
export interface VulnFinding {
  id: string
  cvss: number | null
  severity: 'critical' | 'high' | 'medium' | 'low' | 'none'
  vector: string
  summary: string
  published: string
  epss: number | null
  epssPercentile: number | null
  kev: boolean
  kevDue: string
  ransomware: boolean
  priority: Priority
}
export interface VulnService {
  port: number
  protocol: string
  service: string
  product: string
  version: string
  cpe: string
  totalKnown: number
  findings: VulnFinding[]
}
export interface VulnHost {
  ip: string
  hostnames: string[]
  services: VulnService[]
  unmatchedPorts: number[]
  counts: { critical: number; high: number; medium: number; low: number; kev: number }
  score: number
}
export interface VulnJobInfo {
  id: string
  status: 'running' | 'done' | 'error' | 'cancelled'
  phase: string
  progress: number
  startedAt: string
  finishedAt?: string
  hosts: VulnHost[]
  warnings: string[]
  error?: string
}

export class ScannerError extends Error {
  constructor(message: string, readonly status: number) {
    super(message)
  }
}

const HEADERS = { 'Content-Type': 'application/json', 'X-VANOS-Client': '1' }

async function call<T>(path: string, init: RequestInit = {}, timeoutMs = 8000): Promise<T> {
  const ac = new AbortController()
  const timer = setTimeout(() => ac.abort(), timeoutMs)
  try {
    const res = await fetch(path, { ...init, signal: ac.signal })
    const body = await res.json().catch(() => ({}))
    if (!res.ok) throw new ScannerError((body as { error?: string }).error ?? `Scanner returned HTTP ${res.status}`, res.status)
    return body as T
  } catch (e) {
    if (e instanceof ScannerError) throw e
    throw new ScannerError('Cannot reach the scanner. Start it with "npm run server".', 0)
  } finally {
    clearTimeout(timer)
  }
}

export const scanner = {
  health: () => call<ScannerHealth>('/api/health', {}, 3000),
  start: (target: string, profile: ScanProfileId) =>
    call<{ id: string; target: string; profile: ScanProfileId }>('/api/scans', { method: 'POST', headers: HEADERS, body: JSON.stringify({ target, profile }) }),
  get: (id: string) => call<ScanJobInfo>(`/api/scans/${id}`),
  cancel: (id: string) => call<{ cancelled: boolean }>(`/api/scans/${id}`, { method: 'DELETE', headers: HEADERS }),
  inventory: () => call<InventoryHost[]>('/api/inventory'),
  vulnStart: (scanId: string) => call<{ id: string }>('/api/vulns', { method: 'POST', headers: HEADERS, body: JSON.stringify({ scanId }) }),
  vulnLatest: () => call<VulnJobInfo | null>('/api/vulns/latest'),
  vulnGet: (id: string) => call<VulnJobInfo>(`/api/vulns/${id}`),
  vulnCancel: (id: string) => call<{ cancelled: boolean }>(`/api/vulns/${id}`, { method: 'DELETE', headers: HEADERS }),
}
