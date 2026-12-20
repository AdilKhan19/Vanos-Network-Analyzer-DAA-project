import type { Severity } from '@/types'

/** One point of the exposure trend. Recorded from real analyses, one per scan/CVE-analysis, kept in this browser. */
export interface TrendPoint {
  t: string
  key: string
  label: string
  exposure: number
  critical: number
  high: number
  medium: number
  low: number
  hosts: number
}

const KEY = 'vanos.snapshots.v1'
const MAX = 60

export const sevCounts = (s: Record<Severity, number>) => ({ critical: s.critical, high: s.high, medium: s.medium, low: s.low })

export function loadTrend(netKey: string): TrendPoint[] {
  try {
    const all = JSON.parse(localStorage.getItem(KEY) ?? '{}') as Record<string, TrendPoint[]>
    return Array.isArray(all[netKey]) ? all[netKey] : []
  } catch {
    return []
  }
}

/** Appends a point unless one with the same key (same scan + same analysis) already exists. Returns the new list. */
export function recordTrend(netKey: string, p: Omit<TrendPoint, 'label'>): TrendPoint[] {
  const cur = loadTrend(netKey)
  if (cur.some((x) => x.key === p.key)) return cur
  const label = new Date(p.t).toLocaleDateString('en-GB', { day: '2-digit', month: 'short' })
  const next = [...cur, { ...p, label }].slice(-MAX)
  try {
    const all = JSON.parse(localStorage.getItem(KEY) ?? '{}') as Record<string, TrendPoint[]>
    all[netKey] = next
    localStorage.setItem(KEY, JSON.stringify(all))
  } catch {
    /* storage unavailable */
  }
  return next
}
