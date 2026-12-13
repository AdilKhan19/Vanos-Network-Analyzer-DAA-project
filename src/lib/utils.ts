import clsx, { type ClassValue } from 'clsx'
import type { Severity } from '@/types'

export const cn = (...v: ClassValue[]) => clsx(v)

export const SEVERITY_COLOR: Record<Severity, string> = {
  critical: '#ff0055',
  high: '#ffaa00',
  medium: '#f5e642',
  low: '#4da6ff',
  secure: '#00ff9d',
}

export const SEVERITY_LABEL: Record<Severity, string> = {
  critical: 'Critical',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
  secure: 'Secure',
}

export const SEVERITY_ORDER: Severity[] = ['critical', 'high', 'medium', 'low', 'secure']

export function riskToSeverity(risk: number): Severity {
  if (risk >= 75) return 'critical'
  if (risk >= 55) return 'high'
  if (risk >= 35) return 'medium'
  if (risk >= 18) return 'low'
  return 'secure'
}

export function cvssToSeverity(score: number): Severity {
  if (score >= 9) return 'critical'
  if (score >= 7) return 'high'
  if (score >= 4) return 'medium'
  return 'low'
}

export const fmtNumber = (n: number) => new Intl.NumberFormat('en-US').format(n)

export const fmtDate = (iso: string) =>
  new Date(iso).toLocaleDateString('en-GB', { day: '2-digit', month: 'short', year: 'numeric' })

export const fmtMoney = (k: number) => `$${fmtNumber(k)}k`

/** Deterministic PRNG (stable visuals between renders). */
export function mulberry32(seed: number) {
  let a = seed >>> 0
  return () => {
    a = (a + 0x6d2b79f5) >>> 0
    let t = a
    t = Math.imul(t ^ (t >>> 15), t | 1)
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61)
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
}

export function hashString(s: string) {
  let h = 2166136261
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i)
    h = Math.imul(h, 16777619)
  }
  return h >>> 0
}

export function downloadBlob(filename: string, content: string, mime = 'text/plain') {
  const blob = new Blob([content], { type: `${mime};charset=utf-8` })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  document.body.appendChild(a)
  a.click()
  a.remove()
  setTimeout(() => URL.revokeObjectURL(url), 500)
}

export function toCsv(rows: Record<string, string | number | boolean>[]) {
  if (!rows.length) return ''
  const headers = Object.keys(rows[0])
  const esc = (v: string | number | boolean) => `"${String(v).replace(/"/g, '""')}"`
  return [headers.join(','), ...rows.map((r) => headers.map((h) => esc(r[h])).join(','))].join('\n')
}

export function loadStored<T>(key: string, fallback: T): T {
  try {
    const raw = localStorage.getItem(key)
    return raw ? ({ ...fallback, ...JSON.parse(raw) } as T) : fallback
  } catch {
    return fallback
  }
}

export function saveStored(key: string, value: unknown) {
  try {
    localStorage.setItem(key, JSON.stringify(value))
  } catch {
    /* storage unavailable */
  }
}

export const clamp = (v: number, min: number, max: number) => Math.min(max, Math.max(min, v))

export const fmtDateTime = (iso: string) =>
  new Date(iso).toLocaleString('en-GB', { day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit', hour12: false })
