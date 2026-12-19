import type { SecurityEvent, Severity } from '@/types'
import { mulberry32 } from '@/lib/utils'

/** DEMO DATA — synthetic time series generated with a fixed seed. */

const MONTHS = ['Dec', 'Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov']

export interface TrendPoint {
  label: string
  exposure: number
  critical: number
  high: number
  medium: number
  low: number
  remediated: number
}

function buildTrend(): TrendPoint[] {
  const rnd = mulberry32(20261106)
  let exposure = 71
  return MONTHS.map((label, i) => {
    exposure = Math.max(48, Math.min(86, exposure + (rnd() - 0.56) * 7))
    const critical = Math.round(24 + rnd() * 18 + (i > 8 ? 6 : 0))
    const high = Math.round(110 + rnd() * 50)
    const medium = Math.round(330 + rnd() * 70)
    const low = Math.round(520 + rnd() * 90)
    return { label, exposure: Math.round(exposure * 10) / 10, critical, high, medium, low, remediated: Math.round(60 + rnd() * 90) }
  })
}

export const TREND: TrendPoint[] = buildTrend()

export const SEVERITY_DISTRIBUTION: { severity: Severity; count: number }[] = [
  { severity: 'critical', count: 37 },
  { severity: 'high', count: 162 },
  { severity: 'medium', count: 418 },
  { severity: 'low', count: 667 },
]

export const ASSET_RISK_CLASSES: { severity: Severity; count: number }[] = [
  { severity: 'critical', count: 8 },
  { severity: 'high', count: 11 },
  { severity: 'medium', count: 46 },
  { severity: 'low', count: 94 },
  { severity: 'secure', count: 89 },
]

export const SEGMENT_RISK = [
  { segment: 'Perimeter', risk: 58, assets: 14 },
  { segment: 'DMZ', risk: 74, assets: 22 },
  { segment: 'Corporate LAN', risk: 49, assets: 117 },
  { segment: 'Server Farm', risk: 64, assets: 41 },
  { segment: 'Data Tier', risk: 61, assets: 12 },
  { segment: 'Cloud (VPC)', risk: 38, assets: 28 },
  { segment: 'Operational Tech', risk: 44, assets: 14 },
]

export const CATEGORY_RISK = [
  { category: 'Servers', risk: 68, assets: 63 },
  { category: 'Network Devices', risk: 51, assets: 46 },
  { category: 'Workstations', risk: 47, assets: 98 },
  { category: 'Databases', risk: 61, assets: 12 },
  { category: 'Cloud Services', risk: 38, assets: 19 },
  { category: 'Critical Infrastructure', risk: 59, assets: 10 },
]

/** 7 segments × 6 vulnerability classes, intensity 0-100. */
export const HEATMAP_COLUMNS = ['RCE', 'Priv. Esc.', 'Auth Bypass', 'Injection', 'Info Leak', 'Misconfig']
export const HEATMAP: { segment: string; values: number[] }[] = [
  { segment: 'Perimeter', values: [72, 28, 66, 54, 40, 33] },
  { segment: 'DMZ', values: [91, 44, 70, 82, 52, 38] },
  { segment: 'Corporate LAN', values: [48, 61, 22, 17, 34, 55] },
  { segment: 'Server Farm', values: [66, 83, 31, 58, 29, 42] },
  { segment: 'Data Tier', values: [38, 68, 18, 71, 47, 49] },
  { segment: 'Cloud (VPC)', values: [26, 21, 44, 33, 41, 62] },
  { segment: 'Operational Tech', values: [34, 29, 38, 12, 22, 58] },
]

export const SURFACE_EXPOSURE = [
  { name: 'Internet-facing services', count: 31, share: 12.5 },
  { name: 'Exposed management ports', count: 9, share: 3.6 },
  { name: 'Legacy protocols enabled', count: 17, share: 6.9 },
  { name: 'Unpatched > 30 days', count: 54, share: 21.8 },
  { name: 'End-of-life software', count: 12, share: 4.8 },
]

export const EVENTS: SecurityEvent[] = [
  { id: 'e1', time: '2026-11-06T21:14:00', severity: 'critical', title: 'Known-exploited CVE matched on perimeter firewall', asset: 'fw-edge-01', source: 'Vulnerability correlation' },
  { id: 'e2', time: '2026-11-06T19:52:00', severity: 'high', title: 'New attack path to db-fin-01 identified', asset: 'db-fin-01', source: 'Path analysis' },
  { id: 'e3', time: '2026-11-06T17:03:00', severity: 'medium', title: 'Default SNMP community string detected', asset: 'sw-corp-01', source: 'Configuration audit' },
  { id: 'e4', time: '2026-11-06T14:40:00', severity: 'high', title: 'Internet-exposed management interface found', asset: 'rtr-core-01', source: 'Exposure scan' },
  { id: 'e5', time: '2026-11-06T11:25:00', severity: 'low', title: 'Patch window completed for mail-gw-01', asset: 'mail-gw-01', source: 'Remediation tracker' },
  { id: 'e6', time: '2026-11-05T22:10:00', severity: 'critical', title: 'Domain controller missing Netlogon enforcement', asset: 'dc-ad-01', source: 'Vulnerability correlation' },
  { id: 'e7', time: '2026-11-05T16:48:00', severity: 'medium', title: 'Direct database access rule from user VLAN', asset: 'wks-fin-031', source: 'Firewall rule review' },
  { id: 'e8', time: '2026-11-05T09:12:00', severity: 'secure', title: 'Quarterly asset inventory reconciled (248 assets)', asset: '—', source: 'Asset management' },
]

export const SCAN_HISTORY_SEED = [
  { id: 's-1004', target: '10.0.20.0/24', profile: 'Standard', started: '2026-11-04T10:12:00', duration: '04m 18s', hosts: 62, status: 'Completed' },
  { id: 's-1003', target: '10.0.30.0/24', profile: 'Deep', started: '2026-11-02T09:40:00', duration: '11m 02s', hosts: 38, status: 'Completed' },
  { id: 's-1002', target: '172.16.10.0/24', profile: 'Standard', started: '2026-10-29T14:05:00', duration: '03m 51s', hosts: 17, status: 'Completed' },
  { id: 's-1001', target: '10.0.0.0/28', profile: 'Quick', started: '2026-10-26T08:30:00', duration: '00m 47s', hosts: 9, status: 'Completed' },
]
