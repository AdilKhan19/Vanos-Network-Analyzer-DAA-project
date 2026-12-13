export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'secure'

export type DeviceType =
  | 'external'
  | 'firewall'
  | 'router'
  | 'switch'
  | 'workstation'
  | 'server'
  | 'database'
  | 'cloud'
  | 'critical'

export interface Asset {
  id: string
  hostname: string
  ip: string
  type: DeviceType
  segment: string
  os: string
  risk: number // 0-100
  impact: number // business impact 1-10
  vulns: number
  services: string[]
  critical: boolean
  owner: string
  x: number
  y: number
  /** Live mode: risk was estimated from open ports because no software version was matched. */
  riskEstimated?: boolean
  /** Live mode: device named only in a link (e.g. a switch that does not answer scans). */
  virtual?: boolean
}

export interface Link {
  id: string
  source: string
  target: string
  encrypted: boolean
  label?: string
}

export type RemediationStatus = 'Open' | 'In Progress' | 'Mitigated' | 'Resolved'

export interface Vulnerability {
  id: string
  cve: string
  title: string
  cvss: number
  severity: Severity
  category: string
  assets: string[] // asset ids
  service: string
  detected: string // ISO date
  status: RemediationStatus
  epss: number // 0-1 exploit prediction
  exploited: boolean // known exploited in the wild
  description: string
  exploitability: string
  impact: string
  remediation: string
}

export interface Patch {
  id: string
  title: string
  cves: string[]
  assets: string[]
  cost: number // $k
  reduction: number // risk index points
  effort: number // hours
}

export type PathMode = 'shortest' | 'resistance' | 'impact'

export interface AttackPath {
  nodes: string[]
  edges: string[]
  hops: number
  resistance: number // lower = easier
  difficulty: 'Low' | 'Moderate' | 'High'
  risk: number // 0-100 probability-weighted path risk
  value: number // cumulative business value of assets on path
}

export interface SecurityEvent {
  id: string
  time: string
  severity: Severity
  title: string
  asset: string
  source: string
}
