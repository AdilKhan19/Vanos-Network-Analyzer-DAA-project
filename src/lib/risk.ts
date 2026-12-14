import type { NetData } from '@/lib/liveData'
import type { Asset, Vulnerability } from '@/types'

/** Exposure of each kind of node to untrusted traffic, 0-100 (model constants: the gateway faces the internet, hosts are behind it). */
export const SEGMENT_EXPOSURE: Record<string, number> = {
  External: 100,
  Gateway: 85,
  'Network gear': 60,
  Servers: 40,
  Hosts: 35,
}

export interface ScoreWeights {
  exploit: number
  exposure: number
  impact: number
}

export interface ScoreBreakdown {
  exploit: number
  exposure: number
  impact: number
  total: number
}

/** Exploitability of the worst open vulnerability on the asset, 0-100. Falls back to half its risk when it has no matched CVEs. */
export function exploitScore(a: Asset, vulns: Vulnerability[]) {
  const open = vulns.filter((v) => v.assets.includes(a.id) && v.status !== 'Resolved')
  if (!open.length) return a.risk * 0.5
  const worst = Math.max(...open.map((v) => v.cvss * 10 * (v.exploited ? 1 : 0.82) * (0.7 + v.epss * 0.3)))
  return Math.min(100, worst)
}

export function scoreAsset(a: Asset, w: ScoreWeights, vulns: Vulnerability[]): ScoreBreakdown {
  const exploit = exploitScore(a, vulns)
  const exposure = SEGMENT_EXPOSURE[a.segment] ?? 40
  const impact = a.impact * 10
  const sum = Math.max(1, w.exploit + w.exposure + w.impact)
  const total = (exploit * w.exploit + exposure * w.exposure + impact * w.impact) / sum
  return { exploit, exposure, impact, total: Math.round(total * 10) / 10 }
}

export function rankAssets(d: Pick<NetData, 'hosts' | 'vulns'>, w: ScoreWeights) {
  return d.hosts
    .map((a) => ({ asset: a, score: scoreAsset(a, w, d.vulns) }))
    .sort((x, y) => y.score.total - x.score.total)
}
