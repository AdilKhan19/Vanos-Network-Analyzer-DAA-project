import type { RemediationStatus, Severity } from '@/types'
import { SEVERITY_COLOR, SEVERITY_LABEL, cn } from '@/lib/utils'

export function SeverityBadge({ severity, className }: { severity: Severity; className?: string }) {
  const c = SEVERITY_COLOR[severity]
  return (
    <span
      className={cn('inline-flex items-center gap-1.5 rounded-sm px-2 py-[3px] text-[10px] font-semibold uppercase leading-none tracking-[0.1em]', className)}
      style={{ color: c, background: `${c}1A`, boxShadow: `inset 0 0 0 1px ${c}33` }}
    >
      <span className="h-1.5 w-1.5 rounded-full" style={{ background: c, boxShadow: `0 0 6px ${c}` }} />
      {SEVERITY_LABEL[severity]}
    </span>
  )
}

const STATUS_STYLE: Record<RemediationStatus, string> = {
  Open: 'text-ink-2 bg-accent/[0.04] ring-line',
  'In Progress': 'text-accent-2 bg-accent-2/10 ring-accent-2/30',
  Mitigated: 'text-sev-medium bg-sev-medium/10 ring-sev-medium/30',
  Resolved: 'text-sev-secure bg-sev-secure/10 ring-sev-secure/30',
}

export function StatusPill({ status }: { status: RemediationStatus }) {
  return (
    <span className={cn('inline-flex rounded-sm px-2 py-[3px] text-[10px] font-semibold uppercase leading-none tracking-[0.1em] ring-1 ring-inset', STATUS_STYLE[status])}>
      {status}
    </span>
  )
}

export function StatusDot({ tone = 'secure', pulse = false }: { tone?: Severity; pulse?: boolean }) {
  const c = SEVERITY_COLOR[tone]
  return (
    <span className="relative inline-flex h-2 w-2">
      {pulse && <span className="absolute inline-flex h-full w-full animate-ping rounded-full opacity-40" style={{ background: c }} />}
      <span className="relative inline-flex h-2 w-2 rounded-full" style={{ background: c }} />
    </span>
  )
}

export function CvssChip({ score }: { score: number }) {
  const sev: Severity = score >= 9 ? 'critical' : score >= 7 ? 'high' : score >= 4 ? 'medium' : 'low'
  const c = SEVERITY_COLOR[sev]
  return (
    <span className="tnum inline-flex min-w-[38px] justify-center rounded-sm px-1.5 py-[3px] font-mono text-[11px] font-semibold" style={{ color: c, background: `${c}14` }}>
      {score.toFixed(1)}
    </span>
  )
}
