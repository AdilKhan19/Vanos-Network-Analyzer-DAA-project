import { ArrowDownRight, ArrowUpRight, type LucideIcon } from 'lucide-react'
import { motion } from 'framer-motion'
import { cn, fmtNumber } from '@/lib/utils'
import { Sparkline } from '@/components/ui/Charts'

export function MetricCard({
  label,
  value,
  icon: Icon,
  delta,
  deltaLabel = 'vs. previous scan',
  note,
  goodWhen = 'down',
  spark,
  tone,
  index = 0,
}: {
  label: string
  value: number | string
  icon: LucideIcon
  delta?: number
  deltaLabel?: string
  /** Shown instead of a change when there is nothing to compare with. */
  note?: string
  goodWhen?: 'up' | 'down'
  spark?: number[]
  tone?: string
  index?: number
}) {
  const up = (delta ?? 0) > 0
  const good = goodWhen === 'down' ? !up : up
  const Arrow = up ? ArrowUpRight : ArrowDownRight
  return (
    <motion.div
      initial={{ opacity: 0, y: 8 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.35, delay: index * 0.045, ease: [0.22, 1, 0.36, 1] }}
      className="panel group relative overflow-hidden p-4 transition-colors hover:border-accent/30"
    >
      <div className="flex items-start justify-between">
        <p className="label min-w-0 break-words">{label}</p>
        <Icon className="h-4 w-4 shrink-0" style={{ color: tone ?? 'rgb(var(--accent))' }} strokeWidth={1.6} />
      </div>
      <div className="mt-3 flex flex-wrap items-end justify-between gap-x-3 gap-y-2">
        <p className="tnum font-display text-[26px] font-bold leading-none tracking-wide text-ink" style={{ textShadow: '0 0 16px rgba(0,240,255,0.4)' }}>
          {typeof value === 'number' ? fmtNumber(value) : value}
        </p>
        {spark && <Sparkline data={spark} color={tone ?? '#00f0ff'} />}
      </div>
      {delta === undefined ? (
        <p className="mt-3 text-xs text-ink-3">{note ?? ''}</p>
      ) : (
        <p className="mt-3 flex items-center gap-1.5 text-xs">
          <span className={cn('tnum inline-flex items-center font-medium', delta === 0 ? 'text-ink-2' : good ? 'text-sev-secure' : 'text-sev-critical')}>
            <Arrow className="mr-0.5 h-3.5 w-3.5" strokeWidth={2} />
            {Math.abs(delta)}%
          </span>
          <span className="text-ink-3">{deltaLabel}</span>
        </p>
      )}
    </motion.div>
  )
}
