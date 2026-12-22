import { Area, AreaChart, ResponsiveContainer } from 'recharts'
import { useId } from 'react'
import { motion } from 'framer-motion'
import { cn } from '@/lib/utils'

export const CHART = {
  axis: '#5b7b92',
  grid: 'rgba(0,240,255,0.09)',
  text: '#8fb3c7',
  tooltipBg: '#0a1628',
}

export const axisProps = {
  stroke: CHART.axis,
  tick: { fill: CHART.text, fontSize: 11 },
  tickLine: false,
  axisLine: { stroke: CHART.grid },
} as const

export function ChartTooltip({
  active,
  payload,
  label,
  formatter,
}: {
  active?: boolean
  payload?: { name?: string; value?: number | string; color?: string; dataKey?: string | number }[]
  label?: string | number
  formatter?: (v: number | string, name: string) => string
}) {
  if (!active || !payload?.length) return null
  return (
    <div className="min-w-[140px] rounded-sm border border-accent/40 bg-bg/95 px-3 py-2 text-xs shadow-glow backdrop-blur">
      {label !== undefined && <p className="mb-1.5 font-medium text-ink">{label}</p>}
      <ul className="space-y-1">
        {payload.map((p) => (
          <li key={String(p.dataKey ?? p.name)} className="flex items-center justify-between gap-4">
            <span className="flex items-center gap-1.5 text-ink-2">
              <span className="h-2 w-2 rounded-sm" style={{ background: p.color }} />
              {p.name}
            </span>
            <span className="tnum font-medium text-ink">
              {formatter ? formatter(p.value ?? 0, String(p.name)) : p.value}
            </span>
          </li>
        ))}
      </ul>
    </div>
  )
}

export function Sparkline({ data, color = '#00f0ff' }: { data: number[]; color?: string }) {
  const id = useId().replace(/:/g, '')
  const rows = data.map((v, i) => ({ i, v }))
  return (
    <div className="h-8 w-[84px]" aria-hidden>
      <ResponsiveContainer width="100%" height="100%">
        <AreaChart data={rows} margin={{ top: 2, right: 0, bottom: 2, left: 0 }}>
          <defs>
            <linearGradient id={id} x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor={color} stopOpacity={0.35} />
              <stop offset="100%" stopColor={color} stopOpacity={0} />
            </linearGradient>
          </defs>
          <Area type="monotone" dataKey="v" stroke={color} strokeWidth={1.5} fill={`url(#${id})`} isAnimationActive={false} />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  )
}

/** Radial gauge rendered as SVG so it can animate with the same easing as the rest of the UI. */
export function RadialGauge({
  value,
  size = 200,
  stroke = 10,
  color,
  label,
  sublabel,
}: {
  value: number
  size?: number
  stroke?: number
  color: string
  label?: string
  sublabel?: string
}) {
  const r = (size - stroke) / 2
  const c = 2 * Math.PI * r
  const arc = c * 0.75 // 270° sweep
  const pct = Math.max(0, Math.min(100, value)) / 100
  const ticks = Array.from({ length: 28 }, (_, i) => i)
  return (
    <div className="relative" style={{ width: size, height: size }}>
      <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} className="pointer-events-none absolute inset-0 overflow-visible animate-holo-spin" aria-hidden>
        <circle cx={size / 2} cy={size / 2} r={size / 2 + 6} fill="none" stroke={color} strokeOpacity={0.45} strokeWidth={1} strokeDasharray="2 7" />
      </svg>
      <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} className="pointer-events-none absolute inset-0 animate-holo-spin-rev" aria-hidden>
        <circle cx={size / 2} cy={size / 2} r={Math.max(10, r - stroke - 20)} fill="none" stroke={color} strokeOpacity={0.3} strokeWidth={1} strokeDasharray="16 6 3 6" />
      </svg>
      <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} className="-rotate-[225deg]">
        <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke="#0f2036" strokeWidth={stroke} strokeDasharray={`${arc} ${c}`} strokeLinecap="round" />
        <motion.circle
          cx={size / 2}
          cy={size / 2}
          r={r}
          fill="none"
          stroke={color}
          strokeWidth={stroke}
          strokeLinecap="round"
          strokeDasharray={`${arc} ${c}`}
          initial={{ strokeDashoffset: arc }}
          animate={{ strokeDashoffset: arc * (1 - pct) }}
          transition={{ duration: 1.1, ease: [0.22, 1, 0.36, 1] }}
          style={{ filter: `drop-shadow(0 0 8px ${color}aa)` }}
        />
        <g opacity={0.35}>
          {ticks.map((i) => {
            const a = (i / (ticks.length - 1)) * 270
            const rad = (a * Math.PI) / 180
            const r1 = r - stroke - 6
            const r2 = r1 - (i % 3 === 0 ? 7 : 3.5)
            return (
              <line
                key={i}
                x1={size / 2 + r1 * Math.cos(rad)}
                y1={size / 2 + r1 * Math.sin(rad)}
                x2={size / 2 + r2 * Math.cos(rad)}
                y2={size / 2 + r2 * Math.sin(rad)}
                stroke="#8fb3c7"
                strokeWidth={1}
              />
            )
          })}
        </g>
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className="tnum font-display font-bold leading-none tracking-wide text-ink" style={{ fontSize: Math.max(22, size * 0.2), textShadow: `0 0 18px ${color}99` }}>{Math.round(value)}</span>
        {label && <span className="mt-1.5 text-[10.5px] font-semibold uppercase tracking-[0.14em]" style={{ color }}>{label}</span>}
        {sublabel && <span className="mt-0.5 text-2xs text-ink-3">{sublabel}</span>}
      </div>
    </div>
  )
}

export function MiniBar({ value, color, className }: { value: number; color: string; className?: string }) {
  return (
    <div className={cn('h-1.5 w-full overflow-hidden rounded-sm bg-accent/[0.08]', className)}>
      <motion.div
        className="h-full rounded-sm"
        style={{ background: color, boxShadow: `0 0 8px ${color}99` }}
        initial={{ width: 0 }}
        animate={{ width: `${Math.max(2, Math.min(100, value))}%` }}
        transition={{ duration: 0.7, ease: [0.22, 1, 0.36, 1] }}
      />
    </div>
  )
}
