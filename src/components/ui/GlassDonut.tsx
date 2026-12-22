import { useState } from 'react'
import { useTween } from '@/hooks/useTween'

export interface DonutSlice {
  label: string
  color: string
  value: number
}

export interface DonutCenter {
  /** Numeric telemetry value (used when `text` is not given). */
  value: number
  /** Pre-formatted value, e.g. "29.3". */
  text?: string
  suffix?: string
  label: string
  sub?: string
}

export const hexA = (hex: string, a: number) => {
  const n = parseInt(hex.slice(1), 16)
  return `rgba(${n >> 16},${(n >> 8) & 255},${n & 255},${a})`
}
const nf = (n: number) => Math.round(n).toLocaleString('en-US')

function sector(cx: number, cy: number, r0: number, r1: number, a0: number, a1: number) {
  const p = (r: number, a: number): [number, number] => [cx + r * Math.cos(a), cy + r * Math.sin(a)]
  const large = a1 - a0 > Math.PI ? 1 : 0
  const [x0, y0] = p(r1, a0)
  const [x1, y1] = p(r1, a1)
  const [x2, y2] = p(r0, a1)
  const [x3, y3] = p(r0, a0)
  const f = (n: number) => n.toFixed(2)
  return `M${f(x0)} ${f(y0)}A${r1} ${r1} 0 ${large} 1 ${f(x1)} ${f(y1)}L${f(x2)} ${f(y2)}A${r0} ${r0} 0 ${large} 0 ${f(x3)} ${f(y3)}Z`
}

/**
 * Ultra-thin glass donut: an 11px ring, semi-transparent neon slice fills, a 1px glowing border
 * per slice, a dark gap between slices, and live telemetry in the hollow centre.
 * Hovering a slice (or its legend row) swaps the centre readout to that slice.
 */
export function GlassDonut({
  slices,
  center,
  unit = 'total',
  emptyText = 'AWAITING RUN',
  accent,
  fmt = nf,
}: {
  slices: DonutSlice[]
  center: DonutCenter
  unit?: string
  emptyText?: string
  accent: string
  fmt?: (v: number) => string
}) {
  const [hov, setHov] = useState<number | null>(null)
  const vals = useTween(slices.map((s) => s.value))
  const total = vals.reduce((a, b) => a + b, 0)
  const live = vals.filter((v) => v > 0.0001).length
  const R_OUT = 94
  const R_IN = 83
  const GAP = live > 1 ? 3.2 / 88.5 : 0
  let acc = -Math.PI / 2
  const arcs: { s: DonutSlice; i: number; d: (h: boolean) => string }[] = []
  slices.forEach((s, i) => {
    const v = vals[i]
    if (v <= 0.0001 || total <= 0) return
    const span = (v / total) * Math.PI * 2
    const a0 = acc + GAP / 2
    const a1 = Math.min(acc + span - GAP / 2, acc + Math.PI * 2 - 0.002)
    acc += span
    if (a1 <= a0) return
    arcs.push({ s, i, d: (h) => sector(110, 110, R_IN - (h ? 1 : 0), R_OUT + (h ? 3 : 0), a0, a1) })
  })
  const hs = hov !== null ? slices[hov] : null
  const hp = hs && total > 0 && hov !== null ? (vals[hov] / total) * 100 : 0
  const empty = total <= 0
  return (
    <div className="cy-donut">
      <div className="cy-donut-stage">
        <div className="cy-ring3d cy-r1" style={{ borderColor: hexA(accent, 0.32) }} />
        <div className="cy-ring3d cy-r2" style={{ borderColor: hexA(accent, 0.2) }} />
        <svg viewBox="0 0 220 220" className="cy-donut-svg" role="img" aria-label={`${center.label}: ${center.text ?? center.value}`}>
          <circle cx="110" cy="110" r="106" fill="none" stroke={hexA(accent, 0.18)} strokeWidth="1" strokeDasharray="1 5" />
          <circle cx="110" cy="110" r="76" fill="none" stroke={hexA(accent, 0.14)} strokeWidth="1" />
          {empty && <circle cx="110" cy="110" r="88.5" fill="none" stroke={hexA(accent, 0.28)} strokeWidth="1" strokeDasharray="3 6" />}
          {arcs.map(({ s, i, d }) => {
            const h = hov === i
            return (
              <path
                key={s.label}
                d={d(h)}
                fill={hexA(s.color, h ? 0.42 : 0.2)}
                stroke={s.color}
                strokeOpacity={hov !== null && !h ? 0.4 : 0.95}
                strokeWidth="1"
                strokeLinejoin="round"
                style={{ filter: `drop-shadow(0 0 ${h ? 7 : 3}px ${hexA(s.color, h ? 0.9 : 0.55)})`, cursor: 'pointer', transition: 'fill .2s, stroke-opacity .2s' }}
                onMouseEnter={() => setHov(i)}
                onMouseLeave={() => setHov(null)}
                onFocus={() => setHov(i)}
                onBlur={() => setHov(null)}
                tabIndex={0}
                aria-label={`${s.label}: ${fmt(slices[i].value)}`}
              />
            )
          })}
        </svg>
        <div className="cy-donut-center cy-lift" aria-live="polite">
          {empty ? (
            <>
              <span className="cy-dc-label" style={{ color: accent }}>{center.label}</span>
              <span className="cy-dc-empty">{emptyText}</span>
            </>
          ) : hs && hov !== null ? (
            <>
              <span className="cy-dc-value" style={{ color: hs.color, textShadow: `0 0 18px ${hexA(hs.color, 0.8)}` }}>{fmt(slices[hov].value)}</span>
              <span className="cy-dc-label" style={{ color: hs.color }}>{hs.label}</span>
              <span className="cy-dc-sub">{(Math.round(hp * 10) / 10).toFixed(1)}% of {unit}</span>
            </>
          ) : (
            <>
              <span className="cy-dc-value" style={{ textShadow: `0 0 18px ${hexA(accent, 0.8)}` }}>
                {center.text ?? fmt(center.value)}
                {center.suffix && <small>{center.suffix}</small>}
              </span>
              <span className="cy-dc-label" style={{ color: accent }}>{center.label}</span>
              {center.sub && <span className="cy-dc-sub">{center.sub}</span>}
            </>
          )}
        </div>
      </div>
      <ul className="cy-legend">
        {slices.map((s, i) => (
          <li key={s.label} className={hov === i ? 'cy-on' : ''} onMouseEnter={() => setHov(i)} onMouseLeave={() => setHov(null)}>
            <span className="cy-sw" style={{ borderColor: s.color, background: hexA(s.color, 0.3), boxShadow: `0 0 6px ${hexA(s.color, 0.6)}` }} />
            <span className="cy-lg-name">{s.label}</span>
            <span className="cy-lg-val">{fmt(s.value)}</span>
          </li>
        ))}
      </ul>
    </div>
  )
}
