import { useEffect, useState } from 'react'
import { cn } from '@/lib/utils'

/** Rotating holographic ring with a centre reticle. Pure SVG + CSS keyframes. */
export function HoloRing({ size = 72, className }: { size?: number; className?: string }) {
  return (
    <svg width={size} height={size} viewBox="0 0 100 100" fill="none" className={className} aria-hidden>
      <g className="holo-spin">
        <circle cx="50" cy="50" r="47" stroke="rgb(var(--accent))" strokeWidth="1" strokeDasharray="2 5" opacity="0.8" />
        <path d="M50 3a47 47 0 0 1 40.7 23.5" stroke="rgb(var(--accent))" strokeWidth="2.4" strokeLinecap="round" />
        <path d="M50 97a47 47 0 0 1-40.7-23.5" stroke="rgb(var(--accent))" strokeWidth="2.4" strokeLinecap="round" />
      </g>
      <g className="holo-spin-rev">
        <circle cx="50" cy="50" r="37" stroke="rgb(var(--accent-2))" strokeWidth="1.2" strokeDasharray="14 5 3 5" opacity="0.9" />
        <circle cx="50" cy="13" r="2" fill="rgb(var(--accent-2))" />
      </g>
      <circle cx="50" cy="50" r="27" stroke="rgb(var(--accent))" strokeWidth="0.8" opacity="0.35" />
      <path d="M50 18v10M50 72v10M18 50h10M72 50h10" stroke="rgb(var(--accent))" strokeWidth="1.2" opacity="0.7" />
      <circle cx="50" cy="50" r="3" fill="rgb(var(--accent))" className="animate-blink" />
    </svg>
  )
}

/** Fixed viewport frame: four neon corner brackets. */
export function CornerFrame() {
  const base = 'pointer-events-none fixed z-[58] h-6 w-6 border-accent/70'
  const glow = { filter: 'drop-shadow(0 0 4px rgba(0,240,255,0.8))' }
  return (
    <div aria-hidden>
      <span className={cn(base, 'left-1.5 top-1.5 border-l-2 border-t-2')} style={glow} />
      <span className={cn(base, 'right-1.5 top-1.5 border-r-2 border-t-2')} style={glow} />
      <span className={cn(base, 'bottom-1.5 left-1.5 border-b-2 border-l-2')} style={glow} />
      <span className={cn(base, 'bottom-1.5 right-1.5 border-b-2 border-r-2')} style={glow} />
    </div>
  )
}

/** Faint scanline texture with a slow vertical scan beam. */
export function Scanlines() {
  return (
    <div aria-hidden className="pointer-events-none fixed inset-0 z-[57] overflow-hidden">
      <div className="scanlines absolute inset-0" />
      <div className="scan-beam absolute inset-x-0 top-0 animate-scan-move" />
    </div>
  )
}

export function HudClock({ className }: { className?: string }) {
  const [now, setNow] = useState(() => new Date())
  useEffect(() => {
    const t = setInterval(() => setNow(new Date()), 1000)
    return () => clearInterval(t)
  }, [])
  const p = (n: number) => String(n).padStart(2, '0')
  return (
    <span className={cn('tnum font-display text-[11px] tracking-[0.18em] text-accent', className)}>
      {p(now.getUTCHours())}:{p(now.getUTCMinutes())}:{p(now.getUTCSeconds())} <span className="text-ink-3">UTC</span>
    </span>
  )
}
