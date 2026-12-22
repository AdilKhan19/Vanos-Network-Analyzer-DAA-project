import { useRef, type ReactNode } from 'react'
import { useReducedMotion } from '@/hooks/useTween'
import { cn } from '@/lib/utils'

/**
 * Hairline glass card used by the Cyberspace dashboard. The blur lives on a sibling layer
 * (not an ancestor of the content) so `tilt` can keep real 3D depth for children using translateZ.
 */
export function GlassPanel({
  title,
  sub,
  right,
  children,
  className,
  tilt = false,
}: {
  title: string
  sub?: string
  right?: ReactNode
  children: ReactNode
  className?: string
  tilt?: boolean
}) {
  const ref = useRef<HTMLElement>(null)
  const reduced = useReducedMotion()
  const onMove = (e: React.MouseEvent) => {
    const el = ref.current
    if (!tilt || reduced || !el) return
    const r = el.getBoundingClientRect()
    const x = (e.clientX - r.left) / r.width - 0.5
    const y = (e.clientY - r.top) / r.height - 0.5
    el.style.setProperty('--rx', `${(-y * 8).toFixed(2)}deg`)
    el.style.setProperty('--ry', `${(x * 10).toFixed(2)}deg`)
  }
  const onLeave = () => {
    ref.current?.style.setProperty('--rx', '0deg')
    ref.current?.style.setProperty('--ry', '0deg')
  }
  return (
    <section ref={ref} className={cn('cy-panel', tilt && 'cy-tilt', className)} onMouseMove={onMove} onMouseLeave={onLeave}>
      <div className="cy-glass" />
      <div className="cy-panel-body">
        <header className="cy-panel-head">
          <div>
            <h2>{title}</h2>
            {sub && <p>{sub}</p>}
          </div>
          {right}
        </header>
        {children}
      </div>
    </section>
  )
}
