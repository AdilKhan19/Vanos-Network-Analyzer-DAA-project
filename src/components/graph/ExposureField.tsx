import { useEffect, useRef } from 'react'
import { SEGMENT_EXPOSURE } from '@/lib/risk'
import { mulberry32 } from '@/lib/utils'
import type { Asset } from '@/types'

export type FieldMode = 'exposure' | 'vulnerabilities' | 'criticality'

export interface FieldBounds { minX: number; spanX: number; minY: number; spanY: number }

export function fieldBounds(assets: Asset[]): FieldBounds {
  const xs = assets.map((a) => a.x)
  const ys = assets.map((a) => a.y)
  const minX = Math.min(...xs, 0)
  const minY = Math.min(...ys, 0)
  return { minX, spanX: Math.max(1, Math.max(...xs, 1) - minX), minY, spanY: Math.max(1, Math.max(...ys, 1) - minY) }
}

/** Position of an asset on the field, as percentages of the canvas. */
export function fieldPct(a: Asset, b: FieldBounds) {
  return { x: 6 + ((a.x - b.minX) / b.spanX) * 70, y: 14 + ((a.y - b.minY) / b.spanY) * 70 }
}

function weight(a: Asset, mode: FieldMode) {
  if (mode === 'vulnerabilities') return Math.min(1.25, (a.vulns / 14) * 1.15 + 0.08)
  if (mode === 'criticality') return (a.impact / 10) * (0.55 + a.risk / 180)
  return ((SEGMENT_EXPOSURE[a.segment] ?? 40) / 100) * 0.55 + (a.risk / 100) * 0.75
}

const STOPS: [number, [number, number, number]][] = [
  [0, [0, 70, 120]],
  [0.45, [0, 240, 255]],
  [0.72, [255, 170, 0]],
  [1, [255, 0, 85]],
]

function ramp(t: number): [number, number, number] {
  const v = Math.max(0, Math.min(1, t))
  for (let i = 1; i < STOPS.length; i++) {
    if (v <= STOPS[i][0]) {
      const [t0, c0] = STOPS[i - 1]
      const [t1, c1] = STOPS[i]
      const k = (v - t0) / (t1 - t0)
      return [c0[0] + (c1[0] - c0[0]) * k, c0[1] + (c1[1] - c0[1]) * k, c0[2] + (c1[2] - c0[2]) * k]
    }
  }
  return STOPS[STOPS.length - 1][1]
}

/**
 * Dot-matrix density field. Each dot's size and colour comes from a Gaussian
 * blend of asset weights laid out on the topology plan, so hot regions are
 * regions of the network, not decoration.
 */
export function ExposureField({ mode, assets, className }: { mode: FieldMode; assets: Asset[]; className?: string }) {
  const ref = useRef<HTMLCanvasElement>(null)

  useEffect(() => {
    const canvas = ref.current
    const wrap = canvas?.parentElement
    const ctx = canvas?.getContext('2d')
    if (!canvas || !wrap || !ctx) return

    const draw = () => {
      const dpr = Math.min(window.devicePixelRatio || 1, 2)
      const w = wrap.clientWidth
      const h = wrap.clientHeight
      if (!w || !h) return
      canvas.width = w * dpr
      canvas.height = h * dpr
      canvas.style.width = `${w}px`
      canvas.style.height = `${h}px`
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0)
      ctx.clearRect(0, 0, w, h)

      const step = 7
      const rnd = mulberry32(11)
      const bounds = fieldBounds(assets)
      const sources = assets.filter((a) => a.id !== 'inet').map((a) => {
        const p = fieldPct(a, bounds)
        return { cx: (p.x / 100) * w, cy: (p.y / 100) * h, v: weight(a, mode) }
      })
      const sx = w * 0.12
      const sy = h * 0.2

      for (let y = step / 2; y < h; y += step) {
        for (let x = step / 2; x < w; x += step) {
          let peak = 0
          let sum = 0
          for (const s of sources) {
            const dx = (x - s.cx) / sx
            const dy = (y - s.cy) / sy
            const g = s.v * Math.exp(-(dx * dx + dy * dy))
            peak = Math.max(peak, g)
            sum += g
          }
          let v = peak * 0.95 + sum * 0.22
          const n = 0.5 + 0.28 * Math.sin(x * 0.023 + 1.3) * Math.cos(y * 0.019) + 0.22 * Math.sin((x + y) * 0.013)
          v = v * (0.45 + 1.1 * n) + (rnd() - 0.5) * 0.16
          if (v < 0.1) continue
          const r = Math.max(0.5, Math.min(2.7, 0.5 + v * 1.6))
          const [cr, cg, cb] = ramp(v * 0.42)
          ctx.fillStyle = `rgba(${cr | 0},${cg | 0},${cb | 0},${Math.min(1, 0.4 + v * 0.6)})`
          ctx.beginPath()
          ctx.arc(x, y, r, 0, Math.PI * 2)
          ctx.fill()
        }
      }
    }

    draw()
    const ro = new ResizeObserver(draw)
    ro.observe(wrap)
    return () => ro.disconnect()
  }, [mode, assets])

  return <canvas ref={ref} className={className} role="img" aria-label={`Dot-matrix ${mode} density across your network`} />
}
