import { useEffect, useRef, useState } from 'react'
import { useApp } from '@/context/AppContext'

/** True when the user (OS) or the VANOS Settings page asks for reduced motion. */
export function useReducedMotion(): boolean {
  const { settings } = useApp()
  const [os, setOs] = useState(() => (typeof window !== 'undefined' && window.matchMedia?.('(prefers-reduced-motion: reduce)').matches) || false)
  useEffect(() => {
    const mq = window.matchMedia?.('(prefers-reduced-motion: reduce)')
    if (!mq) return
    const on = () => setOs(mq.matches)
    mq.addEventListener('change', on)
    return () => mq.removeEventListener('change', on)
  }, [])
  return os || settings.reducedMotion
}

/** Eases an array of numbers toward `target`. Snaps when the length changes or motion is reduced. */
export function useTween(target: number[], ms = 750): number[] {
  const reduced = useReducedMotion()
  const key = target.join('|')
  const [value, setValue] = useState(target)
  const current = useRef(target)
  useEffect(() => {
    if (reduced || current.current.length !== target.length) {
      current.current = target
      setValue(target)
      return
    }
    const from = current.current
    const t0 = performance.now()
    let raf = 0
    const tick = (now: number) => {
      const p = Math.min(1, (now - t0) / ms)
      const e = 1 - Math.pow(1 - p, 3)
      const next = target.map((t, i) => from[i] + (t - from[i]) * e)
      current.current = next
      setValue(next)
      if (p < 1) raf = requestAnimationFrame(tick)
    }
    raf = requestAnimationFrame(tick)
    return () => cancelAnimationFrame(raf)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key, reduced])
  return value
}

export const useCount = (n: number, ms = 750) => useTween([n], ms)[0]
