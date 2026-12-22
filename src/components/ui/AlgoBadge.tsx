import { Cpu } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { ALGOS, type AlgoId } from '@/lib/algoInfo'

/** Click-to-explain tag shown under a page title: which algorithm drives this page. */
export function AlgoBadge({ id }: { id: AlgoId }) {
  const a = ALGOS[id]
  const [open, setOpen] = useState(false)
  const box = useRef<HTMLSpanElement>(null)

  useEffect(() => {
    if (!open) return
    const away = (e: MouseEvent) => { if (!box.current?.contains(e.target as Node)) setOpen(false) }
    const esc = (e: KeyboardEvent) => { if (e.key === 'Escape') setOpen(false) }
    document.addEventListener('mousedown', away)
    document.addEventListener('keydown', esc)
    return () => { document.removeEventListener('mousedown', away); document.removeEventListener('keydown', esc) }
  }, [open])

  return (
    <span ref={box} className="relative inline-block">
      <button
        type="button"
        aria-expanded={open}
        onClick={() => setOpen((o) => !o)}
        className="inline-flex items-center gap-1.5 rounded-sm border border-accent/40 bg-accent/10 px-2 py-[3px] text-2xs uppercase tracking-[0.1em] text-accent hover:bg-accent/20"
      >
        <Cpu aria-hidden className="h-3 w-3" />
        Algorithm: {a.name}
        <span className="normal-case tracking-normal text-ink-2">{a.complexity}</span>
      </button>
      {open && (
        <div role="dialog" aria-label={`${a.name} explained`} className="absolute left-0 top-full z-40 mt-2 w-[360px] max-w-[85vw] rounded-md border border-line bg-surface p-3 text-[12px] normal-case tracking-normal text-ink-2 shadow-glow">
          <p className="font-display text-[11px] uppercase tracking-[0.14em] text-ink">{a.name}</p>
          <p className="mt-1 text-2xs uppercase tracking-[0.1em] text-accent/80">{a.paradigm} &middot; {a.role === 'core' ? 'In abstract' : 'Extension'}</p>
          <p className="mt-2 text-ink">{a.what}</p>
          <ol className="mt-2 list-decimal space-y-1 pl-4">{a.steps.map((s) => <li key={s}>{s}</li>)}</ol>
          <p className="mt-2 border-t border-line pt-2"><span className="text-accent">On this page:</span> {a.here}</p>
        </div>
      )}
    </span>
  )
}
