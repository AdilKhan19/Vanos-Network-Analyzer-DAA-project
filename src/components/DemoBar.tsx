import { FlaskConical } from 'lucide-react'
import { Link } from 'react-router-dom'
import { useDemo } from '@/context/NetContext'

const AMBER = 'border-[#ffaa00]/40 bg-[#ffaa00]/10 text-[#ffaa00]'

/** Thin strip above the header: makes it obvious when the data on screen is simulated, and lets you switch. */
export function DemoBar() {
  const demo = useDemo()
  if (!demo.on) {
    return (
      <div className="flex justify-end px-5 pt-1.5 lg:px-8">
        <button type="button" onClick={() => demo.setOn(true)} className="inline-flex items-center gap-1.5 text-2xs uppercase tracking-[0.1em] text-ink-3 hover:text-accent">
          <FlaskConical aria-hidden className="h-3 w-3" />No scan permission? Try Demo mode
        </button>
      </div>
    )
  }
  return (
    <div role="status" className={`flex flex-wrap items-center justify-between gap-2 border-b px-5 py-1.5 text-2xs uppercase tracking-[0.1em] lg:px-8 ${AMBER}`}>
      <span className="inline-flex items-center gap-2"><FlaskConical aria-hidden className="h-3.5 w-3.5" />Demo mode &middot; simulated campus lab &middot; no packets are sent &middot; CVE scores are illustrative</span>
      <span className="flex gap-3">
        <Link to="/discovery" className="hover:underline">Discovery</Link>
        <button type="button" onClick={() => demo.setOn(false)} className="uppercase hover:underline">Exit demo</button>
      </span>
    </div>
  )
}
