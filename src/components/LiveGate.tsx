import type { ReactNode } from 'react'
import { Link } from 'react-router-dom'
import { EmptyState, Panel } from '@/components/ui/Panel'
import { useDemo, useLive, useNetMaybe } from '@/context/NetContext'

/** Renders its page only when there is a live network. Otherwise says why, and what to do. */
export function LiveGate({ children }: { children: ReactNode }) {
  const live = useLive()
  const data = useNetMaybe()
  const demo = useDemo()
  if (data) return <>{children}</>

  const loading = live.status === 'idle' || live.status === 'loading'
  const btn = 'rounded-md border border-line px-3 py-1.5 text-[12.5px] text-ink hover:border-accent/50'
  return (
    <Panel>
      {demo.on && !demo.scannedAt ? (
        <EmptyState
          title="Demo network not scanned yet"
          hint="Run the simulated scan on Network Discovery. Every page then fills with the demo campus lab."
          action={<Link to="/discovery" className={btn}>Open Network Discovery</Link>}
        />
      ) : loading ? (
        <EmptyState title="Loading scan inventory" hint="Reading hosts from the local scanner..." />
      ) : live.status === 'error' ? (
        <EmptyState
          title="Scanner not reachable"
          hint={`${live.error ?? 'No answer.'} This app shows only your own scan data. Start the scanner in a second terminal with "npm run server", then reload.`}
          action={<div className="flex gap-2"><button type="button" className={btn} onClick={live.refresh}>Try again</button><button type="button" className={btn} onClick={() => demo.setOn(true)}>Use Demo mode</button></div>}
        />
      ) : (
        <EmptyState
          title="No scanned hosts yet"
          hint="Every page is built from your own scan. Run a scan on Network Discovery (Live mode); the hosts it finds appear here."
          action={<div className="flex gap-2"><Link to="/discovery" className={btn}>Open Network Discovery</Link><button type="button" className={btn} onClick={live.refresh}>Reload</button></div>}
        />
      )}
    </Panel>
  )
}
