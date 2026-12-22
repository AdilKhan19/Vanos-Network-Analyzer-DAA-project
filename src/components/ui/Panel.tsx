import type { ReactNode } from 'react'
import { cn } from '@/lib/utils'
import { AlgoBadge } from '@/components/ui/AlgoBadge'
import type { AlgoId } from '@/lib/algoInfo'

export function Panel({ className, children }: { className?: string; children: ReactNode }) {
  return <section className={cn('panel', className)}>{children}</section>
}

export function PanelHeader({
  title,
  subtitle,
  actions,
  className,
}: {
  title: string
  subtitle?: string
  actions?: ReactNode
  className?: string
}) {
  return (
    <header className={cn('flex flex-wrap items-start justify-between gap-x-3 gap-y-2 border-b border-line bg-accent/[0.03] px-4 py-3', className)}>
      <div className="min-w-0 max-w-full">
        <h2 className="flex items-center gap-2 font-display text-[11.5px] font-semibold uppercase tracking-[0.16em] text-ink"><span aria-hidden className="h-2 w-2 shrink-0 bg-accent shadow-neon" style={{ clipPath: 'polygon(0 0, 100% 0, 100% 100%, 0 100%)' }} />{title}</h2>
        {subtitle && <p className="mt-1 text-[11.5px] text-ink-2">{subtitle}</p>}
      </div>
      {actions && <div className="flex max-w-full flex-wrap items-center gap-2">{actions}</div>}
    </header>
  )
}

export function DemoTag({ children = 'Live data' }: { children?: ReactNode }) {
  return (
    <span className="inline-flex items-center rounded-sm border border-accent/25 bg-accent/[0.05] px-2 py-[2px] text-2xs uppercase tracking-[0.1em] text-accent/80">
      {children}
    </span>
  )
}

export function PageHeader({
  title,
  subtitle,
  actions,
  algo,
}: {
  title: string
  subtitle: string
  actions?: ReactNode
  algo?: AlgoId[]
}) {
  return (
    <div className="mb-6 flex flex-wrap items-end justify-between gap-4">
      <div>
        <h1 className="page-title">{title}</h1>
        <p className="mt-2 max-w-2xl text-[12.5px] text-ink-2"><span className="mr-1.5 text-accent">&gt;</span>{subtitle}<span className="animate-blink text-accent">_</span></p>
        {algo && algo.length > 0 && <div className="mt-3 flex flex-wrap gap-2">{algo.map((id) => <AlgoBadge key={id} id={id} />)}</div>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  )
}

export function Skeleton({ className }: { className?: string }) {
  return <div className={cn('skeleton', className)} />
}

export function EmptyState({ title, hint, action }: { title: string; hint?: string; action?: ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center gap-1 px-6 py-12 text-center">
      <p className="text-sm font-medium text-ink">{title}</p>
      {hint && <p className="max-w-sm text-xs text-ink-2">{hint}</p>}
      {action && <div className="mt-3">{action}</div>}
    </div>
  )
}
