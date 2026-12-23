import { motion } from 'framer-motion'
import { Download, RotateCcw, Sparkles } from 'lucide-react'
import { useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import { MiniBar } from '@/components/ui/Charts'
import { Checkbox, Segmented, Slider } from '@/components/ui/Controls'
import { DemoTag, EmptyState, PageHeader, Panel, PanelHeader } from '@/components/ui/Panel'
import { useApp } from '@/context/AppContext'
import { useNet } from '@/context/NetContext'
import { budgetRange, optimisePlan, priorityScore } from '@/lib/patches'
import { SEVERITY_COLOR, cn, downloadBlob, riskToSeverity, toCsv } from '@/lib/utils'
import type { Patch } from '@/types'

type SortKey = 'priority' | 'cost' | 'reduction'

const fmtH = (n: number) => `${n} h`

export default function Patches() {
  const { toast } = useApp()
  const net = useNet()
  const PATCHES = net.patches
  const ASSET_BY_ID = net.byId
  const { min: MIN_BUDGET, max: MAX_BUDGET, base: BASE_BUDGET } = useMemo(() => budgetRange(PATCHES), [PATCHES])
  const priority = (p: Patch) => priorityScore(PATCHES, p)
  const costOf = (ids: Iterable<string>) => [...ids].reduce((s, id) => s + (PATCHES.find((p) => p.id === id)?.cost ?? 0), 0)
  const gainOf = (ids: Iterable<string>) => [...ids].reduce((s, id) => s + (PATCHES.find((p) => p.id === id)?.reduction ?? 0), 0)
  const [budget, setBudget] = useState(BASE_BUDGET)
  const [selected, setSelected] = useState<Set<string>>(new Set())
  const [sort, setSort] = useState<SortKey>('priority')

  const baseline = useMemo(() => net.graph.riskIndex(), [net])
  const spent = costOf(selected)
  const remaining = budget - spent
  const gain = gainOf(selected)
  const projected = Math.max(5, baseline - gain)
  const optimal = useMemo(() => optimisePlan(PATCHES, budget), [PATCHES, budget])
  const optimalGain = gainOf(optimal)
  const efficiency = optimalGain > 0 ? Math.min(100, Math.round((gain / optimalGain) * 100)) : 0

  const rows = useMemo(() => {
    const key: Record<SortKey, (p: Patch) => number> = {
      priority: (p) => priority(p),
      cost: (p) => -p.cost,
      reduction: (p) => p.reduction,
    }
    return [...PATCHES].sort((a, b) => key[sort](b) - key[sort](a))
  }, [sort, PATCHES]) // eslint-disable-line react-hooks/exhaustive-deps

  const plan = useMemo(() => PATCHES.filter((p) => selected.has(p.id)).sort((a, b) => priority(b) - priority(a)), [selected])
  const hours = plan.reduce((s, p) => s + p.effort, 0)

  const toggle = (id: string) =>
    setSelected((prev) => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })

  const changeBudget = (b: number) => {
    setBudget(b)
    // drop the lowest-priority picks until the plan fits the smaller budget
    setSelected((prev) => {
      const next = new Set(prev)
      const ordered = PATCHES.filter((p) => next.has(p.id)).sort((x, y) => priority(x) - priority(y))
      let total = costOf(next)
      for (const p of ordered) {
        if (total <= b) break
        next.delete(p.id)
        total -= p.cost
      }
      return next
    })
  }

  const exportPlan = () => {
    downloadBlob(
      'vanos-remediation-plan.csv',
      toCsv(plan.map((p) => ({ patch: p.title, cves: p.cves.join('; '), assets: p.assets.map((a) => ASSET_BY_ID[a]?.hostname ?? a).join('; '), effort_hours: p.cost, risk_reduction: p.reduction, priority: priority(p) }))),
      'text/csv',
    )
    toast('Remediation plan exported as CSV', 'success')
  }

  if (!PATCHES.length) {
    return (
      <>
        <PageHeader algo={['knapsack']} title="Intelligent Remediation" subtitle="Patch actions come from the CVEs matched to your hosts." />
        <Panel>
          <EmptyState
            title={net.vulnAt ? 'Nothing to patch' : 'No CVE analysis yet'}
            hint={net.vulnAt ? 'The last analysis matched no known CVEs to the software versions found on your hosts.' : 'Run "Find vulnerabilities" on the Network Discovery page (Standard or Deep profile) to get patch candidates.'}
            action={<Link to="/discovery" className="btn">Open Network Discovery</Link>}
          />
        </Panel>
      </>
    )
  }

  return (
    <>
      <PageHeader algo={['knapsack']}
        title="Intelligent Remediation"
        subtitle="One action per vulnerable service found on your hosts. Choose actions within your time budget to cut the most risk; totals update as you select."
        actions={
          <>
            <DemoTag>Live CVEs · effort is an estimate</DemoTag>
            <button className="btn" onClick={() => setSelected(new Set())} disabled={selected.size === 0}>
              <RotateCcw className="h-3.5 w-3.5" /> Clear
            </button>
            <button
              className="btn-primary"
              onClick={() => {
                setSelected(new Set(optimal))
                toast(`Optimal plan applied: ${optimal.length} patches, ${fmtH(costOf(optimal))}`, 'success')
              }}
            >
              <Sparkles className="h-3.5 w-3.5" /> Optimise plan
            </button>
          </>
        }
      />

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        <div className="space-y-4 xl:col-span-8">
          <Panel>
            <div className="grid gap-5 p-4 md:grid-cols-[1fr_auto] md:items-center">
              <div>
                <div className="mb-3 flex items-baseline justify-between">
                  <span className="text-[13px] text-ink">Available analyst time (estimate)</span>
                  <span className="tnum text-[22px] font-medium text-ink">{fmtH(budget)}</span>
                </div>
                <Slider label="Remediation budget" value={budget} onChange={changeBudget} min={MIN_BUDGET} max={MAX_BUDGET} step={1} />
                <div className="tnum mt-1.5 flex justify-between text-2xs text-ink-3">
                  <span>{fmtH(MIN_BUDGET)}</span>
                  <span>{fmtH(MAX_BUDGET)}</span>
                </div>
              </div>
              <div className="flex gap-6 md:border-l md:border-line md:pl-6">
                <div>
                  <p className="text-xs text-ink-3">Estimated cost</p>
                  <p className="tnum mt-1 text-[22px] font-medium text-ink">{fmtH(spent)}</p>
                </div>
                <div>
                  <p className="text-xs text-ink-3">Remaining</p>
                  <p className={cn('tnum mt-1 text-[22px] font-medium', remaining < Math.max(1, MAX_BUDGET * 0.1) ? 'text-sev-high' : 'text-sev-secure')}>{fmtH(remaining)}</p>
                </div>
              </div>
            </div>
          </Panel>

          <Panel>
            <PanelHeader
              title="Candidate patches"
              subtitle={`${PATCHES.length} actions. Patches that exceed the remaining budget are disabled.`}
              actions={
                <Segmented
                  layoutId="patch-sort"
                  value={sort}
                  onChange={setSort}
                  options={[
                    { value: 'priority', label: 'Priority' },
                    { value: 'reduction', label: 'Risk reduction' },
                    { value: 'cost', label: 'Lowest cost' },
                  ]}
                />
              }
            />
            <ul className="divide-y divide-line">
              {rows.map((p) => {
                const on = selected.has(p.id)
                const blocked = !on && p.cost > remaining
                const score = priority(p)
                return (
                  <li key={p.id}>
                    <div
                      onClick={() => !blocked && toggle(p.id)}
                      className={cn('grid cursor-pointer grid-cols-[auto_1fr_auto] items-center gap-4 px-4 py-3.5 transition hover:bg-white/[0.03]', on && 'bg-accent/[0.06]', blocked && 'cursor-not-allowed opacity-40 hover:bg-transparent')}
                    >
                      <Checkbox checked={on} onChange={() => !blocked && toggle(p.id)} label={`Select ${p.title}`} />
                      <div className="min-w-0">
                        <p className="text-[13.5px] text-ink">{p.title}</p>
                        <p className="mt-0.5 truncate text-xs text-ink-3">
                          {p.cves.length} {p.cves.length === 1 ? 'finding' : 'findings'} · {p.assets.map((a) => ASSET_BY_ID[a]?.hostname).join(', ')} · {p.effort} h effort
                        </p>
                      </div>
                      <div className="flex items-center gap-5 text-right">
                        <div className="hidden w-[84px] md:block">
                          <p className="tnum text-xs text-ink-2">Priority {score}</p>
                          <div className="mt-1.5"><MiniBar value={score} color="rgb(var(--accent))" /></div>
                        </div>
                        <div className="w-[64px]">
                          <p className="tnum text-[13px] text-sev-secure">−{p.reduction.toFixed(1)}</p>
                          <p className="text-2xs text-ink-3">risk pts</p>
                        </div>
                        <div className="w-[48px]">
                          <p className="tnum text-[13px] text-ink">{fmtH(p.cost)}</p>
                          <p className="text-2xs text-ink-3">cost</p>
                        </div>
                      </div>
                    </div>
                  </li>
                )
              })}
            </ul>
          </Panel>
        </div>

        <div className="space-y-4 xl:col-span-4">
          <Panel>
            <PanelHeader title="Projected outcome" subtitle="Risk index before and after the plan" />
            <div className="space-y-4 p-4">
              <div className="flex items-end justify-between">
                <div>
                  <p className="text-xs text-ink-3">Current</p>
                  <p className="tnum text-[30px] font-medium leading-none" style={{ color: SEVERITY_COLOR[riskToSeverity(baseline)] }}>{baseline}</p>
                </div>
                <span className="pb-1 text-ink-3">→</span>
                <div className="text-right">
                  <p className="text-xs text-ink-3">Projected</p>
                  <motion.p key={projected} initial={{ opacity: 0.4, y: 4 }} animate={{ opacity: 1, y: 0 }} className="tnum text-[30px] font-medium leading-none" style={{ color: SEVERITY_COLOR[riskToSeverity(projected)] }}>
                    {projected.toFixed(1)}
                  </motion.p>
                </div>
              </div>
              <div className="relative h-2 overflow-hidden rounded-full bg-white/[0.06]">
                <motion.div className="absolute inset-y-0 left-0 rounded-full" style={{ background: SEVERITY_COLOR[riskToSeverity(projected)] }} animate={{ width: `${projected}%` }} transition={{ duration: 0.5, ease: [0.22, 1, 0.36, 1] }} />
                <span className="absolute inset-y-0 w-px bg-white/60" style={{ left: `${baseline}%` }} />
              </div>
              <dl className="space-y-2 text-[13px]">
                <div className="flex justify-between"><dt className="text-ink-2">Estimated risk reduction</dt><dd className={cn('tnum', gain > 0 ? 'text-sev-secure' : 'text-ink')}>{gain > 0 ? `−${gain.toFixed(1)}` : '0.0'} pts</dd></div>
                <div className="flex justify-between"><dt className="text-ink-2">Reduction per hour</dt><dd className="tnum text-ink">{spent ? (gain / spent).toFixed(2) : '0.00'} pts</dd></div>
                <div className="flex justify-between"><dt className="text-ink-2">Share of optimal at this budget</dt><dd className="tnum text-ink">{efficiency}%</dd></div>
                <div className="flex justify-between"><dt className="text-ink-2">Total effort</dt><dd className="tnum text-ink">{hours} h</dd></div>
              </dl>
            </div>
          </Panel>

          <Panel>
            <PanelHeader
              title="Selected patch plan"
              subtitle={plan.length ? `${plan.length} actions, highest priority first` : 'Nothing selected yet'}
              actions={
                <button className="btn h-8 px-3 text-xs" onClick={exportPlan} disabled={!plan.length}>
                  <Download className="h-3.5 w-3.5" /> CSV
                </button>
              }
            />
            {plan.length ? (
              <ol className="divide-y divide-line">
                {plan.map((p, i) => (
                  <li key={p.id} className="flex items-start gap-3 px-4 py-3">
                    <span className="tnum mt-0.5 w-4 text-xs text-ink-3">{i + 1}</span>
                    <p className="min-w-0 flex-1 text-[13px] leading-snug text-ink">{p.title}</p>
                    <button onClick={() => toggle(p.id)} className="text-xs text-ink-3 transition hover:text-ink" aria-label={`Remove ${p.title}`}>Remove</button>
                  </li>
                ))}
              </ol>
            ) : (
              <p className="px-4 py-8 text-center text-[13px] text-ink-2">Select patches from the list, or use Optimise plan to fill the budget with the best combination.</p>
            )}
          </Panel>

          <Panel>
            <PanelHeader title="Optimisation strategy" />
            <div className="space-y-3 p-4 text-[13px] leading-relaxed text-ink-2">
              <p>
                Priority is each patch’s risk reduction per hour, scaled so the best value in the list scores 100. It ranks patches but doesn’t pick the final set.
              </p>
              <p>
                <span className="text-ink">Optimise plan</span> solves a 0/1 knapsack exactly: it finds the combination that removes the most risk without exceeding the budget, which can beat picking the top priorities one by one.
              </p>
              <p>
                Reductions are added together, so patches that touch the same asset may overlap in practice. Treat the projection as an estimate. See{' '}
                <Link to="/vulnerabilities" className="text-accent hover:underline">Vulnerability Intelligence</Link> for the findings behind each patch.
              </p>
            </div>
          </Panel>
        </div>
      </div>
    </>
  )
}
