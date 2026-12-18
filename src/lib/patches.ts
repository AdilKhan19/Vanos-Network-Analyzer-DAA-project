import type { Patch } from '@/types'

/** Value per effort unit, scaled to 0-100 against the best ratio in the candidate set. */
export function priorityScore(patches: Patch[], p: Patch) {
  const best = Math.max(...patches.map((x) => x.reduction / x.cost), 1e-9)
  return Math.round(((p.reduction / p.cost) / best) * 100)
}

/** Exact 0/1 knapsack (costs are integer effort hours). Returns the ids to apply within the budget. */
export function optimisePlan(patches: Patch[], budget: number): string[] {
  const n = patches.length
  const dp: number[][] = Array.from({ length: n + 1 }, () => new Array(budget + 1).fill(0))
  for (let i = 1; i <= n; i++) {
    const { cost, reduction } = patches[i - 1]
    for (let b = 0; b <= budget; b++) {
      dp[i][b] = dp[i - 1][b]
      if (b >= cost) dp[i][b] = Math.max(dp[i][b], dp[i - 1][b - cost] + reduction)
    }
  }
  const chosen: string[] = []
  let b = budget
  for (let i = n; i >= 1; i--) {
    if (dp[i][b] !== dp[i - 1][b]) { chosen.push(patches[i - 1].id); b -= patches[i - 1].cost }
  }
  return chosen.reverse()
}

/** Slider range for the effort budget: 10% to 100% of everything, default 40%. */
export function budgetRange(patches: Patch[]) {
  const total = Math.max(1, patches.reduce((s, p) => s + p.cost, 0))
  return { min: Math.min(total, Math.max(1, Math.round(total * 0.1))), max: total, base: Math.max(1, Math.round(total * 0.4)) }
}
