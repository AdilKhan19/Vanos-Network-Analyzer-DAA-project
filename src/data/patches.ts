import type { Patch } from '@/types'

/** DEMO DATA — costs in $k, reductions in risk-index points. */
export const PATCHES: Patch[] = [
  { id: 'p01', title: 'Upgrade PAN-OS on edge firewall', cves: ['CVE-2024-3400'], assets: ['fw-edge-01'], cost: 18, reduction: 4.6, effort: 14 },
  { id: 'p02', title: 'Replace SSL-VPN gateway firmware', cves: ['CVE-2024-21762', 'CVE-2023-4966', 'CVE-2023-27997'], assets: ['vpn-gw-01'], cost: 26, reduction: 5.9, effort: 20 },
  { id: 'p03', title: 'Remediate Log4j / Spring in DMZ web tier', cves: ['CVE-2021-44228', 'CVE-2022-22965', 'CVE-2024-4577'], assets: ['web-dmz-01', 'app-crm-01'], cost: 34, reduction: 6.8, effort: 36 },
  { id: 'p04', title: 'Enforce Netlogon secure channel on domain controllers', cves: ['CVE-2020-1472', 'CVE-2021-34527'], assets: ['dc-ad-01'], cost: 12, reduction: 5.1, effort: 10 },
  { id: 'p05', title: 'Apply MOVEit hotfix and rotate credentials', cves: ['CVE-2023-34362'], assets: ['app-erp-01'], cost: 15, reduction: 3.4, effort: 12 },
  { id: 'p06', title: 'Disable SMBv1 and segment SMB traffic', cves: ['CVE-2017-0144', 'CVE-2021-34527'], assets: ['wks-hr-014', 'app-crm-01'], cost: 21, reduction: 3.7, effort: 28 },
  { id: 'p07', title: 'Remove direct DB access from user VLAN', cves: ['MISCONF-0214'], assets: ['db-fin-01', 'wks-fin-031'], cost: 9, reduction: 3.1, effort: 8 },
  { id: 'p08', title: 'Upgrade OpenSSH fleet to 9.8', cves: ['CVE-2024-6387'], assets: ['web-dmz-01', 'wks-dev-022', 'db-fin-01'], cost: 11, reduction: 2.2, effort: 16 },
  { id: 'p09', title: 'Kernel and sudo patch cycle (Linux servers)', cves: ['CVE-2022-0847', 'CVE-2021-3156'], assets: ['app-erp-01', 'db-fin-01', 'db-hr-01'], cost: 23, reduction: 3.3, effort: 30 },
  { id: 'p10', title: 'Confluence upgrade and external access restriction', cves: ['CVE-2022-26134'], assets: ['app-crm-01'], cost: 17, reduction: 2.4, effort: 18 },
  { id: 'p11', title: 'Migrate network devices to SNMPv3 and SSH only', cves: ['MISCONF-0192', 'MISCONF-0233'], assets: ['sw-corp-01', 'sw-dmz-01', 'sw-srv-01'], cost: 8, reduction: 1.6, effort: 12 },
  { id: 'p12', title: 'Deploy endpoint update for WinRAR and Office', cves: ['CVE-2023-38831', 'CVE-2023-23397'], assets: ['wks-fin-031', 'wks-exec-003', 'wks-hr-014'], cost: 6, reduction: 1.2, effort: 6 },
  { id: 'p13', title: 'Harden Cisco IOS XE management plane', cves: ['CVE-2023-20198'], assets: ['rtr-core-01', 'sw-dmz-01'], cost: 14, reduction: 2.0, effort: 14 },
]

export const BASE_BUDGET = 120
export const MAX_BUDGET = 200
export const MIN_BUDGET = 40

export function priorityScore(p: Patch) {
  // value per $k, scaled to 0-100 against the best ratio in the candidate set
  const best = Math.max(...PATCHES.map((x) => x.reduction / x.cost))
  return Math.round(((p.reduction / p.cost) / best) * 100)
}

/** Exact 0/1 knapsack (costs are integer $k). */
export function optimisePlan(budget: number): string[] {
  const n = PATCHES.length
  const dp: number[][] = Array.from({ length: n + 1 }, () => new Array(budget + 1).fill(0))
  for (let i = 1; i <= n; i++) {
    const { cost, reduction } = PATCHES[i - 1]
    for (let b = 0; b <= budget; b++) {
      dp[i][b] = dp[i - 1][b]
      if (b >= cost) dp[i][b] = Math.max(dp[i][b], dp[i - 1][b - cost] + reduction)
    }
  }
  const chosen: string[] = []
  let b = budget
  for (let i = n; i >= 1; i--) {
    if (dp[i][b] !== dp[i - 1][b]) {
      chosen.push(PATCHES[i - 1].id)
      b -= PATCHES[i - 1].cost
    }
  }
  return chosen.reverse()
}
