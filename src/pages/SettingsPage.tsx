import { Bell, Gauge, Info, Palette, Radar, RotateCcw, Server, SlidersHorizontal, User, type LucideIcon } from 'lucide-react'
import { useMemo, useState, type ReactNode } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { MiniBar } from '@/components/ui/Charts'
import { Segmented, Slider, Toggle } from '@/components/ui/Controls'
import { Wordmark } from '@/components/ui/Logo'
import { PageHeader, Panel, PanelHeader } from '@/components/ui/Panel'
import { DEFAULT_SETTINGS, useApp, type Settings } from '@/context/AppContext'
import { useNetMaybe } from '@/context/NetContext'
import { rankAssets } from '@/lib/risk'
import { SEVERITY_COLOR, cn, riskToSeverity } from '@/lib/utils'

type TabId = 'general' | 'profile' | 'environment' | 'scan' | 'risk' | 'notifications' | 'theme' | 'about'

const TABS: { id: TabId; label: string; title: string; subtitle: string; icon: LucideIcon }[] = [
  { id: 'general', label: 'General', title: 'General preferences', subtitle: 'How tables and motion behave across the console.', icon: SlidersHorizontal },
  { id: 'profile', label: 'User profile', title: 'User profile', subtitle: 'The name and role shown in the sidebar and reports.', icon: User },
  { id: 'environment', label: 'Environment', title: 'Environment settings', subtitle: 'Choose which environment label VANOS works in.', icon: Server },
  { id: 'scan', label: 'Scan configuration', title: 'Scan configuration', subtitle: 'Limits applied to Network Discovery scans.', icon: Radar },
  { id: 'risk', label: 'Risk scoring', title: 'Risk scoring configuration', subtitle: 'Set how much each factor contributes to an asset’s risk score.', icon: Gauge },
  { id: 'notifications', label: 'Notifications', title: 'Notification preferences', subtitle: 'Choose which alerts appear in the notification menu.', icon: Bell },
  { id: 'theme', label: 'Theme', title: 'Theme preferences', subtitle: 'Accent colour and background texture.', icon: Palette },
  { id: 'about', label: 'About VANOS', title: 'About VANOS', subtitle: 'Version, scope and where the data comes from.', icon: Info },
]

const ENVIRONMENTS: { value: Settings['environment']; blurb: string }[] = [
  { value: 'Lab', blurb: 'Isolated test network for experiments. Safe for simulations and scans.' },
  { value: 'Staging', blurb: 'Pre-release network that mirrors production topology on a smaller scale.' },
  { value: 'Production Mirror', blurb: 'Read-only copy of production inventory. Use for planning, never for live changes.' },
]

const ACCENTS: { value: Settings['accent']; label: string; a: string; b: string }[] = [
  { value: 'cyan', label: 'Cyber Cyan', a: '#00f0ff', b: '#2e86ff' },
  { value: 'matrix', label: 'Matrix Green', a: '#00ff9d', b: '#00f0ff' },
]

const STACK = ['React 18', 'TypeScript', 'Vite', 'Tailwind CSS', 'React Flow', 'Recharts', 'Framer Motion', 'Lucide']

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/

function Group({ children }: { children: ReactNode }) {
  return <div className="divide-y divide-line">{children}</div>
}

function Note({ children }: { children: ReactNode }) {
  return <p className="mt-4 max-w-[62ch] text-xs leading-relaxed text-ink-3">{children}</p>
}

function SliderRow({
  label,
  hint,
  value,
  display,
  onChange,
  min,
  max,
  step,
}: {
  label: string
  hint: string
  value: number
  display: string
  onChange: (v: number) => void
  min: number
  max: number
  step?: number
}) {
  return (
    <div className="py-4">
      <div className="mb-3 flex items-baseline justify-between gap-4">
        <div className="min-w-0">
          <p className="text-[13px] text-ink">{label}</p>
          <p className="mt-0.5 text-xs text-ink-2">{hint}</p>
        </div>
        <span className="tnum shrink-0 text-[13px] font-medium text-ink">{display}</span>
      </div>
      <Slider label={label} value={value} onChange={onChange} min={min} max={max} step={step} />
    </div>
  )
}

/* ------------------------------ tabs ------------------------------ */

function GeneralTab() {
  const { settings, update, reset, toast } = useApp()
  return (
    <>
      <Group>
        <div className="flex items-center justify-between gap-6 py-3">
          <div>
            <p className="text-[13px] text-ink">Table density</p>
            <p className="mt-0.5 text-xs text-ink-2">Compact tightens row padding in data tables.</p>
          </div>
          <Segmented
            layoutId="density"
            value={settings.density}
            onChange={(v) => update({ density: v })}
            options={[
              { value: 'comfortable', label: 'Comfortable' },
              { value: 'compact', label: 'Compact' },
            ]}
          />
        </div>
        <Toggle
          label="Reduce motion"
          description="Turns off transitions and animated graph edges. Also follows your system setting."
          checked={settings.reducedMotion}
          onChange={(v) => update({ reducedMotion: v })}
        />
      </Group>
      <div className="mt-6 flex flex-wrap items-center justify-between gap-3 rounded-lg border border-line bg-bg-2 p-4">
        <div>
          <p className="text-[13px] text-ink">Restore defaults</p>
          <p className="mt-0.5 text-xs text-ink-2">Resets every setting on every tab, including your profile and risk weights.</p>
        </div>
        <button
          className="btn"
          onClick={() => {
            reset()
            toast('Settings restored to defaults', 'success')
          }}
        >
          <RotateCcw className="h-3.5 w-3.5" strokeWidth={1.8} /> Restore defaults
        </button>
      </div>
    </>
  )
}

function ProfileTab() {
  const { settings, update, toast } = useApp()
  const [name, setName] = useState(settings.displayName)
  const [email, setEmail] = useState(settings.email)
  const [role, setRole] = useState(settings.role)
  const [touched, setTouched] = useState(false)

  const nameOk = name.trim().length > 0
  const emailOk = EMAIL_RE.test(email.trim())
  const dirty = name !== settings.displayName || email !== settings.email || role !== settings.role
  const initials = name.split(/\s+/).filter(Boolean).map((w) => w[0]).join('').slice(0, 2).toUpperCase() || '?'

  const save = () => {
    setTouched(true)
    if (!nameOk || !emailOk) return
    update({ displayName: name.trim(), email: email.trim(), role: role.trim() || DEFAULT_SETTINGS.role })
    setTouched(false)
    toast('Profile saved', 'success')
  }

  const discard = () => {
    setName(settings.displayName)
    setEmail(settings.email)
    setRole(settings.role)
    setTouched(false)
  }

  return (
    <form
      onSubmit={(e) => {
        e.preventDefault()
        save()
      }}
      noValidate
    >
      <div className="mb-6 flex items-center gap-4">
        <span className="flex h-12 w-12 items-center justify-center rounded-full border border-line bg-surface-2 text-[15px] font-medium text-accent" aria-hidden>
          {initials}
        </span>
        <div className="min-w-0">
          <p className="truncate text-[14px] font-medium text-ink">{name.trim() || 'Unnamed user'}</p>
          <p className="truncate text-xs text-ink-2">{role.trim() || DEFAULT_SETTINGS.role}</p>
        </div>
      </div>

      <div className="grid gap-4 sm:grid-cols-2">
        <label className="block">
          <span className="label mb-1.5 block">Display name</span>
          <input className="field" value={name} onChange={(e) => setName(e.target.value)} aria-invalid={touched && !nameOk} autoComplete="name" />
          {touched && !nameOk && <span className="mt-1 block text-xs text-sev-critical">Enter a display name.</span>}
        </label>
        <label className="block">
          <span className="label mb-1.5 block">Role</span>
          <input className="field" value={role} onChange={(e) => setRole(e.target.value)} />
        </label>
        <label className="block sm:col-span-2">
          <span className="label mb-1.5 block">Email</span>
          <input className="field" type="email" value={email} onChange={(e) => setEmail(e.target.value)} aria-invalid={touched && !emailOk} autoComplete="email" />
          {touched && !emailOk && <span className="mt-1 block text-xs text-sev-critical">Enter an address like name@company.com.</span>}
        </label>
      </div>

      <div className="mt-6 flex items-center gap-2">
        <button type="submit" className="btn-primary" disabled={!dirty}>Save changes</button>
        <button type="button" className="btn" onClick={discard} disabled={!dirty}>Discard</button>
      </div>
      <Note>Profile details are stored in this browser only. There is no account service behind this console.</Note>
    </form>
  )
}

function EnvironmentTab() {
  const { settings, update, toast } = useApp()
  return (
    <>
      <div role="radiogroup" aria-label="Environment" className="space-y-2">
        {ENVIRONMENTS.map((env) => {
          const on = settings.environment === env.value
          return (
            <button
              key={env.value}
              role="radio"
              aria-checked={on}
              onClick={() => {
                if (on) return
                update({ environment: env.value })
                toast(`Environment set to ${env.value}`, 'info')
              }}
              className={cn(
                'flex w-full items-start gap-3 rounded-lg border p-4 text-left transition focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-accent/60',
                on ? 'border-accent/40 bg-accent/[0.06]' : 'border-line hover:bg-white/[0.03]',
              )}
            >
              <span className={cn('mt-0.5 flex h-4 w-4 shrink-0 items-center justify-center rounded-full border', on ? 'border-accent' : 'border-ink-3/60')}>
                {on && <span className="h-2 w-2 rounded-full bg-accent" />}
              </span>
              <span>
                <span className="block text-[13px] font-medium text-ink">{env.value}</span>
                <span className="mt-0.5 block text-xs text-ink-2">{env.blurb}</span>
              </span>
            </button>
          )
        })}
      </div>
      <Note>The selected environment is shown in the sidebar and printed on reports. VANOS does not connect to any live network, so this changes the label only.</Note>
    </>
  )
}

function ScanTab() {
  const { settings, update } = useApp()
  return (
    <>
      <Group>
        <SliderRow
          label="Scan timeout"
          hint="How long a single scan may run before it is stopped."
          value={settings.scanTimeout}
          display={`${settings.scanTimeout} s`}
          onChange={(v) => update({ scanTimeout: v })}
          min={5}
          max={120}
          step={5}
        />
        <SliderRow
          label="Concurrent probes"
          hint="Hosts probed in parallel. Higher values finish sooner but create more load."
          value={settings.scanConcurrency}
          display={String(settings.scanConcurrency)}
          onChange={(v) => update({ scanConcurrency: v })}
          min={8}
          max={256}
          step={8}
        />
        <Toggle
          label="Restrict targets to private ranges"
          description="Only allow RFC 1918 addresses (10.x, 172.16–31.x, 192.168.x) in Network Discovery."
          checked={settings.restrictPrivate}
          onChange={(v) => update({ restrictPrivate: v })}
        />
      </Group>
      <Note>Scans are real: the local scanner sends TCP connection probes from this computer. Only scan networks you own or have written permission to test.</Note>
    </>
  )
}

function RiskTab() {
  const { settings, update, toast } = useApp()
  const w = { exploit: settings.weightExploit, exposure: settings.weightExposure, impact: settings.weightImpact }
  const sum = Math.max(1, w.exploit + w.exposure + w.impact)
  const share = (n: number) => Math.round((n / sum) * 100)
  const net = useNetMaybe()
  const top = useMemo(() => (net ? rankAssets(net, w).slice(0, 5) : []), [net, w.exploit, w.exposure, w.impact]) // eslint-disable-line react-hooks/exhaustive-deps
  const isDefault =
    settings.weightExploit === DEFAULT_SETTINGS.weightExploit &&
    settings.weightExposure === DEFAULT_SETTINGS.weightExposure &&
    settings.weightImpact === DEFAULT_SETTINGS.weightImpact

  return (
    <>
      <Group>
        <SliderRow
          label="Exploitability"
          hint="Severity of open vulnerabilities, adjusted for known exploitation."
          value={w.exploit}
          display={`${share(w.exploit)}%`}
          onChange={(v) => update({ weightExploit: v })}
          min={0}
          max={100}
          step={5}
        />
        <SliderRow
          label="Exposure"
          hint="How reachable the asset’s network segment is from untrusted traffic."
          value={w.exposure}
          display={`${share(w.exposure)}%`}
          onChange={(v) => update({ weightExposure: v })}
          min={0}
          max={100}
          step={5}
        />
        <SliderRow
          label="Business impact"
          hint="How much the organisation loses if the asset is compromised."
          value={w.impact}
          display={`${share(w.impact)}%`}
          onChange={(v) => update({ weightImpact: v })}
          min={0}
          max={100}
          step={5}
        />
      </Group>

      <div className="mt-2 flex flex-wrap items-center justify-between gap-3">
        <p className="text-xs text-ink-3">Weights are normalised, so only their ratio matters.</p>
        <button
          className="btn h-8"
          disabled={isDefault}
          onClick={() => {
            update({ weightExploit: DEFAULT_SETTINGS.weightExploit, weightExposure: DEFAULT_SETTINGS.weightExposure, weightImpact: DEFAULT_SETTINGS.weightImpact })
            toast('Risk weights reset', 'success')
          }}
        >
          <RotateCcw className="h-3.5 w-3.5" strokeWidth={1.8} /> Reset weights
        </button>
      </div>

      <div className="mt-6 overflow-hidden rounded-lg border border-line">
        <div className="flex items-center justify-between border-b border-line bg-white/[0.02] px-4 py-2.5">
          <p className="text-[13px] font-medium text-ink">Preview: top 5 assets with these weights</p>
          <Link to="/risk" className="text-xs text-accent transition hover:underline">Open Risk Analytics</Link>
        </div>
        <ul className="divide-y divide-line">
          {top.map(({ asset, score }, i) => (
            <li key={asset.id} className="grid grid-cols-[20px_minmax(0,1fr)_120px_36px] items-center gap-3 px-4 py-2.5 text-[13px]">
              <span className="tnum text-xs text-ink-3">{i + 1}</span>
              <span className="truncate text-ink">{asset.hostname}</span>
              <MiniBar value={score.total} color={SEVERITY_COLOR[riskToSeverity(score.total)]} />
              <span className="tnum text-right text-ink">{score.total.toFixed(0)}</span>
            </li>
          ))}
        </ul>
      </div>
    </>
  )
}

function NotificationsTab() {
  const { settings, update } = useApp()
  return (
    <>
      <Group>
        <Toggle label="Critical findings" description="Alert when a critical or known-exploited vulnerability is matched to an asset." checked={settings.notifyCritical} onChange={(v) => update({ notifyCritical: v })} />
        <Toggle label="Scan completion" description="Alert when a Network Discovery scan finishes." checked={settings.notifyScan} onChange={(v) => update({ notifyScan: v })} />
        <Toggle label="Weekly digest" description="Include a weekly posture summary in the notification menu." checked={settings.notifyDigest} onChange={(v) => update({ notifyDigest: v })} />
      </Group>
      <Note>Alerts appear in the in-app notification menu only. VANOS does not send email or push messages.</Note>
    </>
  )
}

function ThemeTab() {
  const { settings, update } = useApp()
  return (
    <>
      <p className="label mb-2">Accent colour</p>
      <div role="radiogroup" aria-label="Accent colour" className="grid gap-3 sm:grid-cols-2">
        {ACCENTS.map((a) => {
          const on = settings.accent === a.value
          return (
            <button
              key={a.value}
              role="radio"
              aria-checked={on}
              onClick={() => update({ accent: a.value })}
              className={cn(
                'flex items-center gap-3 rounded-lg border p-4 text-left transition focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-accent/60',
                on ? 'border-accent/60 bg-accent/[0.06]' : 'border-line hover:bg-white/[0.03]',
              )}
            >
              <span className="flex -space-x-1.5" aria-hidden>
                <span className="h-6 w-6 rounded-full border-2 border-bg-2" style={{ background: a.a }} />
                <span className="h-6 w-6 rounded-full border-2 border-bg-2" style={{ background: a.b }} />
              </span>
              <span>
                <span className="block text-[13px] font-medium text-ink">{a.label}</span>
                <span className="tnum block text-xs text-ink-3">{a.a} with {a.b}</span>
              </span>
            </button>
          )
        })}
      </div>

      <div className="mt-4">
        <Group>
          <Toggle label="Dot-matrix background" description="Shows the fine dot texture behind the topology and simulation canvases." checked={settings.gridTexture} onChange={(v) => update({ gridTexture: v })} />
        </Group>
      </div>
      <Note>VANOS ships with a dark theme only. A light theme is not available.</Note>
    </>
  )
}

function AboutTab() {
  const facts: [string, string][] = [
    ['Version', '1.0.0'],
    ['Build', 'Web app plus a local scanner service (nmap)'],
    ['Data', 'Your own scans and the NVD / CISA KEV / EPSS CVE analysis'],
    ['Storage', 'Settings are saved in this browser'],
  ]
  return (
    <>
      <div className="flex flex-wrap items-center justify-between gap-4">
        <Wordmark />
        <p className="text-xs text-ink-3">Cyber intelligence and network security platform</p>
      </div>
      <p className="mt-5 max-w-[62ch] text-[13px] leading-relaxed text-ink-2">
        VANOS maps network exposure, scores vulnerabilities, traces attack paths and plans remediation inside a single console. It is built to show how those analyses
        connect, and every figure it shows comes from your own network scans.
      </p>

      <dl className="mt-6 grid divide-y divide-line overflow-hidden rounded-lg border border-line text-[13px]">
        {facts.map(([k, v]) => (
          <div key={k} className="grid grid-cols-[120px_1fr] gap-4 px-4 py-2.5">
            <dt className="text-ink-3">{k}</dt>
            <dd className="text-ink">{v}</dd>
          </div>
        ))}
      </dl>

      <p className="label mb-2 mt-6">Built with</p>
      <ul className="flex flex-wrap gap-2">
        {STACK.map((s) => (
          <li key={s} className="rounded-full border border-line bg-surface-2 px-3 py-1 text-xs text-ink-2">{s}</li>
        ))}
      </ul>

      <Note>Every number comes from your own scan. Scans send TCP probes to the ranges you authorise; attack paths, simulations and the backbone are modelled on the links you see on the Cyberspace page (inferred star unless you edited them) and send no traffic.</Note>
    </>
  )
}

const CONTENT: Record<TabId, () => JSX.Element> = {
  general: GeneralTab,
  profile: ProfileTab,
  environment: EnvironmentTab,
  scan: ScanTab,
  risk: RiskTab,
  notifications: NotificationsTab,
  theme: ThemeTab,
  about: AboutTab,
}

export default function SettingsPage() {
  const [params, setParams] = useSearchParams()
  const requested = params.get('tab')
  const active = TABS.find((t) => t.id === requested) ?? TABS[0]
  const Content = CONTENT[active.id]

  return (
    <>
      <PageHeader title="Settings" subtitle="Tune the console, scoring model and scan limits. Changes apply immediately and are kept in this browser." />

      <div className="grid grid-cols-[minmax(0,1fr)] gap-4 lg:grid-cols-[240px_minmax(0,1fr)]">
        <Panel className="h-fit min-w-0">
          <nav aria-label="Settings sections" className="flex gap-1 overflow-x-auto p-2 lg:flex-col">
            {TABS.map((t) => {
              const on = t.id === active.id
              const Icon = t.icon
              return (
                <button
                  key={t.id}
                  onClick={() => setParams({ tab: t.id }, { replace: true })}
                  aria-current={on ? 'page' : undefined}
                  className={cn(
                    'flex shrink-0 items-center gap-2.5 whitespace-nowrap rounded-sm border px-3 py-2 text-left text-[11.5px] uppercase tracking-[0.1em] transition focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-accent/60',
                    on ? 'border-accent/40 bg-accent/10 text-accent' : 'border-transparent text-ink-2 hover:bg-accent/[0.05] hover:text-ink',
                  )}
                >
                  <Icon className={cn('h-4 w-4', on && 'text-accent')} strokeWidth={1.6} />
                  {t.label}
                </button>
              )
            })}
          </nav>
        </Panel>

        <Panel className="min-w-0">
          <PanelHeader title={active.title} subtitle={active.subtitle} />
          <div className="max-w-[720px] p-5" key={active.id}>
            <Content />
          </div>
        </Panel>
      </div>
    </>
  )
}
