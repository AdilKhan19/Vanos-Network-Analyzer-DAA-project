import { AnimatePresence, motion } from 'framer-motion'
import { Bell, BookOpen, ChevronRight, Search } from 'lucide-react'
import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { useLocation, useNavigate } from 'react-router-dom'
import { NAV } from '@/lib/nav'
import { useNetMaybe } from '@/context/NetContext'
import { useApp, type Settings } from '@/context/AppContext'
import { useClickOutside } from '@/hooks/useClickOutside'
import { Modal } from '@/components/ui/Overlays'
import { HudClock } from '@/components/ui/HudDecor'
import { StatusDot } from '@/components/ui/Badges'
import { SEVERITY_COLOR, cn, fmtDateTime } from '@/lib/utils'

function Popover({ open, children, align = 'right', width = 340 }: { open: boolean; children: ReactNode; align?: 'left' | 'right'; width?: number }) {
  return (
    <AnimatePresence>
      {open && (
        <motion.div
          initial={{ opacity: 0, y: -4, scale: 0.985 }}
          animate={{ opacity: 1, y: 0, scale: 1 }}
          exit={{ opacity: 0, y: -4 }}
          transition={{ duration: 0.14 }}
          className={cn('absolute top-[calc(100%+8px)] z-50 hud-cut overflow-hidden border border-accent/40 bg-surface/95 shadow-glow backdrop-blur', align === 'right' ? 'right-0' : 'left-0')}
          style={{ width }}
        >
          {children}
        </motion.div>
      )}
    </AnimatePresence>
  )
}

interface SearchResult {
  key: string
  group: string
  label: string
  hint: string
  to: string
}

function GlobalSearch() {
  const [q, setQ] = useState('')
  const [open, setOpen] = useState(false)
  const [active, setActive] = useState(0)
  const ref = useRef<HTMLDivElement>(null)
  const inputRef = useRef<HTMLInputElement>(null)
  const navigate = useNavigate()
  const close = useCallback(() => setOpen(false), [])
  useClickOutside(ref, close, open)

  useEffect(() => {
    const h = (e: KeyboardEvent) => {
      const t = e.target as HTMLElement
      if (e.key === '/' && !['INPUT', 'TEXTAREA', 'SELECT'].includes(t.tagName)) {
        e.preventDefault()
        inputRef.current?.focus()
      }
    }
    window.addEventListener('keydown', h)
    return () => window.removeEventListener('keydown', h)
  }, [])

  const net = useNetMaybe()
  const results = useMemo<SearchResult[]>(() => {
    const s = q.trim().toLowerCase()
    if (!s) return []
    const pages = NAV.filter((n) => n.label.toLowerCase().includes(s))
      .slice(0, 3)
      .map((n) => ({ key: `p${n.to}`, group: 'Pages', label: n.label, hint: 'Open page', to: n.to }))
    const assets = (net?.hosts ?? []).filter((a) => [a.hostname, a.ip, a.segment].some((f) => f.toLowerCase().includes(s)))
      .slice(0, 4)
      .map((a) => ({ key: `a${a.id}`, group: 'Assets', label: a.hostname, hint: a.ip, to: `/topology?node=${a.id}` }))
    const vulns = (net?.vulns ?? []).filter((v) => v.cve.toLowerCase().includes(s) || v.title.toLowerCase().includes(s))
      .slice(0, 4)
      .map((v) => ({ key: `v${v.id}`, group: 'Vulnerabilities', label: v.cve, hint: v.title, to: `/vulnerabilities?cve=${v.cve}` }))
    return [...pages, ...assets, ...vulns]
  }, [q, net])

  const go = (r: SearchResult) => {
    navigate(r.to)
    setOpen(false)
    setQ('')
    inputRef.current?.blur()
  }

  return (
    <div ref={ref} className="relative w-full max-w-[420px]">
      <Search className="pointer-events-none absolute left-3.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-accent/70" />
      <input
        ref={inputRef}
        value={q}
        onChange={(e) => {
          setQ(e.target.value)
          setActive(0)
          setOpen(true)
        }}
        onFocus={() => setOpen(true)}
        onKeyDown={(e) => {
          if (e.key === 'ArrowDown') { e.preventDefault(); setActive((i) => Math.min(i + 1, results.length - 1)) }
          if (e.key === 'ArrowUp') { e.preventDefault(); setActive((i) => Math.max(i - 1, 0)) }
          if (e.key === 'Enter' && results[active]) go(results[active])
          if (e.key === 'Escape') { setOpen(false); inputRef.current?.blur() }
        }}
        placeholder="Search assets, CVEs, pages"
        aria-label="Global search"
        className="h-9 w-full rounded-sm border border-line bg-surface/70 pl-9 pr-9 text-[12.5px] text-ink outline-none transition placeholder:text-ink-3 focus:border-accent/70 focus:shadow-[0_0_14px_-2px_rgba(0,240,255,0.5)]"
      />
      <kbd className="pointer-events-none absolute right-3 top-1/2 hidden -translate-y-1/2 rounded-sm border border-accent/30 px-1.5 text-2xs text-accent/70 md:block">/</kbd>
      <Popover open={open && q.trim().length > 0} align="left" width={420}>
        <div className="max-h-[380px] overflow-y-auto py-1.5">
          {results.length === 0 ? (
            <p className="px-4 py-6 text-center text-[13px] text-ink-2">No matches for “{q}”. Try a hostname, IP address or CVE ID.</p>
          ) : (
            results.map((r, i) => (
              <div key={r.key}>
                {(i === 0 || results[i - 1].group !== r.group) && <p className="px-4 pb-1 pt-2.5 text-2xs text-ink-3">{r.group}</p>}
                <button
                  onMouseEnter={() => setActive(i)}
                  onClick={() => go(r)}
                  className={cn('flex w-full items-center justify-between gap-4 px-4 py-2 text-left', i === active && 'bg-white/[0.05]')}
                >
                  <span className="truncate font-mono text-[12.5px] text-ink">{r.label}</span>
                  <span className="max-w-[55%] truncate text-xs text-ink-3">{r.hint}</span>
                </button>
              </div>
            ))
          )}
        </div>
      </Popover>
    </div>
  )
}

function Notifications() {
  const [open, setOpen] = useState(false)
  const ref = useRef<HTMLDivElement>(null)
  const { readNotifications, markRead } = useApp()
  const navigate = useNavigate()
  const close = useCallback(() => setOpen(false), [])
  useClickOutside(ref, close, open)
  const isRead = (id: string) => readNotifications.has('*') || readNotifications.has(id)
  const net = useNetMaybe()
  const EVENTS = net?.events ?? []
  const unread = EVENTS.filter((e) => !isRead(e.id)).length

  return (
    <div ref={ref} className="relative">
      <button
        onClick={() => setOpen((o) => !o)}
        aria-label={`Notifications, ${unread} unread`}
        aria-expanded={open}
        className="relative flex h-9 w-9 items-center justify-center rounded-sm border border-line bg-surface/70 text-ink-2 transition hover:border-accent/60 hover:text-accent hover:shadow-[0_0_12px_-2px_rgba(0,240,255,0.5)] focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-accent/60"
      >
        <Bell className="h-4 w-4" strokeWidth={1.7} />
        {unread > 0 && <span className="absolute right-1.5 top-1.5 h-2 w-2 rounded-full bg-sev-critical shadow-alert ring-2 ring-bg" />}
      </button>
      <Popover open={open} width={380}>
        <div className="flex items-center justify-between border-b border-line px-4 py-3">
          <p className="text-[13px] font-medium text-ink">Notifications <span className="ml-1 text-ink-3">from your scans</span></p>
          <button onClick={() => markRead()} disabled={unread === 0} className="text-xs text-accent transition hover:underline disabled:text-ink-3 disabled:no-underline">
            Mark all read
          </button>
        </div>
        <ul className="max-h-[360px] divide-y divide-line overflow-y-auto">
          {EVENTS.length === 0 && <li className="px-4 py-6 text-center text-xs text-ink-3">Nothing to report yet. Events appear after a scan and a CVE analysis.</li>}
          {EVENTS.slice(0, 6).map((e) => (
            <li key={e.id}>
              <button
                onClick={() => {
                  markRead(e.id)
                  if (net?.byId[e.asset]) navigate(`/topology?node=${e.asset}`)
                  setOpen(false)
                }}
                className="flex w-full items-start gap-3 px-4 py-3 text-left transition hover:bg-white/[0.04]"
              >
                <span className="mt-1.5 h-2 w-2 shrink-0 rounded-full" style={{ background: SEVERITY_COLOR[e.severity], opacity: isRead(e.id) ? 0.35 : 1 }} />
                <span className="min-w-0">
                  <span className={cn('block text-[13px] leading-snug', isRead(e.id) ? 'text-ink-2' : 'text-ink')}>{e.title}</span>
                  <span className="mt-0.5 block text-xs text-ink-3">{e.asset} · {fmtDateTime(e.time)}</span>
                </span>
              </button>
            </li>
          ))}
        </ul>
      </Popover>
    </div>
  )
}

function DocsModal({ open, onClose }: { open: boolean; onClose: () => void }) {
  const items: [string, string][] = [
    ['Risk index', 'An impact-weighted mean of asset risk scores on a 0–100 scale. A higher value means more exposure. It changes when you select patches or run a simulation.'],
    ['Asset risk', 'Blends the exploitability of open vulnerabilities, the exposure of the asset’s network segment and its business impact. Weights live in Settings under Risk scoring.'],
    ['Attack paths', 'Shortest and least-resistance routes are found with Dijkstra’s algorithm (binary-heap priority queue). Highest impact crosses the assets with the greatest business value and uses bounded exhaustive search.'],
    ['Backbone', 'Kruskal’s minimum spanning tree picks the cheapest set of links that keeps every asset connected. That backbone is where patching and monitoring effort is concentrated.'],
    ['Live data', 'Every page is built from your own scan (hosts and open ports) and the CVE analysis of the software versions found on them. Links between devices are inferred as a star around the gateway unless you edit them on the Cyberspace page. Scans only run against networks listed in your allow-list.'],
    ['Shortcuts', 'Press / to focus search and Esc to close panels.'],
  ]
  return (
    <Modal open={open} onClose={onClose} title="VANOS documentation" className="max-w-xl">
      <dl className="space-y-4">
        {items.map(([t, d]) => (
          <div key={t}>
            <dt className="text-[11.5px] font-medium uppercase tracking-[0.12em] text-accent">{t}</dt>
            <dd className="mt-1 text-[13px] leading-relaxed text-ink-2">{d}</dd>
          </div>
        ))}
      </dl>
    </Modal>
  )
}

function ProfileMenu() {
  const [open, setOpen] = useState(false)
  const ref = useRef<HTMLDivElement>(null)
  const { settings, reset, toast } = useApp()
  const navigate = useNavigate()
  const close = useCallback(() => setOpen(false), [])
  useClickOutside(ref, close, open)
  const initials = settings.displayName.split(/\s+/).map((w) => w[0]).join('').slice(0, 2).toUpperCase()
  const item = 'flex w-full items-center px-4 py-2.5 text-left text-[13px] text-ink-2 transition hover:bg-white/[0.04] hover:text-ink'
  return (
    <div ref={ref} className="relative">
      <button
        onClick={() => setOpen((o) => !o)}
        aria-label="Profile menu"
        aria-expanded={open}
        className="flex h-9 w-9 items-center justify-center rounded-sm bg-accent/15 font-display text-[11px] font-semibold text-accent ring-1 ring-accent/40 transition hover:bg-accent/25 focus-visible:outline-none focus-visible:ring-2"
      >
        {initials}
      </button>
      <Popover open={open} width={240}>
        <div className="border-b border-line px-4 py-3">
          <p className="text-[13px] font-medium text-ink">{settings.displayName}</p>
          <p className="text-xs text-ink-3">{settings.email}</p>
        </div>
        <button className={item} onClick={() => { navigate('/settings?tab=profile'); setOpen(false) }}>Profile and preferences</button>
        <button className={item} onClick={() => { navigate('/settings?tab=about'); setOpen(false) }}>About VANOS</button>
        <button
          className={cn(item, 'border-t border-line')}
          onClick={() => { reset(); setOpen(false); toast('Preferences restored to defaults', 'success') }}
        >
          Reset preferences
        </button>
      </Popover>
    </div>
  )
}

export function Header() {
  const { pathname } = useLocation()
  const { settings, update } = useApp()
  const [docs, setDocs] = useState(false)
  const current = NAV.find((n) => (n.end ? pathname === n.to : pathname.startsWith(n.to))) ?? NAV[0]
  const envs: Settings['environment'][] = ['Lab', 'Staging', 'Production Mirror']

  return (
    <header className="relative z-30 flex h-14 shrink-0 items-center gap-3 border-b border-accent/20 bg-bg/85 px-5 shadow-[0_8px_30px_-18px_rgba(0,240,255,0.45)] backdrop-blur">
      <nav aria-label="Breadcrumb" className="hidden min-w-0 shrink-0 items-center gap-1.5 text-[11px] uppercase tracking-[0.14em] lg:flex">
        <span className="text-ink-3">VANOS</span>
        <ChevronRight className="h-3.5 w-3.5 text-ink-3" />
        <span className="text-ink-3">{settings.environment}</span>
        <ChevronRight className="h-3.5 w-3.5 text-ink-3" />
        <span className="neon-text font-medium text-accent">{current.label}</span>
      </nav>
      <div className="flex min-w-0 flex-1 justify-center">
        <GlobalSearch />
      </div>
      <div className="hidden items-center gap-3 border-l border-accent/20 pl-3 xl:flex">
        <span className="flex items-center gap-2 text-[10.5px] uppercase tracking-[0.14em] text-ink-2">
          <StatusDot tone="secure" pulse />
          Link secure
        </span>
        <HudClock />
      </div>
      <label className="hidden items-center gap-2 md:flex">
        <span className="sr-only">Environment</span>
        <select
          value={settings.environment}
          onChange={(e) => update({ environment: e.target.value as Settings['environment'] })}
          className="h-9 cursor-pointer rounded-sm border border-line bg-surface/70 px-3.5 text-[11.5px] uppercase tracking-[0.08em] text-ink-2 outline-none transition hover:border-accent/60 hover:text-accent focus-visible:ring-1 focus-visible:ring-accent/60"
        >
          {envs.map((e) => (
            <option key={e} value={e} className="bg-surface text-ink">{e}</option>
          ))}
        </select>
      </label>
      <Notifications />
      <button
        onClick={() => setDocs(true)}
        aria-label="Documentation"
        className="flex h-9 w-9 items-center justify-center rounded-sm border border-line bg-surface/70 text-ink-2 transition hover:border-accent/60 hover:text-accent focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-accent/60"
      >
        <BookOpen className="h-4 w-4" strokeWidth={1.7} />
      </button>
      <ProfileMenu />
      <DocsModal open={docs} onClose={() => setDocs(false)} />
    </header>
  )
}
