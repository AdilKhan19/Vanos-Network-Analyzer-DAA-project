import { motion } from 'framer-motion'
import { NavLink, useNavigate } from 'react-router-dom'
import { NAV } from '@/lib/nav'
import { Wordmark } from '@/components/ui/Logo'
import { StatusDot } from '@/components/ui/Badges'
import { HoloRing } from '@/components/ui/HudDecor'
import { useApp } from '@/context/AppContext'
import { cn } from '@/lib/utils'

export function Sidebar() {
  const { settings } = useApp()
  const navigate = useNavigate()
  const initials = settings.displayName
    .split(/\s+/)
    .map((w) => w[0])
    .join('')
    .slice(0, 2)
    .toUpperCase()

  return (
    <aside className="relative z-10 flex h-full w-[68px] shrink-0 flex-col border-r border-accent/20 bg-bg-2/90 shadow-[8px_0_32px_-16px_rgba(0,240,255,0.25)] backdrop-blur xl:w-[248px]">
      <div className="flex h-14 items-center border-b border-line px-[18px]">
        <span className="xl:hidden"><Wordmark compact /></span>
        <span className="hidden xl:block"><Wordmark /></span>
      </div>

      <nav aria-label="Primary" className="flex-1 space-y-0.5 overflow-y-auto px-2.5 py-4">
        {NAV.map((item) => (
          <NavLink
            key={item.to}
            to={item.to}
            end={item.end}
            title={item.label}
            className={({ isActive }) =>
              cn(
                'group relative flex h-10 items-center gap-3 rounded-sm border px-3 text-[11px] font-medium uppercase tracking-[0.08em] transition-all focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-accent/60',
                isActive ? 'border-accent/40 bg-accent/10 text-accent shadow-[0_0_16px_-4px_rgba(0,240,255,0.5)]' : 'border-transparent text-ink-2 hover:border-accent/20 hover:bg-accent/[0.05] hover:text-ink',
              )
            }
          >
            {({ isActive }) => (
              <>
                {isActive && (
                  <motion.span
                    layoutId="nav-edge"
                    className="absolute -left-[11px] top-1.5 bottom-1.5 w-[3px] bg-accent shadow-neon"
                    transition={{ type: 'spring', stiffness: 500, damping: 40 }}
                  />
                )}
                <item.icon className={cn('h-[18px] w-[18px] shrink-0', isActive ? 'text-accent drop-shadow-[0_0_6px_rgba(0,240,255,0.8)]' : 'text-ink-3 group-hover:text-accent/80')} strokeWidth={1.6} />
                <span className="hidden truncate xl:inline">{item.label}</span>
              </>
            )}
          </NavLink>
        ))}
      </nav>

      <div className="space-y-3 border-t border-line p-3">
        <div className="hud-cut relative hidden items-center gap-3 border border-accent/25 bg-bg/80 px-3 py-2.5 xl:flex">
          <HoloRing size={52} className="shrink-0" />
          <div className="min-w-0">
            <p className="text-2xs uppercase tracking-[0.16em] text-ink-3">Environment</p>
            <p className="mt-0.5 truncate font-display text-[10.5px] font-semibold tracking-[0.12em] text-accent">{settings.environment.toUpperCase()}</p>
            <p className="mt-1.5 flex items-center gap-2 text-[10.5px] uppercase tracking-[0.08em] text-ink-2">
              <StatusDot tone="secure" pulse />
              Sys online
            </p>
          </div>
        </div>
        <div className="flex justify-center xl:hidden" title={`${settings.environment} environment · console operational`}>
          <StatusDot tone="secure" pulse />
        </div>
        <button
          onClick={() => navigate('/settings?tab=profile')}
          className="flex w-full items-center gap-3 rounded-sm px-1.5 py-1.5 text-left transition-colors hover:bg-accent/[0.06] focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-accent/60"
          aria-label="Open profile settings"
        >
          <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-sm bg-accent/15 font-display text-[11px] font-semibold text-accent ring-1 ring-accent/40">{initials}</span>
          <span className="hidden min-w-0 xl:block">
            <span className="block truncate text-[13px] text-ink">{settings.displayName}</span>
            <span className="block truncate text-2xs text-ink-3">{settings.role}</span>
          </span>
        </button>
      </div>
    </aside>
  )
}
