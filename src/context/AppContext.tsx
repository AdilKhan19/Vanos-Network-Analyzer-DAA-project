import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react'
import { loadStored, saveStored } from '@/lib/utils'

export interface Settings {
  accent: 'cyan' | 'matrix'
  density: 'comfortable' | 'compact'
  reducedMotion: boolean
  gridTexture: boolean
  environment: 'Lab' | 'Staging' | 'Production Mirror'
  displayName: string
  email: string
  role: string
  scanTimeout: number
  scanConcurrency: number
  restrictPrivate: boolean
  weightExploit: number
  weightExposure: number
  weightImpact: number
  notifyCritical: boolean
  notifyScan: boolean
  notifyDigest: boolean
}

export const DEFAULT_SETTINGS: Settings = {
  accent: 'cyan',
  density: 'comfortable',
  reducedMotion: false,
  gridTexture: true,
  environment: 'Lab',
  displayName: 'Muhammad Adil Khan',
  email: 'analyst@vanos.local',
  role: 'Security Analyst',
  scanTimeout: 30,
  scanConcurrency: 64,
  restrictPrivate: true,
  weightExploit: 40,
  weightExposure: 30,
  weightImpact: 30,
  notifyCritical: true,
  notifyScan: true,
  notifyDigest: false,
}

export const ACCENT_HEX: Record<Settings['accent'], string> = { cyan: '#00f0ff', matrix: '#00ff9d' }
export const ACCENT2_HEX: Record<Settings['accent'], string> = { cyan: '#2e86ff', matrix: '#00f0ff' }

interface Toast {
  id: number
  message: string
  tone: 'info' | 'success' | 'warn'
}

interface Ctx {
  settings: Settings
  update: (patch: Partial<Settings>) => void
  reset: () => void
  accentHex: string
  accent2Hex: string
  toasts: Toast[]
  toast: (message: string, tone?: Toast['tone']) => void
  dismissToast: (id: number) => void
  readNotifications: Set<string>
  markRead: (id?: string) => void
}

const AppCtx = createContext<Ctx | null>(null)
const KEY = 'vanos.settings.v1'

export function AppProvider({ children }: { children: ReactNode }) {
  const [settings, setSettings] = useState<Settings>(() => {
    const s = loadStored(KEY, DEFAULT_SETTINGS)
    // migrate settings saved by the previous emerald/lime theme
    return s.accent in ACCENT_HEX ? s : { ...s, accent: DEFAULT_SETTINGS.accent }
  })
  const [toasts, setToasts] = useState<Toast[]>([])
  const [read, setRead] = useState<Set<string>>(new Set())

  useEffect(() => {
    const root = document.documentElement
    root.dataset.accent = settings.accent
    root.dataset.density = settings.density
    root.dataset.motion = settings.reducedMotion ? 'reduced' : 'full'
    root.dataset.grid = settings.gridTexture ? 'on' : 'off'
    saveStored(KEY, settings)
  }, [settings])

  const update = useCallback((patch: Partial<Settings>) => setSettings((s) => ({ ...s, ...patch })), [])
  const reset = useCallback(() => setSettings(DEFAULT_SETTINGS), [])

  const dismissToast = useCallback((id: number) => setToasts((t) => t.filter((x) => x.id !== id)), [])
  const toast = useCallback(
    (message: string, tone: Toast['tone'] = 'info') => {
      const id = Date.now() + Math.random()
      setToasts((t) => [...t.slice(-2), { id, message, tone }])
      setTimeout(() => dismissToast(id), 3800)
    },
    [dismissToast],
  )

  const markRead = useCallback((id?: string) => {
    setRead((prev) => {
      const next = new Set(prev)
      if (id) next.add(id)
      else next.add('*')
      return next
    })
  }, [])

  const value = useMemo<Ctx>(
    () => ({
      settings,
      update,
      reset,
      accentHex: ACCENT_HEX[settings.accent],
      accent2Hex: ACCENT2_HEX[settings.accent],
      toasts,
      toast,
      dismissToast,
      readNotifications: read,
      markRead,
    }),
    [settings, update, reset, toasts, toast, dismissToast, read, markRead],
  )

  return <AppCtx.Provider value={value}>{children}</AppCtx.Provider>
}

export function useApp() {
  const c = useContext(AppCtx)
  if (!c) throw new Error('useApp must be used within AppProvider')
  return c
}
