import { AnimatePresence, motion } from 'framer-motion'
import { Suspense, lazy, useEffect, useRef } from 'react'
import { Navigate, Route, Routes, useLocation } from 'react-router-dom'
import { Sidebar } from '@/components/layout/Sidebar'
import { Header } from '@/components/layout/Header'
import { Toasts } from '@/components/ui/Toasts'
import { Skeleton } from '@/components/ui/Panel'
import { LiveGate } from '@/components/LiveGate'
import { DemoBar } from '@/components/DemoBar'
import { CornerFrame, Scanlines } from '@/components/ui/HudDecor'

const Overview = lazy(() => import('@/pages/Overview'))
const CyberDashboard = lazy(() => import('@/pages/CyberDashboard'))
const Discovery = lazy(() => import('@/pages/Discovery'))
const Topology = lazy(() => import('@/pages/Topology'))
const Vulnerabilities = lazy(() => import('@/pages/Vulnerabilities'))
const AttackPaths = lazy(() => import('@/pages/AttackPaths'))
const Backbone = lazy(() => import('@/pages/Backbone'))
const Risk = lazy(() => import('@/pages/Risk'))
const Patches = lazy(() => import('@/pages/Patches'))
const Simulation = lazy(() => import('@/pages/Simulation'))
const Reports = lazy(() => import('@/pages/Reports'))
const SettingsPage = lazy(() => import('@/pages/SettingsPage'))

function PageSkeleton() {
  return (
    <div aria-busy="true" aria-label="Loading page">
      <Skeleton className="h-7 w-72" />
      <Skeleton className="mt-3 h-4 w-[420px] max-w-full" />
      <div className="mt-6 grid grid-cols-2 gap-4 xl:grid-cols-5">
        {Array.from({ length: 5 }, (_, i) => <Skeleton key={i} className="h-[118px]" />)}
      </div>
      <Skeleton className="mt-4 h-[360px]" />
    </div>
  )
}

export function AppShell() {
  const location = useLocation()
  const scroller = useRef<HTMLElement>(null)

  useEffect(() => {
    scroller.current?.scrollTo({ top: 0 })
  }, [location.pathname])

  return (
    <div className="relative flex h-full overflow-hidden bg-bg">
      <div aria-hidden className="hud-grid pointer-events-none absolute inset-0" />
      <div aria-hidden className="hero-glow pointer-events-none absolute inset-x-0 bottom-0 h-[55vh] opacity-60" />
      <div id="cyber-scene-slot" aria-hidden className="pointer-events-none absolute inset-0" />
      <Scanlines />
      <CornerFrame />
      <Sidebar />
      <div className="relative flex min-w-0 flex-1 flex-col">
        <DemoBar />
        <Header />
        <main ref={scroller} className="min-h-0 flex-1 overflow-y-auto">
          <AnimatePresence mode="wait" initial={false}>
            <motion.div
              key={location.pathname}
              initial={{ opacity: 0, y: 6 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0 }}
              transition={{ duration: 0.18, ease: [0.22, 1, 0.36, 1] }}
              className="mx-auto w-full max-w-[1680px] px-5 py-6 lg:px-8"
            >
              <Suspense fallback={<PageSkeleton />}>
                <Routes location={location}>
                  <Route path="/" element={<LiveGate><Overview /></LiveGate>} />
                  <Route path="/cyberspace" element={<LiveGate><CyberDashboard /></LiveGate>} />
                  <Route path="/discovery" element={<Discovery />} />
                  <Route path="/topology" element={<LiveGate><Topology /></LiveGate>} />
                  <Route path="/vulnerabilities" element={<LiveGate><Vulnerabilities /></LiveGate>} />
                  <Route path="/attack-paths" element={<LiveGate><AttackPaths /></LiveGate>} />
                  <Route path="/backbone" element={<LiveGate><Backbone /></LiveGate>} />
                  <Route path="/risk" element={<LiveGate><Risk /></LiveGate>} />
                  <Route path="/patches" element={<LiveGate><Patches /></LiveGate>} />
                  <Route path="/simulation" element={<LiveGate><Simulation /></LiveGate>} />
                  <Route path="/reports" element={<LiveGate><Reports /></LiveGate>} />
                  <Route path="/settings" element={<SettingsPage />} />
                  <Route path="*" element={<Navigate to="/" replace />} />
                </Routes>
              </Suspense>
            </motion.div>
          </AnimatePresence>
        </main>
      </div>
      <Toasts />
    </div>
  )
}
