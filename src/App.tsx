import { BrowserRouter } from 'react-router-dom'
import { AppProvider } from '@/context/AppContext'
import { NetProvider } from '@/context/NetContext'
import { AppShell } from '@/components/layout/AppShell'

export default function App() {
  return (
    <AppProvider>
      <BrowserRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
        <NetProvider>
          <AppShell />
        </NetProvider>
      </BrowserRouter>
    </AppProvider>
  )
}
