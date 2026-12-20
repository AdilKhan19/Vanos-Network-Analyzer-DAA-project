import {
  Activity,
  FileText,
  FlaskConical,
  GitMerge,
  LayoutDashboard,
  Network,
  Orbit,
  Radar,
  Route,
  Settings,
  ShieldAlert,
  Wrench,
  type LucideIcon,
} from 'lucide-react'

export interface NavItem {
  to: string
  label: string
  icon: LucideIcon
  end?: boolean
}

export const NAV: NavItem[] = [
  { to: '/', label: 'Overview', icon: LayoutDashboard, end: true },
  { to: '/cyberspace', label: 'Cyberspace Dashboard', icon: Orbit },
  { to: '/discovery', label: 'Network Discovery', icon: Radar },
  { to: '/topology', label: 'Network Topology', icon: Network },
  { to: '/vulnerabilities', label: 'Vulnerability Intelligence', icon: ShieldAlert },
  { to: '/attack-paths', label: 'Attack Path Analysis', icon: Route },
  { to: '/backbone', label: 'Backbone Optimizer', icon: GitMerge },
  { to: '/risk', label: 'Risk Analytics', icon: Activity },
  { to: '/patches', label: 'Patch Optimization', icon: Wrench },
  { to: '/simulation', label: 'Simulation Lab', icon: FlaskConical },
  { to: '/reports', label: 'Reports', icon: FileText },
  { to: '/settings', label: 'Settings', icon: Settings },
]
