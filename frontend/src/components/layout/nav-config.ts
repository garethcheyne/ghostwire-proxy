import {
  LayoutDashboard,
  Globe,
  Shield,
  Key,
  Tag,
  Settings,
  Cloud,
  Users,
  BarChart3,
  ShieldAlert,
  AlertTriangle,
  Flame,
  Monitor,
  Boxes,
  Info,
  Bell,
  BookOpen,
  Bot,
  Radar,
  GlobeLock,
} from 'lucide-react'
import type { NavGroup, NavItem } from '@/components/app-shell'

export const navigation: NavGroup[] = [
  {
    title: 'Overview',
    items: [
      // The Dashboard link is the parent of every page, so it's only active on itself.
      { title: 'Dashboard', href: '/dashboard', icon: LayoutDashboard, exact: true },
    ],
  },
  {
    title: 'Proxy',
    items: [
      { title: 'Hosts', href: '/dashboard/proxy-hosts', icon: Globe },
      { title: 'Certificates', href: '/dashboard/certificates', icon: Shield },
      // What fronts each domain (CDN) and whether its hosts only accept traffic from it.
      { title: 'Domains', href: '/dashboard/domains', icon: GlobeLock },
      { title: 'DNS Providers', href: '/dashboard/dns', icon: Cloud },
    ],
  },
  {
    // What is happening: attacks and what they got.
    title: 'Security',
    items: [
      { title: 'Security', href: '/dashboard/security', icon: Radar },
      { title: 'Threats', href: '/dashboard/threats', icon: AlertTriangle },
      { title: 'AI Agents', href: '/dashboard/agent-detection', icon: Bot },
    ],
  },
  {
    // What you have set up to stop them.
    title: 'Protection',
    items: [
      { title: 'Rules', href: '/dashboard/rules', icon: ShieldAlert },
      { title: 'Access Control', href: '/dashboard/access-control', icon: Key },
      { title: 'Known IPs', href: '/dashboard/known-ips', icon: Tag },
      { title: 'Firewalls', href: '/dashboard/firewalls', icon: Flame },
    ],
  },
  {
    title: 'Monitoring',
    items: [
      { title: 'Analytics', href: '/dashboard/analytics', icon: BarChart3 },
      { title: 'System', href: '/dashboard/system', icon: Monitor },
      { title: 'Containers', href: '/dashboard/containers', icon: Boxes },
    ],
  },
  {
    title: 'Administration',
    items: [
      { title: 'Users', href: '/dashboard/users', icon: Users },
      // Alert channels, what to be told about, and push devices.
      { title: 'Notifications', href: '/dashboard/notifications', icon: Bell },
      { title: 'Settings', href: '/dashboard/settings', icon: Settings },
      { title: 'About', href: '/dashboard/about', icon: Info },
    ],
  },
  {
    title: 'Help',
    items: [
      { title: 'Documentation', href: '/dashboard/docs', icon: BookOpen },
    ],
  },
]

/**
 * The phone bottom bar: the four destinations worth one thumb tap. Everything else stays behind
 * "More", which opens the sidebar sheet.
 */
export const mobileTabs: NavItem[] = [
  { title: 'Home', href: '/dashboard', icon: LayoutDashboard, exact: true },
  { title: 'Hosts', href: '/dashboard/proxy-hosts', icon: Globe },
  { title: 'Security', href: '/dashboard/security', icon: Radar },
  { title: 'Analytics', href: '/dashboard/analytics', icon: BarChart3 },
]
