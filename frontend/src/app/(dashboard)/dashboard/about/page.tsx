'use client'

import { useState, useEffect } from 'react'
import { useSearchParams } from 'next/navigation'
import Image from 'next/image'
import {
  Globe,
  Shield,
  Heart,
  ExternalLink,
  Server,
  Code,
  Database,
  Box,
  Layers,
  Cpu,
  FileText,
  Download,
  Info,
} from 'lucide-react'
import { GithubIcon } from '@/components/icons/github-icon'
import api from '@/lib/api'
import { PageHeader } from '@/components/page-header'
import Link from 'next/link'
import dynamic from 'next/dynamic'
import { Tabs, TabsList, TabsTrigger } from '@/components/ui/tabs'

// Dynamic imports for other tabs
const LicenseContent = dynamic(() => import('../license/page'), { ssr: false })
const UpdatesContent = dynamic(() => import('../settings/updates/page'), { ssr: false })

type TabType = 'about' | 'license' | 'updates'

interface VersionInfo {
  version: string
  service: string
}

const techStack = [
  { name: 'OpenResty', description: 'Nginx + Lua reverse proxy engine', icon: Server, color: 'text-green-600 dark:text-green-400' },
  { name: 'Next.js 16', description: 'React framework for the admin UI', icon: Layers, color: 'text-blue-600 dark:text-blue-400' },
  { name: 'FastAPI', description: 'Python async API backend', icon: Code, color: 'text-teal-600 dark:text-teal-400' },
  { name: 'PostgreSQL', description: 'Primary database', icon: Database, color: 'text-sky-600 dark:text-sky-400' },
  { name: 'Redis', description: 'Caching, pub/sub, rate limiting', icon: Cpu, color: 'text-red-600 dark:text-red-400' },
  { name: 'Docker', description: 'Containerized deployment', icon: Box, color: 'text-brand' },
]

const features = [
  'Reverse proxy management with Let\'s Encrypt SSL',
  'Web Application Firewall (WAF) with custom rules',
  'Threat detection and automated IP blocking',
  'Honeypot traps for attacker fingerprinting',
  'Firewall integration (UniFi)',
  'GeoIP blocking and rate limiting',
  'Authentication walls (local auth, TOTP)',
  'Access control lists with IP/CIDR rules',
  'Real-time analytics and traffic monitoring',
  'City-level geographic heatmaps',
  'IP enrichment and intelligence lookups',
  'Automated updates with rollback support',
  'Backup and restore system',
  'Security presets for quick configuration',
]

export default function AboutPage() {
  const [versionInfo, setVersionInfo] = useState<VersionInfo | null>(null)
  // ?tab=updates (the update banner) or ?tab=license opens that tab.
  const requested = useSearchParams().get('tab')
  const [activeTab, setActiveTab] = useState<TabType>(
    requested === 'updates' || requested === 'license' ? requested : 'about'
  )

  useEffect(() => {
    api.get('/version')
      .then(res => setVersionInfo(res.data))
      .catch(() => {})
  }, [])

  return (
    <div className="space-y-6">
      <PageHeader
        icon={Info}
        title="About"
        description="Version, license and updates for Ghostwire Proxy"
      />

      {/* Tabs */}
      <Tabs value={activeTab} onValueChange={(v) => setActiveTab(v as typeof activeTab)}>
        <TabsList>
          <TabsTrigger value="about">
            <Info className="h-4 w-4" />
            About
          </TabsTrigger>
          <TabsTrigger value="license">
            <FileText className="h-4 w-4" />
            License
          </TabsTrigger>
          <TabsTrigger value="updates">
            <Download className="h-4 w-4" />
            Updates
          </TabsTrigger>
        </TabsList>
      </Tabs>

      {/* License Tab */}
      {activeTab === 'license' && (
        <div className="[&>div>div:first-child]:hidden">
          <LicenseContent />
        </div>
      )}

      {/* Updates Tab */}
      {activeTab === 'updates' && (
        <div className="[&>div>div:first-child]:hidden">
          <UpdatesContent />
        </div>
      )}

      {/* About Tab Content */}
      {activeTab === 'about' && (
      <div className="space-y-6">
      {/* Product */}
      <div className="flex flex-wrap items-center gap-4 rounded-xl border border-border bg-card p-6">
        <Image
          src="/logo.png"
          alt="Ghostwire Logo"
          width={56}
          height={56}
          className="h-14 w-14 object-contain"
        />
        {/* basis-48: when the row is too narrow the version pill wraps below instead of
            squeezing the name to a letter's width. */}
        <div className="min-w-0 flex-1 basis-48">
          <h2 className="text-xl font-bold text-brand-gradient">
            Ghostwire Proxy
          </h2>
          <p className="text-sm text-muted-foreground">
            A modern, self-hosted reverse proxy manager with built-in security
          </p>
        </div>
        {versionInfo && (
          <div className="inline-flex items-center gap-2 rounded-full border border-border bg-muted/30 px-4 py-1.5">
            <span className="text-xs text-muted-foreground">Version</span>
            <span className="text-sm font-mono font-bold text-brand">{versionInfo.version}</span>
          </div>
        )}
      </div>

      {/* Description */}
      <div className="rounded-xl border border-border bg-card p-6">
        <div className="flex items-start gap-3">
          <Globe className="h-5 w-5 text-brand mt-0.5 shrink-0" />
          <div className="space-y-2">
            <h2 className="font-semibold">What is Ghostwire Proxy?</h2>
            <p className="text-sm text-muted-foreground leading-relaxed">
              Ghostwire Proxy is a full-featured reverse proxy management platform that combines the simplicity
              of Nginx Proxy Manager with enterprise-grade security features. It runs as a Docker stack and
              provides a clean web UI for managing proxy hosts, SSL certificates, authentication walls,
              firewall integrations, and more.
            </p>
            <p className="text-sm text-muted-foreground leading-relaxed">
              It is a standalone subproject within the{' '}
              <a
                href="https://github.com/garethcheyne/ghostwire"
                target="_blank"
                rel="noopener noreferrer"
                className="text-brand hover:underline inline-flex items-center gap-1"
              >
                Ghostwire <ExternalLink className="h-3 w-3" />
              </a>{' '}
              ecosystem — fully independent, but designed to integrate when needed.
            </p>
          </div>
        </div>
      </div>

      {/* Tech Stack */}
      <div className="rounded-xl border border-border bg-card p-6">
        <h2 className="font-semibold mb-4 flex items-center gap-2">
          <Layers className="h-5 w-5 text-brand-2" />
          Tech Stack
        </h2>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
          {techStack.map((tech) => {
            const Icon = tech.icon
            return (
              <div
                key={tech.name}
                className="flex items-center gap-3 rounded-lg border border-border bg-muted/30 px-4 py-3"
              >
                <Icon className={`h-5 w-5 ${tech.color} shrink-0`} />
                <div>
                  <p className="text-sm font-medium">{tech.name}</p>
                  <p className="text-xs text-muted-foreground">{tech.description}</p>
                </div>
              </div>
            )
          })}
        </div>
      </div>

      {/* Features */}
      <div className="rounded-xl border border-border bg-card p-6">
        <h2 className="font-semibold mb-4 flex items-center gap-2">
          <Shield className="h-5 w-5 text-green-600 dark:text-green-400" />
          Features
        </h2>
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-x-6 gap-y-2">
          {features.map((feature) => (
            <div key={feature} className="flex items-start gap-2 text-sm text-muted-foreground py-1">
              <span className="text-brand mt-0.5 shrink-0">•</span>
              {feature}
            </div>
          ))}
        </div>
      </div>

      {/* Links */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
        <a
          href="https://github.com/garethcheyne/ghostwire-proxy"
          target="_blank"
          rel="noopener noreferrer"
          className="flex items-center gap-3 rounded-xl border border-border bg-card p-4 transition-colors hover:bg-accent/50"
        >
          <GithubIcon className="h-5 w-5 text-muted-foreground" />
          <div>
            <p className="text-sm font-medium">Source Code</p>
            <p className="text-xs text-muted-foreground">github.com</p>
          </div>
          <ExternalLink className="h-4 w-4 text-muted-foreground ml-auto" />
        </a>

        <button
          onClick={() => setActiveTab('license')}
          className="flex items-center gap-3 rounded-xl border border-border bg-card p-4 transition-colors hover:bg-accent/50 text-left"
        >
          <FileText className="h-5 w-5 text-muted-foreground" />
          <div>
            <p className="text-sm font-medium">MIT License</p>
            <p className="text-xs text-muted-foreground">Open source</p>
          </div>
        </button>

        <a
          href="https://github.com/garethcheyne/ghostwire-proxy/issues"
          target="_blank"
          rel="noopener noreferrer"
          className="flex items-center gap-3 rounded-xl border border-border bg-card p-4 transition-colors hover:bg-accent/50"
        >
          <Heart className="h-5 w-5 text-muted-foreground" />
          <div>
            <p className="text-sm font-medium">Report Issue</p>
            <p className="text-xs text-muted-foreground">Bug reports & features</p>
          </div>
          <ExternalLink className="h-4 w-4 text-muted-foreground ml-auto" />
        </a>
      </div>

      {/* Copyright */}
      <div className="text-xs text-muted-foreground pb-8">
        <p>
          Made with <Heart className="inline h-3 w-3 text-red-600 dark:text-red-400" /> by{' '}
          <a
            href="https://github.com/garethcheyne"
            target="_blank"
            rel="noopener noreferrer"
            className="text-brand hover:underline"
          >
            Gareth Cheyne
          </a>
        </p>
        <p className="mt-1">© 2024–2026 · MIT License</p>
      </div>
      </div>
      )}
    </div>
  )
}
