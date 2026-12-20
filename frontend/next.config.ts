import type { NextConfig } from 'next'
import { execSync } from 'child_process'
import { readFileSync } from 'fs'

// The release: VERSION at the repository root, dated like 2026.10.29.1945 (the Docker build writes
// BUILD_VERSION to /app/VERSION). The sidebar and /api/health show it; upgradeGhostwireProxy.sh moves a
// server to a new one.
function readVersion(): string {
  for (const path of ['/app/VERSION', './VERSION', '../VERSION']) {
    try {
      const version = readFileSync(path, 'utf8').trim()
      if (version && version !== 'unknown') return version
    } catch {}
  }
  return 'dev'
}

// A stable build ID from the release (or the git SHA), so server action IDs are consistent within
// a deployment and stale clients get proper "needs reload" handling.
function getBuildId(): string {
  const version = readVersion()
  if (version !== 'dev') return version.replace(/[^a-zA-Z0-9._-]/g, '-')
  try {
    return execSync('git rev-parse --short HEAD', { encoding: 'utf8' }).trim()
  } catch {}
  return Date.now().toString(36)
}

const nextConfig: NextConfig = {
  output: 'standalone',
  // The frontend is its own workspace (Docker builds it from this folder alone). Without this a
  // local build took the repository root, which has a package.json for Playwright, and warned.
  turbopack: { root: __dirname },
  outputFileTracingRoot: __dirname,
  generateBuildId: () => getBuildId(),
  env: {
    APP_VERSION: readVersion(),
  },
  reactStrictMode: true,
  poweredByHeader: false,
  // Dev-server only (ignored by `next build`): allow `pnpm dev` to be reached
  // over the LAN rather than just localhost.
  allowedDevOrigins: ['192.168.0.13'],
  images: {
    remotePatterns: [
      {
        protocol: 'https',
        hostname: 'api.qrserver.com',
        pathname: '/v1/create-qr-code/**',
      },
    ],
  },
  serverExternalPackages: [
    'gray-matter', 'unified', 'remark-parse', 'remark-gfm', 'remark-rehype', 'rehype-raw', 'rehype-stringify',
  ],
  experimental: {
    serverActions: {
      bodySizeLimit: '2mb',
    },
  },
  // Pages folded into others in the December 2026 cleanup: old bookmarks and links land on the
  // tab that replaced them (the query string, e.g. ?highlight=<rule id>, is carried over).
  async redirects() {
    return [
      { source: '/dashboard/waf', destination: '/dashboard/rules?tab=waf', permanent: false },
      { source: '/dashboard/geoip', destination: '/dashboard/rules?tab=geoip', permanent: false },
      { source: '/dashboard/rate-limits', destination: '/dashboard/rules?tab=rate-limits', permanent: false },
      { source: '/dashboard/presets', destination: '/dashboard/rules?tab=presets', permanent: false },
      { source: '/dashboard/honeypot', destination: '/dashboard/threats?tab=honeypot', permanent: false },
      { source: '/dashboard/alerts', destination: '/dashboard/notifications?tab=channels', permanent: false },
      { source: '/dashboard/access-lists', destination: '/dashboard/access-control?tab=ip-lists', permanent: false },
      { source: '/dashboard/auth-walls', destination: '/dashboard/access-control?tab=auth-walls', permanent: false },
    ]
  },
  async rewrites() {
    const backendUrl = process.env.BACKEND_URL || 'http://ghostwire-proxy-api:8000'
    return {
      beforeFiles: [],
      afterFiles: [
        // Collection endpoints - FastAPI routes defined with "/" need trailing slashes
        { source: '/api/proxy-hosts', destination: `${backendUrl}/api/proxy-hosts/` },
        { source: '/api/certificates', destination: `${backendUrl}/api/certificates/` },
        { source: '/api/access-lists', destination: `${backendUrl}/api/access-lists/` },
        { source: '/api/auth-walls', destination: `${backendUrl}/api/auth-walls/` },
        { source: '/api/dns-providers', destination: `${backendUrl}/api/dns-providers/` },
        { source: '/api/dns-zones', destination: `${backendUrl}/api/dns-zones/` },
        { source: '/api/traffic', destination: `${backendUrl}/api/traffic/` },
        { source: '/api/firewalls', destination: `${backendUrl}/api/firewalls` },
        { source: '/api/users', destination: `${backendUrl}/api/users/` },
        { source: '/api/backups', destination: `${backendUrl}/api/backups/` },
        { source: '/api/known-ips', destination: `${backendUrl}/api/known-ips/` },
        { source: '/api/settings', destination: `${backendUrl}/api/settings/` },
        { source: '/api/search', destination: `${backendUrl}/api/search/` },
        { source: '/api/api-keys', destination: `${backendUrl}/api/api-keys/` },
        { source: '/api/audit-logs', destination: `${backendUrl}/api/audit-logs/` },
        // WAF and System endpoints don't use trailing slash routes
        { source: '/api/waf/rules', destination: `${backendUrl}/api/waf/rules` },
        { source: '/api/waf/rules/sets', destination: `${backendUrl}/api/waf/rules/sets` },
        { source: '/api/system/status', destination: `${backendUrl}/api/system/status` },
        { source: '/api/system/metrics', destination: `${backendUrl}/api/system/metrics` },
        { source: '/api/system/throughput', destination: `${backendUrl}/api/system/throughput` },
        { source: '/api/system/containers', destination: `${backendUrl}/api/system/containers` },
        // The API serves /version at its root rather than under /api, so the
        // generic /api/:path* fallback never reached it. The sidebar and the
        // About page both call it and both swallow the error, so the version
        // just silently rendered blank while every page logged a 404.
        { source: '/version', destination: `${backendUrl}/version` },
      ],
      fallback: [
        // Generic fallback for API routes not handled by Next.js route handlers.
        // /api/internal/* is for co-located services only and is never forwarded
        // (src/app/api/internal answers 404 as well).
        { source: '/api/:path((?!internal(?:/|$)).*)', destination: `${backendUrl}/api/:path` },
      ],
    }
  },
  async headers() {
    const isDev = process.env.NODE_ENV === 'development'
    const isHttps = (process.env.NEXTAUTH_URL || '').startsWith('https://')

    return [
      {
        source: '/(.*)',
        headers: [
          {
            key: 'Content-Security-Policy',
            value: [
              "default-src 'self'",
              // unsafe-inline required for Next.js framework; unsafe-eval only in dev
              isDev
                ? "script-src 'self' 'unsafe-inline' 'unsafe-eval'"
                : "script-src 'self' 'unsafe-inline'",
              "style-src 'self' 'unsafe-inline'",
              "img-src 'self' data: blob: https://*.basemaps.cartocdn.com https://tile.openstreetmap.org https://*.tile.openstreetmap.org",
              "font-src 'self' data:",
              "connect-src 'self' ws: wss: https://*.basemaps.cartocdn.com",
              "worker-src 'self' blob:",
              "manifest-src 'self'",
              "frame-ancestors 'none'",
              "base-uri 'self'",
              "form-action 'self'",
              // Only upgrade insecure requests when served over HTTPS
              ...(isHttps ? ["upgrade-insecure-requests"] : []),
            ].join('; '),
          },
          {
            key: 'X-Frame-Options',
            value: 'DENY',
          },
          {
            key: 'X-Content-Type-Options',
            value: 'nosniff',
          },
          {
            key: 'Referrer-Policy',
            value: 'strict-origin-when-cross-origin',
          },
          {
            key: 'X-XSS-Protection',
            value: '1; mode=block',
          },
          {
            key: 'Permissions-Policy',
            value: 'camera=(), microphone=(), geolocation=(), interest-cohort=()',
          },
          {
            key: 'X-DNS-Prefetch-Control',
            value: 'off',
          },
        ],
      },
    ]
  },
}

export default nextConfig
