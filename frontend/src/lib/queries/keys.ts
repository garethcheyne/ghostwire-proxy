/**
 * Centralised React Query key factories.
 *
 * Why: stable, hierarchical keys make targeted invalidation predictable
 * (e.g. `queryClient.invalidateQueries({ queryKey: proxyHostKeys.all })`
 * wipes every proxy-host query regardless of its filter params).
 */

export type ListParams = {
  skip?: number
  limit?: number
  enabled?: boolean | null
  search?: string | null
}

export const proxyHostKeys = {
  all: ['proxy-hosts'] as const,
  lists: () => [...proxyHostKeys.all, 'list'] as const,
  list: (params: ListParams = {}) => [...proxyHostKeys.lists(), params] as const,
  detail: (id: string) => [...proxyHostKeys.all, 'detail', id] as const,
  groups: () => [...proxyHostKeys.all, 'groups'] as const,
}

export const certificateKeys = {
  all: ['certificates'] as const,
  lists: () => [...certificateKeys.all, 'list'] as const,
  list: (params: ListParams = {}) => [...certificateKeys.lists(), params] as const,
  detail: (id: string) => [...certificateKeys.all, 'detail', id] as const,
}

export const accessListKeys = {
  all: ['access-lists'] as const,
  lists: () => [...accessListKeys.all, 'list'] as const,
  list: (params: ListParams = {}) => [...accessListKeys.lists(), params] as const,
  detail: (id: string) => [...accessListKeys.all, 'detail', id] as const,
}

export const trafficKeys = {
  all: ['traffic'] as const,
  stats: (proxyHostId?: string | null, includeInternal = false) =>
    [...trafficKeys.all, 'stats', proxyHostId ?? null, includeInternal] as const,
  logs: (params: Record<string, unknown> = {}) =>
    [...trafficKeys.all, 'logs', params] as const,
  overview: (filters: string) => [...trafficKeys.all, 'overview', filters] as const,
  top: (filters: string, dimension: string, limit: number) =>
    [...trafficKeys.all, 'top', filters, dimension, limit] as const,
  backends: (filters: string, group: string) => [...trafficKeys.all, 'backends', filters, group] as const,
  nodes: (filters: string) => [...trafficKeys.all, 'nodes', filters] as const,
  backendInfo: (backend: string) => [...trafficKeys.all, 'backend-info', backend] as const,
  clientInfo: (ip: string) => [...trafficKeys.all, 'client-info', ip] as const,
  detail: (id: string) => [...trafficKeys.all, 'detail', id] as const,
}

export const wafKeys = {
  all: ['waf'] as const,
  stats: () => [...wafKeys.all, 'stats'] as const,
  rules: () => [...wafKeys.all, 'rules'] as const,
  events: (params: Record<string, unknown> = {}) =>
    [...wafKeys.all, 'events', params] as const,
  /** GET /api/waf/actors/{ip}/status: shared by every IP hover card for that address. */
  actorStatus: (ip: string) => [...wafKeys.all, 'actor-status', ip] as const,
  /** GET /api/waf/blocked-ips: every IP blocked now, matched by each IP on screen. */
  blockedIps: () => [...wafKeys.all, 'blocked-ips'] as const,
  /** GET /api/waf/attack-status: the under-attack / suspected-attack banner on every page. */
  attackStatus: () => [...wafKeys.all, 'attack-status'] as const,
}

export const analyticsKeys = {
  all: ['analytics'] as const,
  authErrors: (period: string, includeInternal = false) =>
    [...analyticsKeys.all, 'auth-errors', period, includeInternal] as const,
  dashboard: (period: string, hostId: string, includeInternal = false) =>
    [...analyticsKeys.all, 'dashboard', period, hostId, includeInternal] as const,
  realtime: (includeInternal = false) => [...analyticsKeys.all, 'realtime', includeInternal] as const,
  trends: (hostId: string, includeInternal = false) =>
    [...analyticsKeys.all, 'trends', hostId, includeInternal] as const,
  security: (section: string, period: string) =>
    [...analyticsKeys.all, 'security', section, period] as const,
}

/** Settings › Network (LAN gateway list); read app-wide by IpAddress. */
export const networkKeys = {
  all: ['network'] as const,
  settings: () => [...networkKeys.all, 'settings'] as const,
}

export const firewallKeys = {
  all: ['firewalls'] as const,
  list: () => [...firewallKeys.all, 'list'] as const,
  status: () => [...firewallKeys.all, 'status'] as const,
}

export const geoipKeys = {
  all: ['geoip'] as const,
  rules: (proxyHostId?: string | null) =>
    [...geoipKeys.all, 'rules', proxyHostId ?? null] as const,
  settings: () => [...geoipKeys.all, 'settings'] as const,
}

export const honeypotKeys = {
  all: ['honeypot'] as const,
  traps: (params: Record<string, unknown> = {}) => [...honeypotKeys.all, 'traps', params] as const,
  hits: (params: Record<string, unknown> = {}) => [...honeypotKeys.all, 'hits', params] as const,
  stats: () => [...honeypotKeys.all, 'stats'] as const,
}

export const agentDetectionKeys = {
  all: ['agent-detection'] as const,
  stats: () => [...agentDetectionKeys.all, 'stats'] as const,
  detections: (params: Record<string, unknown> = {}) =>
    [...agentDetectionKeys.all, 'detections', params] as const,
  captures: (params: Record<string, unknown> = {}) =>
    [...agentDetectionKeys.all, 'captures', params] as const,
  honeytokens: (params: Record<string, unknown> = {}) =>
    [...agentDetectionKeys.all, 'honeytokens', params] as const,
  settings: () => [...agentDetectionKeys.all, 'settings'] as const,
}

export const rateLimitKeys = {
  all: ['rate-limits'] as const,
  list: (proxyHostId?: string | null) =>
    [...rateLimitKeys.all, 'list', proxyHostId ?? null] as const,
}

export const dnsKeys = {
  all: ['dns'] as const,
  providers: () => [...dnsKeys.all, 'providers'] as const,
}

export const authWallKeys = {
  all: ['auth-walls'] as const,
  list: (params: ListParams = {}) => [...authWallKeys.all, 'list', params] as const,
  detail: (id: string) => [...authWallKeys.all, 'detail', id] as const,
}

export const knownIpKeys = {
  all: ['known-ips'] as const,
  list: (params: Record<string, unknown> = {}) => [...knownIpKeys.all, 'list', params] as const,
  lookup: (ips: string[]) => [...knownIpKeys.all, 'lookup', [...ips].sort()] as const,
  report: (ip: string, days: number) => [...knownIpKeys.all, 'report', ip, days] as const,
}
