import type {
  AnalyticsResponse,
  CveDetail,
  CveListResponse,
  FacetsResponse,
  FilterState,
  RedhatScopeResponse,
  RemediationOverviewResponse,
  ScanImportDetail,
  ScanImportSummary,
  SyncStatusResponse,
  WatchlistAlertItem,
  WatchlistCreate,
  WatchlistItem,
} from '../types/cve'

const API_BASE = '/api'

export function buildFilterParams(filters: FilterState, includePaging = true): URLSearchParams {
  const params = new URLSearchParams()
  if (filters.q.trim()) params.set('q', filters.q.trim())
  if (filters.severities.length > 0) params.set('severity', filters.severities.join(','))
  if (filters.kev !== null) params.set('kev', String(filters.kev))
  if (filters.ransomware) params.set('ransomware', 'true')
  if (filters.hasPoc !== null) params.set('has_poc', String(filters.hasPoc))
  if (filters.hasNuclei) params.set('has_nuclei', 'true')
  if (filters.minCvss !== null) params.set('min_cvss', String(filters.minCvss))
  if (filters.minEpss !== null) params.set('min_epss', String(filters.minEpss))
  if (filters.vendor.trim()) params.set('vendor', filters.vendor.trim())
  if (filters.product.trim()) params.set('product', filters.product.trim())
  if (filters.ecosystem.trim()) params.set('ecosystem', filters.ecosystem.trim())
  if (filters.cwe.trim()) params.set('cwe', filters.cwe.trim())
  if (filters.ssvc.trim()) params.set('ssvc', filters.ssvc.trim())
  if (filters.country.trim()) params.set('country', filters.country.trim())
  if (filters.remediationStatus.trim()) params.set('remediation_status', filters.remediationStatus.trim())
  if (filters.advisoryType.trim()) params.set('advisory_type', filters.advisoryType.trim())
  if (filters.vendorCategory.trim()) params.set('vendor_category', filters.vendorCategory.trim())
  if (filters.dateField !== 'published') params.set('date_field', filters.dateField)
  if (filters.dateFrom) params.set('date_from', filters.dateFrom)
  if (filters.dateTo) params.set('date_to', filters.dateTo)
  if (filters.includeRejected) params.set('include_rejected', 'true')
  if (includePaging) {
    params.set('sort', filters.sort)
    params.set('page', String(filters.page))
    params.set('page_size', String(filters.pageSize))
  }
  return params
}

function formatApiDetail(detail: unknown): string {
  if (typeof detail === 'string') return detail
  if (Array.isArray(detail)) {
    const msgs = detail
      .map((item) => {
        if (typeof item === 'string') return item
        if (item && typeof item === 'object' && 'msg' in item) {
          const loc = Array.isArray((item as { loc?: unknown }).loc)
            ? (item as { loc: unknown[] }).loc.filter((p) => p !== 'body' && p !== 'query').join('.')
            : ''
          const msg = String((item as { msg: unknown }).msg)
          return loc ? `${loc}: ${msg}` : msg
        }
        return JSON.stringify(item)
      })
      .filter(Boolean)
    if (msgs.length > 0) return msgs.join('; ')
  }
  if (detail && typeof detail === 'object') return JSON.stringify(detail)
  return String(detail)
}

async function fetchJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, init)
  if (!res.ok) {
    let message = `HTTP ${res.status}`
    try {
      const body = await res.json()
      if (body?.detail) message = formatApiDetail(body.detail)
    } catch {
      // ignore non-json error bodies
    }
    throw new Error(message)
  }
  return (await res.json()) as T
}

export const api = {
  getCves: (filters: FilterState) => {
    const qs = buildFilterParams(filters, true).toString()
    return fetchJson<CveListResponse>(`${API_BASE}/cves?${qs}`)
  },
  getCveDetail: (cveId: string) => fetchJson<CveDetail>(`${API_BASE}/cves/${encodeURIComponent(cveId)}`),
  refreshCve: (cveId: string) =>
    fetchJson<CveDetail>(`${API_BASE}/cves/${encodeURIComponent(cveId)}/refresh`, { method: 'POST' }),
  syncRedhatCve: (cveId: string) =>
    fetchJson<CveDetail>(`${API_BASE}/redhat/cves/${encodeURIComponent(cveId)}/sync`, { method: 'POST' }),
  getRedhatScope: (params?: {
    rhelVersions?: string[]
    fixState?: string
    advisoryType?: string
    confirmedOnly?: boolean
    q?: string
    sort?: string
    page?: number
    pageSize?: number
  }) => {
    const sp = new URLSearchParams()
    if (params?.rhelVersions && params.rhelVersions.length > 0) {
      sp.set('rhel_versions', params.rhelVersions.join(','))
    }
    if (params?.fixState) sp.set('fix_state', params.fixState)
    if (params?.advisoryType) sp.set('advisory_type', params.advisoryType)
    if (params?.confirmedOnly) sp.set('confirmed_only', 'true')
    if (params?.q?.trim()) sp.set('q', params.q.trim())
    if (params?.sort) sp.set('sort', params.sort)
    if (params?.page) sp.set('page', String(params.page))
    if (params?.pageSize) sp.set('page_size', String(params.pageSize))
    return fetchJson<RedhatScopeResponse>(`${API_BASE}/redhat/scope?${sp.toString()}`)
  },
  getAnalytics: (filters: FilterState) => {
    const qs = buildFilterParams(filters, false).toString()
    return fetchJson<AnalyticsResponse>(`${API_BASE}/analytics?${qs}`)
  },
  getFacets: () => fetchJson<FacetsResponse>(`${API_BASE}/facets`),
  getRemediationOverview: (params?: {
    vendorCategory?: string
    vendor?: string
    advisoryType?: string
    fixState?: string
    backportOnly?: boolean
    hasReleaseDate?: boolean
    q?: string
    sort?: string
    limit?: number
  }) => {
    const sp = new URLSearchParams()
    if (params?.vendorCategory) sp.set('vendor_category', params.vendorCategory)
    if (params?.vendor) sp.set('vendor', params.vendor)
    if (params?.advisoryType) sp.set('advisory_type', params.advisoryType)
    if (params?.fixState) sp.set('fix_state', params.fixState)
    if (params?.backportOnly) sp.set('backport_only', 'true')
    if (params?.hasReleaseDate) sp.set('has_release_date', 'true')
    if (params?.q?.trim()) sp.set('q', params.q.trim())
    if (params?.sort) sp.set('sort', params.sort)
    if (params?.limit) sp.set('limit', String(params.limit))
    return fetchJson<RemediationOverviewResponse>(`${API_BASE}/remediations/overview?${sp.toString()}`)
  },
  getExportUrl: (filters: FilterState, format: 'csv' | 'json') => {
    const params = buildFilterParams(filters, false)
    params.set('sort', filters.sort)
    params.set('format', format)
    return `${API_BASE}/cves/export?${params.toString()}`
  },
  getSyncStatus: () => fetchJson<SyncStatusResponse>(`${API_BASE}/sync/status`),
  triggerSync: (payload: {
    feeds: string[]
    nvd_days: number
    nvd_max_pages: number
    cvelist_limit: number
    osv_limit: number
  }) =>
    fetchJson<{ status: string; feeds: string }>(`${API_BASE}/sync`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),
  getWatchlists: () => fetchJson<WatchlistItem[]>(`${API_BASE}/watchlists`),
  createWatchlist: (payload: WatchlistCreate) =>
    fetchJson<WatchlistItem>(`${API_BASE}/watchlists`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),
  deleteWatchlist: (id: number) =>
    fetchJson<{ deleted: boolean }>(`${API_BASE}/watchlists/${id}`, { method: 'DELETE' }),
  evaluateWatchlists: () =>
    fetchJson<{ new_alerts: number }>(`${API_BASE}/watchlists/evaluate`, { method: 'POST' }),
  getAlerts: (unacknowledgedOnly = false) =>
    fetchJson<WatchlistAlertItem[]>(
      `${API_BASE}/alerts?unacknowledged_only=${unacknowledgedOnly ? 'true' : 'false'}`
    ),
  ackAlert: (id: number) =>
    fetchJson<{ acknowledged: boolean }>(`${API_BASE}/alerts/${id}/ack`, { method: 'POST' }),
  getScans: () => fetchJson<ScanImportSummary[]>(`${API_BASE}/scans`),
  getScanDetail: (id: number) => fetchJson<ScanImportDetail>(`${API_BASE}/scans/${id}`),
  importScan: (payload: { name: string; format: 'auto' | 'csv' | 'json' | 'sarif'; content: string }) =>
    fetchJson<ScanImportDetail>(`${API_BASE}/scans/import`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),
}
