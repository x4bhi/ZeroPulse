import { useCallback, useEffect, useState } from 'react'
import type { FilterState, Severity, SortField } from '../types/cve'

const VALID_SORTS = new Set<SortField>([
  'published_desc',
  'published_asc',
  'modified_desc',
  'patched_desc',
  'remediation_status_asc',
  'cvss_desc',
  'epss_desc',
  'kev_date_desc',
])

export const DEFAULT_FILTERS: FilterState = {
  q: '',
  severities: [],
  kev: null,
  ransomware: false,
  hasPoc: null,
  hasNuclei: false,
  minCvss: null,
  minEpss: null,
  vendor: '',
  product: '',
  ecosystem: '',
  cwe: '',
  ssvc: '',
  country: '',
  remediationStatus: '',
  advisoryType: '',
  vendorCategory: '',
  dateField: 'published',
  dateFrom: '',
  dateTo: '',
  includeRejected: false,
  sort: 'published_desc',
  page: 1,
  pageSize: 25,
}

function parseFiltersFromUrl(): FilterState {
  const sp = new URLSearchParams(window.location.search)
  const sevParam = sp.get('severity')
  const severities = sevParam
    ? (sevParam
        .split(',')
        .map((s) => s.trim().toUpperCase())
        .filter(Boolean) as Severity[])
    : []

  const parseBoolNull = (k: string): boolean | null => {
    const v = sp.get(k)
    if (v === 'true') return true
    if (v === 'false') return false
    return null
  }
  const parseNumNull = (k: string): number | null => {
    const v = sp.get(k)
    if (v === null || v === '') return null
    const n = Number(v)
    return Number.isFinite(n) ? n : null
  }

  return {
    q: sp.get('q') ?? '',
    severities,
    kev: parseBoolNull('kev'),
    ransomware: sp.get('ransomware') === 'true',
    hasPoc: parseBoolNull('has_poc'),
    hasNuclei: sp.get('has_nuclei') === 'true',
    minCvss: parseNumNull('min_cvss'),
    minEpss: parseNumNull('min_epss'),
    vendor: sp.get('vendor') ?? '',
    product: sp.get('product') ?? '',
    ecosystem: sp.get('ecosystem') ?? '',
    cwe: sp.get('cwe') ?? '',
    ssvc: sp.get('ssvc') ?? '',
    country: sp.get('country') ?? '',
    remediationStatus: sp.get('remediation_status') ?? '',
    advisoryType: sp.get('advisory_type') ?? '',
    vendorCategory: sp.get('vendor_category') ?? '',
    dateField:
      sp.get('date_field') === 'modified'
        ? 'modified'
        : sp.get('date_field') === 'patched'
          ? 'patched'
          : 'published',
    dateFrom: sp.get('date_from') ?? '',
    dateTo: sp.get('date_to') ?? '',
    includeRejected: sp.get('include_rejected') === 'true',
    sort: VALID_SORTS.has(sp.get('sort') as SortField) ? (sp.get('sort') as SortField) : 'published_desc',
    page: Math.max(1, Number(sp.get('page') || 1) || 1),
    pageSize: Math.min(200, Math.max(10, Number(sp.get('page_size') || 25) || 25)),
  }
}

export function useUrlFilters() {
  const [filters, setFiltersState] = useState<FilterState>(parseFiltersFromUrl)

  useEffect(() => {
    const onPopState = () => setFiltersState(parseFiltersFromUrl())
    window.addEventListener('popstate', onPopState)
    return () => window.removeEventListener('popstate', onPopState)
  }, [])

  const updateFilters = useCallback(
    (updater: Partial<FilterState> | ((prev: FilterState) => FilterState), resetPage = true) => {
      setFiltersState((prev) => {
        const patch = typeof updater === 'function' ? updater(prev) : { ...prev, ...updater }
        const next: FilterState = {
          ...patch,
          page: resetPage && typeof updater !== 'function' && updater.page === undefined ? 1 : patch.page,
        }

        const params = new URLSearchParams()
        if (next.q.trim()) params.set('q', next.q.trim())
        if (next.severities.length) params.set('severity', next.severities.join(','))
        if (next.kev !== null) params.set('kev', String(next.kev))
        if (next.ransomware) params.set('ransomware', 'true')
        if (next.hasPoc !== null) params.set('has_poc', String(next.hasPoc))
        if (next.hasNuclei) params.set('has_nuclei', 'true')
        if (next.minCvss !== null) params.set('min_cvss', String(next.minCvss))
        if (next.minEpss !== null) params.set('min_epss', String(next.minEpss))
        if (next.vendor.trim()) params.set('vendor', next.vendor.trim())
        if (next.product.trim()) params.set('product', next.product.trim())
        if (next.ecosystem.trim()) params.set('ecosystem', next.ecosystem.trim())
        if (next.cwe.trim()) params.set('cwe', next.cwe.trim())
        if (next.ssvc.trim()) params.set('ssvc', next.ssvc.trim())
        if (next.country.trim()) params.set('country', next.country.trim())
        if (next.remediationStatus.trim()) params.set('remediation_status', next.remediationStatus.trim())
        if (next.advisoryType.trim()) params.set('advisory_type', next.advisoryType.trim())
        if (next.vendorCategory.trim()) params.set('vendor_category', next.vendorCategory.trim())
        if (next.dateField !== 'published') params.set('date_field', next.dateField)
        if (next.dateFrom) params.set('date_from', next.dateFrom)
        if (next.dateTo) params.set('date_to', next.dateTo)
        if (next.includeRejected) params.set('include_rejected', 'true')
        if (next.sort !== 'published_desc') params.set('sort', next.sort)
        if (next.page !== 1) params.set('page', String(next.page))
        if (next.pageSize !== 25) params.set('page_size', String(next.pageSize))

        const qs = params.toString()
        const target = qs ? `${window.location.pathname}?${qs}` : window.location.pathname
        window.history.replaceState(null, '', target)
        return next
      })
    },
    []
  )

  const resetFilters = useCallback(() => {
    window.history.replaceState(null, '', window.location.pathname)
    setFiltersState(DEFAULT_FILTERS)
  }, [])

  return { filters, updateFilters, resetFilters }
}
