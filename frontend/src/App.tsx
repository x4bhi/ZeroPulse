/**
 * ZeroPulse CVE Intelligence — Application Shell
 * Author: @x4bhi (https://github.com/x4bhi)
 * Copyright (c) 2026 x4bhi. Retain original attribution when redistributing.
 */
import { useCallback, useEffect, useRef, useState } from 'react'
import { X } from 'lucide-react'
import { api } from './api/client'
import { AnalyticsRow } from './components/AnalyticsRow'
import { CommandPalette } from './components/CommandPalette'
import { CveDetailDrawer } from './components/CveDetailDrawer'
import { CveTable } from './components/CveTable'
import { FilterBar } from './components/FilterBar'
import { Footer } from './components/Footer'
import { GlossaryModal } from './components/GlossaryModal'
import { Header, type ActiveTab } from './components/Header'
import { HeroSearch } from './components/HeroSearch'
import { KpiStrip } from './components/KpiStrip'
import { RedhatScopePanel } from './components/RedhatScopePanel'
import { RemediationHub } from './components/RemediationHub'
import { ScannerPanel } from './components/ScannerPanel'
import { SyncModal } from './components/SyncModal'
import { WatchlistPanel } from './components/WatchlistPanel'
import { DEFAULT_FILTERS, useUrlFilters } from './hooks/useUrlFilters'
import { extractCveIds } from './utils/format'
import type {
  AnalyticsResponse,
  CveDetail,
  CveListResponse,
  FacetsResponse,
  ScanImportSummary,
  SyncStatusResponse,
  WatchlistAlertItem,
  WatchlistItem,
} from './types/cve'

export function App() {
  const { filters, updateFilters, resetFilters } = useUrlFilters()
  const [activeTab, setActiveTab] = useState<ActiveTab>('cves')

  const [cveList, setCveList] = useState<CveListResponse | null>(null)
  const [analytics, setAnalytics] = useState<AnalyticsResponse | null>(null)
  const [facets, setFacets] = useState<FacetsResponse | null>(null)
  const [syncStatus, setSyncStatus] = useState<SyncStatusResponse | null>(null)
  const [watchlists, setWatchlists] = useState<WatchlistItem[]>([])
  const [alerts, setAlerts] = useState<WatchlistAlertItem[]>([])
  const [scans, setScans] = useState<ScanImportSummary[]>([])

  const [loadingList, setLoadingList] = useState(false)
  const [apiError, setApiError] = useState('')

  const [selectedCveId, setSelectedCveId] = useState<string | null>(null)
  const [cveDetail, setCveDetail] = useState<CveDetail | null>(null)
  const [loadingDetail, setLoadingDetail] = useState(false)

  const [syncModalOpen, setSyncModalOpen] = useState(false)
  const [cmdOpen, setCmdOpen] = useState(false)
  const [glossaryOpen, setGlossaryOpen] = useState(false)
  const [watchingSync, setWatchingSync] = useState(false)
  const [syncCompletedState, setSyncCompletedState] = useState<'none' | 'success' | 'error'>('none')
  const wasSyncRunningRef = useRef(false)
  const syncBaselineRunIdRef = useRef(0)
  const syncTriggeredAtRef = useRef(0)
  const completionTimerRef = useRef<number | null>(null)

  const refreshUserAux = useCallback(async () => {
    try {
      const [wl, al, sc] = await Promise.all([
        api.getWatchlists(),
        api.getAlerts(false),
        api.getScans(),
      ])
      setWatchlists(wl)
      setAlerts(al)
      setScans(sc)
    } catch {
      // surfaced via active action or banner if backend unreachable
    }
  }, [])

  const loadAuxData = useCallback(async () => {
    try {
      const [fac, st, wl, al, sc] = await Promise.all([
        api.getFacets(),
        api.getSyncStatus(),
        api.getWatchlists(),
        api.getAlerts(false),
        api.getScans(),
      ])
      setFacets(fac)
      setSyncStatus(st)
      setWatchlists(wl)
      setAlerts(al)
      setScans(sc)
    } catch {
      // surfaced via primary data request if backend down
    }
  }, [])

  const reqSeqRef = useRef(0)
  const detailReqSeqRef = useRef(0)

  const loadCveDashboard = useCallback(async () => {
    const seq = ++reqSeqRef.current
    setLoadingList(true)
    setApiError('')
    try {
      const isExactCveQuery = extractCveIds(filters.q).length > 0
      let listRes: CveListResponse
      let analyticsRes: AnalyticsResponse
      if (isExactCveQuery) {
        // Sequential for exact/multi-CVE searches so on-demand upstream hydration completes before KPI counts run
        listRes = await api.getCves(filters)
        analyticsRes = await api.getAnalytics(filters)
      } else {
        ;[listRes, analyticsRes] = await Promise.all([
          api.getCves(filters),
          api.getAnalytics(filters),
        ])
      }
      if (seq !== reqSeqRef.current) return
      setCveList(listRes)
      setAnalytics(analyticsRes)
    } catch (err) {
      if (seq !== reqSeqRef.current) return
      const msg = err instanceof Error ? err.message : 'Failed to reach API'
      setApiError(
        msg === 'Failed to fetch'
          ? 'Unable to reach backend API — verify FastAPI service is running'
          : msg
      )
    } finally {
      if (seq === reqSeqRef.current) setLoadingList(false)
    }
  }, [filters])

  useEffect(() => {
    const timer = setTimeout(() => {
      void loadCveDashboard()
    }, 120)
    return () => clearTimeout(timer)
  }, [loadCveDashboard])

  useEffect(() => {
    void loadAuxData()
  }, [loadAuxData])

  // Poll sync status while a feed sync is actively running or right after trigger
  useEffect(() => {
    if (syncStatus?.is_running) {
      wasSyncRunningRef.current = true
    }
  }, [syncStatus?.is_running])

  useEffect(() => {
    if (!syncStatus?.is_running && !watchingSync) return
    const interval = setInterval(async () => {
      try {
        const st = await api.getSyncStatus()
        setSyncStatus(st)
        if (st.is_running) {
          wasSyncRunningRef.current = true
          return
        }
        const latestRunId = st.recent_runs[0]?.id ?? 0
        const completedFast = watchingSync && latestRunId > syncBaselineRunIdRef.current
        if (wasSyncRunningRef.current || completedFast) {
          wasSyncRunningRef.current = false
          setWatchingSync(false)
          const batchRuns = st.recent_runs.filter((r) => r.id > syncBaselineRunIdRef.current)
          const hasError =
            batchRuns.length > 0
              ? batchRuns.some((r) => r.status === 'error')
              : st.recent_runs[0]?.status === 'error'
          setSyncCompletedState(hasError ? 'error' : 'success')
          if (completionTimerRef.current) window.clearTimeout(completionTimerRef.current)
          completionTimerRef.current = window.setTimeout(() => {
            setSyncCompletedState('none')
          }, 20000)
          void loadCveDashboard()
          void loadAuxData()
        } else if (watchingSync && Date.now() - syncTriggeredAtRef.current > 8000) {
          setWatchingSync(false)
        }
      } catch {
        // ignore transient poll error
      }
    }, 1800)
    return () => clearInterval(interval)
  }, [syncStatus?.is_running, watchingSync, loadCveDashboard, loadAuxData])

  useEffect(() => {
    return () => {
      if (completionTimerRef.current) window.clearTimeout(completionTimerRef.current)
    }
  }, [])

  // Global Ctrl+K / Cmd+K shortcut
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault()
        setCmdOpen((v) => !v)
      } else if (e.key === 'Escape') {
        setCmdOpen(false)
        setSelectedCveId(null)
        setCveDetail(null)
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [])

  const openCveDetail = useCallback(async (cveId: string) => {
    const seq = ++detailReqSeqRef.current
    setSelectedCveId(cveId)
    setCveDetail(null)
    setLoadingDetail(true)
    setApiError('')
    try {
      const detail = await api.getCveDetail(cveId)
      if (seq !== detailReqSeqRef.current) return
      setCveDetail(detail)
    } catch (err) {
      if (seq !== detailReqSeqRef.current) return
      setApiError(err instanceof Error ? err.message : `Failed to load ${cveId}`)
      setSelectedCveId(null)
    } finally {
      if (seq === detailReqSeqRef.current) setLoadingDetail(false)
    }
  }, [])

  const unackCount = alerts.filter((a) => !a.acknowledged).length
  const heroSearchInputRef = useRef<HTMLInputElement | null>(null)

  const handleLogoClick = useCallback(() => {
    setActiveTab('cves')
    setSelectedCveId(null)
    setCveDetail(null)
    setCmdOpen(false)
    window.scrollTo({ top: 0, behavior: 'smooth' })
    window.setTimeout(() => {
      heroSearchInputRef.current?.focus({ preventScroll: true })
    }, 60)
  }, [])

  return (
      <div className="relative flex min-h-screen flex-col bg-background-full text-text-primary transition-colors">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-4 focus:z-50 focus:rounded-lg focus:bg-accent-solid focus:px-4 focus:py-2 focus:text-xs focus:font-semibold focus:text-text-white"
      >
        Skip to main content
      </a>

      <Header
        activeTab={activeTab}
        onTabChange={setActiveTab}
        onLogoClick={handleLogoClick}
        syncStatus={syncStatus}
        syncCompletedState={syncCompletedState}
        unackAlerts={unackCount}
        onOpenSyncModal={() => setSyncModalOpen(true)}
        onOpenCommandPalette={() => setCmdOpen(true)}
        onOpenGlossary={() => setGlossaryOpen(true)}
      />

      <main
        id="main-content"
        tabIndex={-1}
        className="mx-auto w-full max-w-[1560px] flex-1 space-y-6 px-4 py-6 outline-none sm:px-6"
      >
        {apiError && (
          <div
            role="alert"
            className="flex items-center justify-between gap-3 rounded-xl border border-border-error-default/40 bg-background-tertiary-error px-4 py-3 text-[13px] text-text-error-primary"
          >
            <span>{apiError}</span>
            <button
              type="button"
              onClick={() => setApiError('')}
              aria-label="Dismiss error notification"
              className="shrink-0 rounded-md p-1 text-text-error-primary/80 transition hover:bg-background-quaternary-error hover:text-text-error-primary"
            >
              <X aria-hidden="true" className="h-4 w-4" />
            </button>
          </div>
        )}

        {activeTab === 'cves' && (
          <>
            <HeroSearch
              filters={filters}
              totalCount={analytics?.kpi?.total_cves ?? null}
              kpi={analytics?.kpi ?? null}
              loading={loadingList}
              onChange={(patch) => updateFilters(patch)}
              onReset={resetFilters}
              onOpenCommandPalette={() => setCmdOpen(true)}
              searchInputRef={heroSearchInputRef}
            />

            <KpiStrip
              kpi={analytics?.kpi ?? null}
              loading={loadingList}
              onQuickFilter={(kind) => {
                if (kind === 'all') resetFilters()
                else if (kind === 'critical')
                  updateFilters({ ...DEFAULT_FILTERS, severities: ['CRITICAL', 'HIGH'] })
                else if (kind === 'kev') updateFilters({ ...DEFAULT_FILTERS, kev: true })
                else if (kind === 'high_epss')
                  updateFilters({ ...DEFAULT_FILTERS, minEpss: 0.5, sort: 'epss_desc' })
                else if (kind === 'poc') updateFilters({ ...DEFAULT_FILTERS, hasPoc: true })
              }}
            />

            <AnalyticsRow
              analytics={analytics}
              onSelectCve={openCveDetail}
              onFilterVendor={(vendor) => updateFilters({ vendor })}
              onFilterCwe={(cwe) => updateFilters({ cwe })}
            />

            <FilterBar
              filters={filters}
              facets={facets}
              onChange={(patch) => updateFilters(patch)}
              onReset={resetFilters}
            />

            <CveTable
              data={cveList}
              loading={loadingList}
              selectedCveId={selectedCveId}
              onSelectCve={openCveDetail}
              onPageChange={(page) => updateFilters({ page }, false)}
              onPageSizeChange={(pageSize) => updateFilters({ pageSize, page: 1 }, false)}
              onOpenSync={() => setSyncModalOpen(true)}
            />
          </>
        )}

        {activeTab === 'redhat' && <RedhatScopePanel onSelectCve={openCveDetail} />}

        {activeTab === 'remediation' && (
          <RemediationHub
            onSelectCve={openCveDetail}
            onExploreVendor={(vendor) => {
              updateFilters({ ...DEFAULT_FILTERS, vendor })
              setActiveTab('cves')
            }}
            onExploreVendorCategory={(vendorCategory) => {
              updateFilters({ ...DEFAULT_FILTERS, vendorCategory })
              setActiveTab('cves')
            }}
            onExploreAdvisoryType={(advisoryType) => {
              updateFilters({ ...DEFAULT_FILTERS, advisoryType })
              setActiveTab('cves')
            }}
            onExploreStatus={(remediationStatus) => {
              updateFilters({ ...DEFAULT_FILTERS, remediationStatus })
              setActiveTab('cves')
            }}
          />
        )}

        {activeTab === 'watchlists' && (
          <WatchlistPanel
            watchlists={watchlists}
            alerts={alerts}
            onRefresh={refreshUserAux}
            onSelectCve={openCveDetail}
          />
        )}

        {activeTab === 'scanner' && (
          <ScannerPanel
            scans={scans}
            onRefresh={refreshUserAux}
            onSelectCve={openCveDetail}
          />
        )}
      </main>

      <Footer onLogoClick={handleLogoClick} onTabChange={setActiveTab} />

      <CveDetailDrawer
        detail={cveDetail}
        loading={loadingDetail}
        onClose={() => {
          setSelectedCveId(null)
          setCveDetail(null)
        }}
        onWatchAdded={() => void refreshUserAux()}
        onDetailUpdated={(updated) => {
          setCveDetail(updated)
          void loadCveDashboard()
        }}
      />

      <GlossaryModal open={glossaryOpen} onClose={() => setGlossaryOpen(false)} />

      <SyncModal
        open={syncModalOpen}
        status={syncStatus}
        syncCompletedState={syncCompletedState}
        onClose={() => setSyncModalOpen(false)}
        onTriggered={() => {
          if (completionTimerRef.current) {
            window.clearTimeout(completionTimerRef.current)
            completionTimerRef.current = null
          }
          setSyncCompletedState('none')
          syncBaselineRunIdRef.current = syncStatus?.recent_runs[0]?.id ?? 0
          syncTriggeredAtRef.current = Date.now()
          wasSyncRunningRef.current = false
          setWatchingSync(true)
          void api.getSyncStatus().then((st) => {
            setSyncStatus(st)
            if (st.is_running) wasSyncRunningRef.current = true
          })
        }}
      />

      <CommandPalette
        open={cmdOpen}
        onClose={() => setCmdOpen(false)}
        onOpenGlossary={() => setGlossaryOpen(true)}
        onSearchQuery={(q) => {
          setActiveTab('cves')
          updateFilters({ q })
        }}
        onOpenCve={openCveDetail}
        onApplyPreset={(preset) => {
          setActiveTab('cves')
          if (preset === 'kev') updateFilters({ ...DEFAULT_FILTERS, kev: true })
          else if (preset === 'ransomware')
            updateFilters({ ...DEFAULT_FILTERS, ransomware: true })
          else if (preset === 'epss50')
            updateFilters({ ...DEFAULT_FILTERS, minEpss: 0.5, sort: 'epss_desc' })
          else if (preset === 'poc') updateFilters({ ...DEFAULT_FILTERS, hasPoc: true })
        }}
      />
    </div>
  )
}

export default App
