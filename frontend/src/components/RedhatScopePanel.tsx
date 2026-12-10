import { useCallback, useEffect, useRef, useState } from 'react'
import {
  CalendarCheck2,
  CheckCircle2,
  ExternalLink,
  GitBranch,
  RefreshCw,
  RotateCcw,
  Search,
  ServerCog,
  ShieldAlert,
  ShieldCheck,
  X,
} from 'lucide-react'
import { api } from '../api/client'
import { Chip } from '@/components/boardui/base/badges/chip'
import { Button } from '@/components/boardui/base/buttons/button'
import { InputBase } from '@/components/boardui/base/input/input'
import { cx } from '@/utils/cx'
import type { RedhatScopeResponse } from '../types/cve'
import { extractCveIds, formatEpss, formatShortDate, safeExternalUrl, severityBadgeClass, summarizeCompleteSentences } from '../utils/format'
import { GlassSelect } from './GlassDropdown'
import { InfoTip } from './InfoTip'

interface RedhatScopePanelProps {
  onSelectCve: (cveId: string) => void
}

const STREAM_TABS = [
  { id: '10', label: 'RHEL 10' },
  { id: '9', label: 'RHEL 9' },
  { id: '8', label: 'RHEL 8' },
  { id: '7', label: 'RHEL 7' },
  { id: 'openshift', label: 'OpenShift' },
]

const SORT_OPTIONS = [
  { value: 'published_desc', label: 'Newest Published' },
  { value: 'patched_desc', label: 'Advisory Release Date' },
  { value: 'cvss_desc', label: 'Highest CVSS' },
  { value: 'epss_desc', label: 'Highest EPSS %' },
  { value: 'kev_date_desc', label: 'CISA KEV Latest' },
]

const ADVISORY_OPTIONS = [
  { value: '', label: 'All RH Advisories' },
  { value: 'RHSA', label: 'RHSA (Security)' },
  { value: 'RHBA', label: 'RHBA (Bug Fix)' },
  { value: 'RHEA', label: 'RHEA (Enhancement)' },
  { value: 'Red Hat Status', label: 'Package State Only' },
]

function statusStyle(fixState: string, isBackport: boolean): string {
  if (isBackport || fixState === 'Backported') {
    return 'border-rose-400/35 bg-rose-500/15 text-status-rose-ink'
  }
  if (fixState === 'Fixed') {
    return 'border-emerald-400/35 bg-emerald-500/15 text-status-emerald-ink'
  }
  if (fixState === 'Fixed in a Different Release') {
    return 'border-amber-400/35 bg-amber-500/15 text-status-amber-ink'
  }
  if (fixState === 'Not Affected') {
    return 'border-slate-500/35 bg-slate-500/15 text-text-secondary'
  }
  if (fixState === 'Affected') {
    return 'border-amber-400/40 bg-amber-500/15 text-status-amber-ink'
  }
  return 'border-sky-400/30 bg-sky-400/10 text-status-sky-ink'
}

export function RedhatScopePanel({ onSelectCve }: RedhatScopePanelProps) {
  const [selectedStreams, setSelectedStreams] = useState<string[]>([])
  const [fixState, setFixState] = useState('')
  const [advisoryType, setAdvisoryType] = useState('')
  const [confirmedOnly, setConfirmedOnly] = useState(false)
  const [q, setQ] = useState('')
  const [sort, setSort] = useState('published_desc')
  const [page, setPage] = useState(1)
  const [data, setData] = useState<RedhatScopeResponse | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [syncingCve, setSyncingCve] = useState<string | null>(null)
  const reqSeqRef = useRef(0)

  const detectedCves = extractCveIds(q)

  const loadScope = useCallback(async () => {
    const seq = ++reqSeqRef.current
    setLoading(true)
    setError('')
    try {
      const res = await api.getRedhatScope({
        rhelVersions: selectedStreams,
        fixState,
        advisoryType,
        confirmedOnly,
        q,
        sort,
        page,
        pageSize: 15,
      })
      if (seq !== reqSeqRef.current) return
      setData(res)
    } catch (err) {
      if (seq !== reqSeqRef.current) return
      setError(err instanceof Error ? err.message : 'Failed to load Red Hat scope data')
    } finally {
      if (seq === reqSeqRef.current) setLoading(false)
    }
  }, [selectedStreams, fixState, advisoryType, confirmedOnly, q, sort, page])

  useEffect(() => {
    const t = window.setTimeout(() => {
      void loadScope()
    }, 220)
    return () => window.clearTimeout(t)
  }, [loadScope])

  const toggleStream = (id: string) => {
    setPage(1)
    setSelectedStreams((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]))
  }

  const clearAll = () => {
    setSelectedStreams([])
    setFixState('')
    setAdvisoryType('')
    setConfirmedOnly(false)
    setQ('')
    setSort('published_desc')
    setPage(1)
  }

  const hasFilters =
    selectedStreams.length > 0 ||
    Boolean(fixState) ||
    Boolean(advisoryType) ||
    confirmedOnly ||
    Boolean(q.trim())

  const statusOptions = [
    { value: '', label: 'All RHEL Statuses' },
    ...(data?.status_counts ?? []).map((s) => ({
      value: s.name,
      label: s.name,
      count: s.count,
    })),
  ]

  const syncSingleFromRedhat = async (cveId: string) => {
    setError('')
    setSyncingCve(cveId)
    try {
      await api.syncRedhatCve(cveId)
      await loadScope()
    } catch (err) {
      setError(err instanceof Error ? err.message : `Failed to sync ${cveId} from Red Hat`)
    } finally {
      setSyncingCve(null)
    }
  }

  return (
    <div className="space-y-5">
      {/* Top Red Hat / RHEL Scope Header & Version Selector */}
      <section className="glass-card rounded-2xl p-6 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="flex items-start gap-3">
            <span className="inline-flex h-10 w-10 shrink-0 items-center justify-center rounded-lg border border-rose-400/35 bg-rose-500/12 text-status-rose-ink">
              <ServerCog aria-hidden="true" className="h-5 w-5" />
            </span>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="font-display text-xl font-semibold text-text-primary">
                  Red Hat / RHEL Vulnerability &amp; Errata Scope
                </h2>
                <InfoTip
                  label="Red Hat Official Source vs General CVE DB"
                  text="Red Hat Official records come directly from Red Hat Security Data API (RHSA/RHBA/RHEA errata, RHEL 7/8/9/10 fix states, backported RPM NEVRA builds, public date & statement). General CVE DB records come from NVD/CVE.org."
                />
              </div>
              <p className="mt-1 text-[13.5px] text-text-secondary">
                Inspect RHEL 10, RHEL 9, RHEL 8, RHEL 7, and OpenShift product applicability, RHSA/RHBA/RHEA release dates, and backported package builds without leaving the dashboard.
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 font-mono text-[13px]">
            <span className="inline-flex items-center gap-1.5 rounded-full border border-status-emerald-ink/25 bg-status-lime-background px-3 py-1 text-status-emerald-ink">
              <CheckCircle2 aria-hidden="true" className="h-3.5 w-3.5 shrink-0" />
              Red Hat Official: {data ? data.confirmed_count.toLocaleString() : '—'}
            </span>
            <span className="inline-flex items-center gap-1.5 rounded-full border border-border-button-default bg-background-tertiary-default px-3 py-1 text-text-secondary">
              <ShieldAlert aria-hidden="true" className="h-3.5 w-3.5 shrink-0 text-text-tertiary" />
              General DB Only: {data ? data.general_db_count.toLocaleString() : '—'}
            </span>
          </div>
        </div>

        {/* Search Input + Multi-CVE Lookup */}
        <div className="flex flex-wrap items-center gap-2.5">
          <div className="min-w-[260px] flex-1">
            <label htmlFor="redhat-scope-search" className="sr-only">
              Search Red Hat CVEs, packages, or advisories
            </label>
            <InputBase
              id="redhat-scope-search"
              size="small"
              type="text"
              value={q}
              onChange={(e) => {
                setPage(1)
                setQ(e.target.value)
              }}
              placeholder="Search CVE ID, RHSA, or package..."
              fieldClassName="border border-border-button-default bg-background-secondary-default"
              className="text-body-2-regular text-text-primary"
              leadingAddon={<Search aria-hidden="true" className="ms-0.5 size-4 shrink-0 text-text-tertiary" />}
              trailingAddon={
                (detectedCves.length > 0 || q) ? (
                  <div className="flex shrink-0 items-center gap-1.5">
                    {detectedCves.length > 0 && (
                      <Chip variant="caption" color="cyan" className="rounded-full px-2 py-0.5 font-mono">
                        {detectedCves.length === 1 ? 'Live RH Lookup' : `${detectedCves.length} CVEs`}
                      </Chip>
                    )}
                    {q && (
                      <button
                        type="button"
                        onClick={() => {
                          setPage(1)
                          setQ('')
                        }}
                        aria-label="Clear Red Hat search"
                        className="rounded-lg p-1 text-text-secondary hover:bg-background-tertiary-default hover:text-text-primary"
                      >
                        <X aria-hidden="true" className="size-3.5" />
                      </button>
                    )}
                  </div>
                ) : undefined
              }
            />
          </div>

          <button
            type="button"
            aria-pressed={confirmedOnly}
            onClick={() => {
              setPage(1)
              setConfirmedOnly((v) => !v)
            }}
            className={cx(
              'inline-flex h-8 items-center gap-1.5 whitespace-nowrap rounded-lg border px-3 text-body-2-medium transition-colors',
              confirmedOnly
                ? 'border-status-lime-text/50 bg-status-lime-background text-status-lime-text'
                : 'border-border-button-default bg-background-secondary-default text-text-secondary hover:border-border-button-hover hover:bg-background-tertiary-default hover:text-text-primary',
            )}
          >
            <ShieldCheck aria-hidden="true" className="size-3.5" />
            Red Hat Confirmed Only
          </button>

          <GlassSelect
            value={fixState}
            options={statusOptions}
            onChange={(v) => {
              setPage(1)
              setFixState(v)
            }}
            placeholder="All RHEL Statuses"
            ariaLabel="Filter Red Hat scope by status"
            menuClassName="min-w-[205px]"
          />

          <GlassSelect
            value={advisoryType}
            options={ADVISORY_OPTIONS}
            onChange={(v) => {
              setPage(1)
              setAdvisoryType(v)
            }}
            placeholder="All RH Advisories"
            ariaLabel="Filter Red Hat scope by advisory type"
            menuClassName="min-w-[180px]"
          />

          <GlassSelect
            value={sort}
            options={SORT_OPTIONS}
            onChange={(v) => {
              setPage(1)
              setSort(v)
            }}
            prefix="Sort:"
            ariaLabel="Sort Red Hat CVEs"
            menuClassName="min-w-[185px]"
          />

          <Button
            variant={hasFilters ? 'ghost' : 'secondary'}
            size="small"
            onClick={clearAll}
            disabled={!hasFilters}
            aria-label="Clear Red Hat scope filters"
            className={cx(
              'h-8 rounded-lg px-3',
              hasFilters &&
                'border border-accent-solid/45 bg-accent-solid/15 text-accent-ink hover:bg-accent-solid/25 hover:text-text-primary',
            )}
          >
            <span className="inline-flex items-center gap-1.5">
              <RotateCcw aria-hidden="true" className="size-3.5" />
              Clear All Filters
            </span>
          </Button>
        </div>

        {/* Dedicated RHEL Major Version Filter Pills */}
        <div
          role="group"
          aria-label="Filter by RHEL major version"
          className="flex flex-wrap items-center gap-2 border-t border-border-button-default/75 pt-3.5"
        >
          <span className="mr-1 text-[11px] font-semibold uppercase tracking-[0.08em] text-text-tertiary">
            RHEL Stream
          </span>
          <button
            type="button"
            aria-pressed={selectedStreams.length === 0}
            onClick={() => {
              setPage(1)
              setSelectedStreams([])
            }}
            className={`inline-flex h-8 items-center rounded-lg border px-3.5 text-[13px] font-medium transition-colors ${
              selectedStreams.length === 0
                ? 'border-rose-500/50 bg-status-rose-background text-status-rose-ink'
                : 'border-border-button-default bg-background-secondary-default text-text-secondary hover:border-border-button-hover hover:bg-background-tertiary-default hover:text-text-primary'
            }`}
          >
            All Red Hat
          </button>
          {STREAM_TABS.map((tab) => {
            const active = selectedStreams.includes(tab.id)
            const countObj = data?.stream_counts.find((c) => c.name === tab.label)
            return (
              <button
                key={tab.id}
                type="button"
                aria-pressed={active}
                onClick={() => toggleStream(tab.id)}
                className={`inline-flex h-8 items-center gap-2 rounded-lg border px-3.5 text-[13px] font-medium transition-colors ${
                  active
                    ? 'border-rose-500/50 bg-status-rose-background text-status-rose-ink'
                    : 'border-border-button-default bg-background-secondary-default text-text-secondary hover:border-border-button-hover hover:bg-background-tertiary-default hover:text-text-primary'
                }`}
              >
                <span>{tab.label}</span>
                {countObj !== undefined && (
                  <span className="rounded-full bg-background-tertiary-default px-1.5 py-0.5 font-mono text-[11px] text-text-secondary tabular-nums">
                    {countObj.count.toLocaleString()}
                  </span>
                )}
              </button>
            )
          })}
        </div>
      </section>

      {error && (
        <div className="rounded-xl border border-rose-500/35 bg-rose-500/10 px-4 py-3 text-[13px] text-status-rose-ink">
          {error}
        </div>
      )}

      {/* Results List */}
      {loading && !data ? (
        <div className="glass-card rounded-2xl px-6 py-12 text-center text-[15px] text-text-tertiary">
          Querying Red Hat / RHEL scope &amp; synchronizing official advisories...
        </div>
      ) : (data?.items ?? []).length === 0 ? (
        <div className="glass-card rounded-2xl px-6 py-12 text-center space-y-2">
          <p className="text-sm font-medium text-text-primary">No Red Hat CVEs match the selected RHEL filter.</p>
          <p className="text-[13px] text-text-tertiary">
            Enter a specific CVE ID (such as CVE-2021-44228) above to fetch live official Red Hat advisory records, or reset your stream filter.
          </p>
        </div>
      ) : (
        <div className="space-y-4">
          {data?.items.map((item) => (
            <article
              key={item.cve_id}
              className="glass-card rounded-2xl p-6 space-y-4 hover:border-border-button-hover"
            >
              {/* Top CVE Identity + Authority Distinction */}
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="min-w-0 flex-1 space-y-1.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      onClick={() => onSelectCve(item.cve_id)}
                      className="rounded-md border border-border-button-default bg-background-tertiary-default px-2.5 py-0.5 font-mono text-base font-bold text-accent-ink hover:border-accent-solid/50 hover:text-accent-solid"
                    >
                      {item.cve_id}
                    </button>
                    {item.is_redhat_confirmed ? (
                      <span className="inline-flex items-center gap-1 rounded-full border border-status-emerald-ink/25 bg-status-lime-background px-2.5 py-0.5 font-mono text-xs font-semibold text-status-emerald-ink">
                        <CheckCircle2 aria-hidden="true" className="h-3 w-3 shrink-0" />
                        Red Hat Official Verified
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 rounded-full border border-status-amber-ink/25 bg-status-orange-background px-2.5 py-0.5 font-mono text-xs font-medium text-status-amber-ink">
                        General CVE DB Derived (Unverified on RH API)
                      </span>
                    )}
                    {item.rh_threat_severity && (
                      <span className="rounded-full border border-rose-400/35 bg-rose-500/12 px-2.5 py-0.5 font-mono text-xs font-semibold text-status-rose-ink">
                        RH Severity: {item.rh_threat_severity}
                      </span>
                    )}
                    <span
                      className={`rounded-full border px-2.5 py-0.5 font-mono text-xs font-semibold ${severityBadgeClass(
                        item.severity
                      )}`}
                    >
                      DB: {item.cvss_score !== null ? item.cvss_score.toFixed(1) : '—'} · {item.severity}
                    </span>
                    {item.is_kev && (
                      <span className="rounded-full border border-status-amber-ink/25 bg-status-orange-background px-2.5 py-0.5 font-mono text-xs font-semibold text-status-amber-ink">
                        CISA KEV
                      </span>
                    )}
                  </div>
                  <p className="text-[13.5px] leading-relaxed text-text-prose">
                    {summarizeCompleteSentences(item.title || item.description, 240, 290)}
                  </p>
                </div>

                <div className="flex shrink-0 items-center gap-2">
                  <button
                    type="button"
                    disabled={syncingCve === item.cve_id}
                    onClick={() => syncSingleFromRedhat(item.cve_id)}
                    className="btn-glass inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-[13px] font-medium disabled:opacity-50"
                    title="Fetch latest RHEL 7/8/9/10 errata directly from access.redhat.com"
                  >
                    <RefreshCw
                      aria-hidden="true"
                      className={`h-3.5 w-3.5 ${syncingCve === item.cve_id ? 'animate-spin text-status-rose-ink' : ''}`}
                    />
                    {item.is_redhat_confirmed ? 'Re-sync RH' : 'Fetch RH Official'}
                  </button>
                  <button
                    type="button"
                    onClick={() => onSelectCve(item.cve_id)}
                    className="btn-primary rounded-lg px-3.5 py-1.5 text-[13px]"
                  >
                    Full Audit Drawer
                  </button>
                </div>
              </div>

              {/* Explicit Side-by-Side Comparison: Red Hat Official vs General CVE Database */}
              <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                <div className="rounded-xl border border-status-emerald-ink/40 bg-background-secondary-default p-4 text-[13px] space-y-1.5">
                  <div className="flex items-center justify-between font-mono text-xs uppercase tracking-wider text-status-emerald-ink">
                    <span>Red Hat Official Source (access.redhat.com)</span>
                    {item.rh_cvss3_status && (
                      <span className="rounded-full bg-status-lime-background px-2 py-0.5 text-[11px] text-status-emerald-ink">
                        CVSS {item.rh_cvss3_status}
                      </span>
                    )}
                  </div>
                  {item.is_redhat_confirmed ? (
                    <>
                      <div className="flex flex-wrap gap-x-4 gap-y-1 font-mono text-xs text-text-primary">
                        <span>RH Public Date: {formatShortDate(item.rh_public_date)}</span>
                        <span>
                          RH CVSS v3: {item.rh_cvss3_score !== null ? item.rh_cvss3_score.toFixed(1) : '—'}
                        </span>
                        {item.rh_bugzilla_id && (
                          <a
                            href={`https://bugzilla.redhat.com/show_bug.cgi?id=${item.rh_bugzilla_id}`}
                            target="_blank"
                            rel="noreferrer"
                            className="inline-flex items-center gap-1 text-accent-ink hover:text-accent-solid hover:underline"
                          >
                            BZ#{item.rh_bugzilla_id} <ExternalLink className="h-3 w-3" />
                          </a>
                        )}
                      </div>
                      {item.rh_statement && (
                        <p className="text-xs leading-relaxed text-text-prose">
                          <strong className="text-text-primary">Statement:</strong>{' '}
                          {summarizeCompleteSentences(item.rh_statement, 175, 245)}
                        </p>
                      )}
                      {item.rh_mitigation && (
                        <p className="text-xs leading-relaxed text-text-prose">
                          <strong className="text-text-primary">Mitigation:</strong>{' '}
                          {summarizeCompleteSentences(item.rh_mitigation, 175, 245)}
                        </p>
                      )}
                    </>
                  ) : (
                    <p className="text-xs leading-relaxed text-text-prose">
                      Not yet synced from official Red Hat Security Data API. Click &ldquo;Fetch RH Official&rdquo; to pull Red Hat CVSS, RHEL product states, and errata release dates.
                    </p>
                  )}
                </div>

                <div className="rounded-xl border border-border-button-default bg-background-secondary-default p-4 text-[13px] space-y-1.5">
                  <div className="font-mono text-xs uppercase tracking-wider text-text-secondary">
                    General CVE Database (NVD / CVE.org / EPSS)
                  </div>
                  <div className="flex flex-wrap gap-x-4 gap-y-1 font-mono text-[11px] text-text-prose">
                    <span>NVD Published: {formatShortDate(item.published_at)}</span>
                    <span>Record Modified: {formatShortDate(item.modified_at)}</span>
                    <span>Earliest Advisory Fix: {item.patched_at ? formatShortDate(item.patched_at) : 'Pending'}</span>
                  </div>
                  <div className="flex flex-wrap gap-x-4 gap-y-1 font-mono text-xs text-text-prose">
                    <span>
                      General CVSS ({item.cvss_version || '—'}):{' '}
                      {item.cvss_score !== null ? `${item.cvss_score.toFixed(1)} (${item.severity})` : '—'}
                    </span>
                    <span>EPSS 30d: {formatEpss(item.epss_score)}</span>
                    <span>Overall Status: {item.remediation_status || 'Unpatched'}</span>
                  </div>
                </div>
              </div>

              {/* Per-RHEL Version / Red Hat Product Table */}
              {item.entries.length > 0 && (
                <div className="glass-scroll overflow-x-auto rounded-xl border border-border-button-default bg-background-secondary-default">
                  <table className="w-full text-left text-[13px]">
                    <thead className="border-b border-border-button-default bg-background-secondary-default text-[11.5px] uppercase tracking-[0.05em] text-text-tertiary">
                      <tr>
                        <th className="px-3.5 py-2.5">RHEL Stream / Product</th>
                        <th className="px-3.5 py-2.5">Status</th>
                        <th className="px-3.5 py-2.5">Advisory (RHSA/RHBA/RHEA)</th>
                        <th className="px-3.5 py-2.5">Release Date</th>
                        <th className="px-3.5 py-2.5">Package &amp; Fixed Build (Backport EVR)</th>
                        <th className="px-3.5 py-2.5">Authority</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-border-table/75">
                      {item.entries.map((ent, idx) => (
                        <tr key={`${ent.product_or_component}-${ent.advisory_id}-${ent.fixed_version}-${idx}`} className="hover:bg-background-tertiary-default/85">
                          <td className="px-3.5 py-2.5 align-top">
                            <span className="mr-1.5 inline-block rounded-full border border-rose-400/25 bg-rose-500/12 px-2 py-0.5 font-mono text-[11px] font-semibold text-status-rose-ink">
                              {ent.rhel_stream}
                            </span>
                            <span className="text-text-primary">{ent.product_or_component}</span>
                          </td>
                          <td className="whitespace-nowrap px-3.5 py-2.5 align-top">
                            <span
                              className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 font-mono text-[11px] ${statusStyle(
                                ent.fix_state,
                                ent.is_backport
                              )}`}
                            >
                              {ent.is_backport && <GitBranch aria-hidden="true" className="h-2.5 w-2.5" />}
                              {ent.fix_state}
                            </span>
                          </td>
                          <td className="whitespace-nowrap px-3.5 py-2.5 align-top font-mono">
                            {safeExternalUrl(ent.advisory_url) ? (
                              <a
                                href={safeExternalUrl(ent.advisory_url)!}
                                target="_blank"
                                rel="noreferrer"
                                className="inline-flex items-center gap-1 text-accent-ink hover:text-accent-solid hover:underline"
                              >
                                {ent.advisory_id || ent.advisory_type}
                                <ExternalLink aria-hidden="true" className="h-3 w-3 shrink-0" />
                              </a>
                            ) : (
                              <span className="text-text-secondary">{ent.advisory_id || ent.advisory_type}</span>
                            )}
                          </td>
                          <td className="whitespace-nowrap px-3.5 py-2.5 align-top font-mono text-status-emerald-ink">
                            {ent.release_date ? (
                              <span className="inline-flex items-center gap-1">
                                <CalendarCheck2 aria-hidden="true" className="h-3 w-3" />
                                {formatShortDate(ent.release_date)}
                              </span>
                            ) : (
                              <span className="text-text-tertiary">—</span>
                            )}
                          </td>
                          <td className="max-w-sm px-3.5 py-2.5 align-top font-mono">
                            {ent.fixed_version ? (
                              <div className="break-all text-xs text-status-amber-ink">{ent.fixed_version}</div>
                            ) : ent.package_name ? (
                              <div className="break-all text-xs text-text-secondary">{ent.package_name}</div>
                            ) : (
                              <span className="text-text-tertiary">—</span>
                            )}
                          </td>
                          <td className="whitespace-nowrap px-3.5 py-2.5 align-top font-mono text-[11px]">
                            <span
                              className={
                                ent.data_authority === 'Red Hat Official'
                                  ? 'text-status-emerald-ink'
                                  : 'text-text-secondary'
                              }
                            >
                              {ent.data_authority}
                            </span>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </article>
          ))}

          {/* Pagination */}
          {data && data.total_pages > 1 && (
            <div className="glass-card flex items-center justify-between rounded-2xl px-5 py-3.5 text-[13px] text-text-secondary">
              <span className="font-mono">
                Showing page {data.page} of {data.total_pages} ({data.total.toLocaleString()} Red Hat CVEs)
              </span>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  disabled={page <= 1}
                  onClick={() => setPage((p) => Math.max(1, p - 1))}
                  className="btn-glass inline-flex h-8 items-center rounded-lg px-3.5 text-xs disabled:opacity-40"
                >
                  Previous
                </button>
                <button
                  type="button"
                  disabled={page >= data.total_pages}
                  onClick={() => setPage((p) => p + 1)}
                  className="btn-glass inline-flex h-8 items-center rounded-lg px-3.5 text-xs disabled:opacity-40"
                >
                  Next
                </button>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  )
}
