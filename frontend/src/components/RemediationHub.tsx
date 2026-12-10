import { useCallback, useEffect, useRef, useState } from 'react'
import {
  AlertTriangle,
  ArrowRight,
  Building2,
  CalendarCheck2,
  CheckCircle2,
  Clock,
  Cpu,
  ExternalLink,
  GitBranch,
  HardDrive,
  Layers,
  MinusCircle,
  Search,
  Server,
  ShieldCheck,
  X,
} from 'lucide-react'
import { api } from '../api/client'
import { Chip } from '@/components/boardui/base/badges/chip'
import { InputBase } from '@/components/boardui/base/input/input'
import type { RemediationOverviewResponse } from '../types/cve'
import { extractCveIds, formatShortDate, safeExternalUrl, severityBadgeClass, summarizeCompleteSentences } from '../utils/format'
import { GlassSelect } from './GlassDropdown'
import { InfoTip } from './InfoTip'

interface RemediationHubProps {
  onSelectCve: (cveId: string) => void
  onExploreVendor: (vendor: string) => void
  onExploreVendorCategory: (category: string) => void
  onExploreAdvisoryType: (advisoryType: string) => void
  onExploreStatus: (status: string) => void
}

const CATEGORY_META: Record<
  string,
  { label: string; subtitle: string; icon: typeof ShieldCheck; accent: string }
> = {
  'Red Hat': {
    label: 'Red Hat (RHSA / RHBA / RHEA)',
    subtitle: 'RHEL 8/9/10, OpenShift errata, RPM/container release builds & backported fixes',
    icon: ShieldCheck,
    accent: 'border-rose-400/25 text-status-rose-ink bg-rose-500/10',
  },
  OS: {
    label: 'Operating Systems',
    subtitle: 'Debian DSA/DLA, Ubuntu USN, Microsoft MSRC, SUSE, Rocky, Alma, Alpine, Fedora',
    icon: Server,
    accent: 'border-cyan-400/25 text-accent-ink bg-cyan-500/10',
  },
  HPE: {
    label: 'HPE Infrastructure',
    subtitle: 'ProLiant servers, iLO management, BIOS/UEFI, storage firmware & drivers',
    icon: HardDrive,
    accent: 'border-emerald-400/25 text-status-emerald-ink bg-emerald-500/10',
  },
  Dell: {
    label: 'Dell Technologies',
    subtitle: 'PowerEdge, iDRAC, RecoverPoint, BIOS, hardware firmware & driver DSAs',
    icon: Cpu,
    accent: 'border-sky-400/25 text-status-sky-ink bg-sky-500/10',
  },
  Other: {
    label: 'All Other Software & Hardware Vendors',
    subtitle: 'Oracle, Cisco, Linux Kernel, Adobe, Google, Apache, VMware, NVIDIA, Fortinet & more',
    icon: Layers,
    accent: 'border-violet-400/25 text-violet-800 dark:text-violet-300 bg-violet-500/10',
  },
}

const STATUS_META: Record<
  string,
  { oneLine: string; practical: string; icon: typeof CheckCircle2; tone: string }
> = {
  Fixed: {
    oneLine: 'A patched software, firmware, BIOS, or driver release removes the flaw.',
    practical: 'Upgrade to the cited fixed version to close audit findings.',
    icon: CheckCircle2,
    tone: 'border-emerald-400/30 bg-emerald-500/10 text-status-emerald-ink',
  },
  Backported: {
    oneLine: 'Patched inside the existing major version by increasing the OS build/release number.',
    practical: 'Cite the full package EVR/NEVRA build & RHSA/DSA/USN as audit evidence.',
    icon: GitBranch,
    tone: 'border-rose-400/30 bg-rose-500/10 text-status-rose-ink',
  },
  'Fixed in a Different Release': {
    oneLine: 'Fixed on another vendor stream/version while this release branch remains deferred or legacy.',
    practical: 'Upgrade to the patched release stream or document compensating controls.',
    icon: Layers,
    tone: 'border-amber-400/30 bg-amber-500/10 text-status-amber-ink',
  },
  Affected: {
    oneLine: 'Confirmed vulnerable component or version with no vendor fix version published yet.',
    practical: 'Apply vendor mitigations, restrict exposure, and monitor for patch release.',
    icon: AlertTriangle,
    tone: 'border-amber-400/35 bg-amber-500/12 text-status-amber-ink',
  },
  'Not Affected': {
    oneLine: 'Vendor verified this specific product or version is unaffected by the flaw.',
    practical: 'Use directly as non-applicability evidence for audit exceptions.',
    icon: MinusCircle,
    tone: 'border-slate-500/30 bg-slate-500/10 text-text-secondary',
  },
  'Advisory Available': {
    oneLine: 'Official vendor bulletin or security note linked with guidance or workarounds.',
    practical: 'Review linked vendor advisory for exact remediation or configuration steps.',
    icon: ShieldCheck,
    tone: 'border-sky-400/30 bg-sky-500/10 text-status-sky-ink',
  },
}

const LEDGER_SORT_OPTIONS = [
  { value: 'release_date_desc', label: 'Newest Patch Date' },
  { value: 'cvss_desc', label: 'Highest CVSS' },
  { value: 'status_asc', label: 'Fix Status A–Z' },
  { value: 'vendor_asc', label: 'Vendor Name A–Z' },
  { value: 'cve_desc', label: 'Newest CVE ID' },
]

export function RemediationHub({
  onSelectCve,
  onExploreVendor,
  onExploreVendorCategory,
  onExploreAdvisoryType,
  onExploreStatus,
}: RemediationHubProps) {
  const [data, setData] = useState<RemediationOverviewResponse | null>(null)
  const [loading, setLoading] = useState(true)
  const [vendorCategory, setVendorCategory] = useState('')
  const [selectedVendor, setSelectedVendor] = useState('')
  const [advisoryType, setAdvisoryType] = useState('')
  const [fixState, setFixState] = useState('')
  const [backportOnly, setBackportOnly] = useState(false)
  const [hasReleaseDate, setHasReleaseDate] = useState(false)
  const [query, setQuery] = useState('')
  const [sort, setSort] = useState('release_date_desc')
  const [error, setError] = useState('')
  const reqSeqRef = useRef(0)

  const detectedCves = extractCveIds(query)

  const load = useCallback(async () => {
    const seq = ++reqSeqRef.current
    setLoading(true)
    setError('')
    try {
      const res = await api.getRemediationOverview({
        vendorCategory,
        vendor: selectedVendor,
        advisoryType,
        fixState,
        backportOnly,
        hasReleaseDate,
        q: query,
        sort,
        limit: 100,
      })
      if (seq !== reqSeqRef.current) return
      setData(res)
    } catch (err) {
      if (seq !== reqSeqRef.current) return
      setError(err instanceof Error ? err.message : 'Failed to load remediation hub data')
    } finally {
      if (seq === reqSeqRef.current) setLoading(false)
    }
  }, [vendorCategory, selectedVendor, advisoryType, fixState, backportOnly, hasReleaseDate, query, sort])

  useEffect(() => {
    const t = window.setTimeout(() => {
      load()
    }, 180)
    return () => window.clearTimeout(t)
  }, [load])

  const statusFilterOptions = [
    { value: '', label: 'All Statuses' },
    ...(data?.status_breakdown ?? []).map((s) => ({
      value: s.name,
      label: s.name,
      count: s.count,
    })),
  ]

  const resetLedgerFilters = () => {
    setVendorCategory('')
    setSelectedVendor('')
    setAdvisoryType('')
    setFixState('')
    setBackportOnly(false)
    setHasReleaseDate(false)
    setQuery('')
    setSort('release_date_desc')
  }

  return (
    <div className="space-y-5">
      {error && (
        <div
          role="alert"
          className="flex items-center justify-between gap-2 rounded-xl border border-rose-500/35 bg-rose-500/10 px-4 py-3 text-[13px] text-status-rose-ink"
        >
          <span>{error}</span>
          <button
            type="button"
            onClick={() => setError('')}
            aria-label="Dismiss remediation error"
            className="rounded p-1 hover:bg-rose-500/20 hover:text-text-primary"
          >
            <X aria-hidden="true" className="h-4 w-4" />
          </button>
        </div>
      )}

      {/* Auditor Summary Header & Key Metrics */}
      <section className="glass-card rounded-2xl p-6">
        <div className="mb-4 flex flex-wrap items-start justify-between gap-3">
          <div>
            <h2 className="font-display text-xl font-semibold text-text-primary">
              All-Vendor Remediation &amp; Auditor Evidence Hub
            </h2>
            <p className="mt-1 text-[13.5px] text-text-secondary">
              Complete cross-vendor vulnerability status, backported OS builds, hardware/firmware updates, and audit-ready remediation proof across {data ? data.vendor_count.toLocaleString() : 'all'} vendors.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {selectedVendor && (
              <button
                type="button"
                onClick={() => onExploreVendor(selectedVendor)}
                className="btn-glass inline-flex items-center gap-1.5 rounded-lg border-accent-solid/45 bg-accent-solid/12 px-3.5 py-1.5 text-[13px] font-medium text-accent-ink hover:bg-accent-solid/22"
              >
                Open {selectedVendor} CVEs in Feed <ArrowRight className="h-3.5 w-3.5" />
              </button>
            )}
            {vendorCategory && (
              <button
                type="button"
                onClick={() => onExploreVendorCategory(vendorCategory)}
                className="btn-glass inline-flex items-center gap-1.5 rounded-lg border-accent-solid/45 bg-accent-solid/12 px-3.5 py-1.5 text-[13px] font-medium text-accent-ink hover:bg-accent-solid/22"
              >
                Open {vendorCategory} Category in Feed <ArrowRight className="h-3.5 w-3.5" />
              </button>
            )}
            {fixState && (
              <button
                type="button"
                onClick={() => onExploreStatus(fixState)}
                className="btn-glass inline-flex items-center gap-1.5 rounded-lg border-status-emerald-ink/40 bg-status-lime-background px-3.5 py-1.5 text-[13px] font-medium text-status-emerald-ink hover:opacity-90"
              >
                Filter Feed by {fixState} <ArrowRight className="h-3.5 w-3.5" />
              </button>
            )}
          </div>
        </div>

        <div className="grid grid-cols-1 gap-3.5 sm:grid-cols-2 xl:grid-cols-4">
          <div className="glass-card-subtle rounded-xl p-4">
            <div className="flex items-center justify-between text-[13px] font-medium text-text-secondary">
              <span className="inline-flex items-center gap-1 font-medium">
                All-Vendor Coverage
                <InfoTip
                  label="All-Vendor Coverage"
                  text="All software, OS, hardware, BIOS, and firmware vendors present in the local CVE database — never limited to select vendors."
                />
              </span>
              <span className="mars-icon-box flex h-8 w-8 items-center justify-center">
                <Building2 className="h-3.5 w-3.5 text-accent-solid" />
              </span>
            </div>
            <div className="mt-2 font-mono text-2xl font-semibold text-text-primary tabular-nums">
              {data ? `${data.vendor_count.toLocaleString()} Vendors` : '—'}
            </div>
            <p className="mt-1 text-xs leading-snug text-text-secondary">
              {data
                ? `${data.total_remediation_cves.toLocaleString()} CVEs · ${data.total_advisory_records.toLocaleString()} status & advisory records`
                : 'Loading vendor records'}
            </p>
          </div>

          <div className="glass-card-subtle rounded-xl p-4">
            <div className="flex items-center justify-between text-[13px] font-medium text-text-secondary">
              <span className="inline-flex items-center gap-1 font-medium">
                Confirmed Vendor Patch Dates
                <InfoTip
                  label="Confirmed Patch Release Date"
                  text="Actual date a vendor released a fix or security errata — separated from CVE record text modification timestamps."
                />
              </span>
              <span className="flex h-8 w-8 items-center justify-center rounded-lg border border-emerald-400/25 bg-emerald-500/12">
                <CalendarCheck2 className="h-3.5 w-3.5 text-status-emerald-ink" />
              </span>
            </div>
            <div className="mt-2 font-mono text-2xl font-semibold text-status-emerald-ink tabular-nums">
              {data ? data.patched_with_date_cves.toLocaleString() : '—'}
            </div>
            <p className="mt-1 text-xs leading-snug text-text-secondary">
              Audit proof of when remediation shipped
            </p>
          </div>

          <div className="glass-card-subtle rounded-xl p-4">
            <div className="flex items-center justify-between text-[13px] font-medium text-text-secondary">
              <span className="inline-flex items-center gap-1 font-medium">
                Backported Security Fixes
                <InfoTip
                  label="Backported Fixes"
                  text="Fixes applied without bumping major software versions; verified via OS package release/build suffix."
                />
              </span>
              <span className="flex h-8 w-8 items-center justify-center rounded-lg border border-rose-400/25 bg-rose-500/12">
                <GitBranch className="h-3.5 w-3.5 text-status-rose-ink" />
              </span>
            </div>
            <div className="mt-2 font-mono text-2xl font-semibold text-status-rose-ink tabular-nums">
              {data ? data.backported_cves.toLocaleString() : '—'}
            </div>
            <p className="mt-1 text-xs leading-snug text-text-secondary">
              RPM EVR/NEVRA &amp; Linux distro build numbers
            </p>
          </div>

          <div className="glass-card-subtle rounded-xl p-4">
            <div className="flex items-center justify-between text-[13px] font-medium text-text-secondary">
              <span className="font-medium">No Advisory / Pending</span>
              <span className="flex h-8 w-8 items-center justify-center rounded-lg border border-border-button-default bg-background-tertiary-default">
                <Clock className="h-3.5 w-3.5 text-text-tertiary" />
              </span>
            </div>
            <div className="mt-2 font-mono text-2xl font-semibold text-text-primary tabular-nums">
              {data ? data.unpatched_cves.toLocaleString() : '—'}
            </div>
            <p className="mt-1 text-xs leading-snug text-text-secondary">
              CVEs awaiting vendor fix or classification
            </p>
          </div>
        </div>
      </section>

      {/* Granular Status Classification Matrix (1-line explanation + Actual Count + Practical Meaning) */}
      <section aria-label="Vendor status classifications" className="glass-card rounded-2xl p-6">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="font-display text-base font-semibold text-text-primary">
              Vendor Fix &amp; Applicability Status Classification
            </h3>
            <p className="text-[13px] text-text-secondary">
              Each status shows a 1-line meaning, exact CVE count, and practical audit guidance. Click any status to filter the evidence table.
            </p>
          </div>
          {fixState && (
            <button
              type="button"
              onClick={() => setFixState('')}
              className="btn-glass rounded-lg px-3 py-1 text-[13px]"
            >
              Show All Statuses
            </button>
          )}
        </div>
        <div className="grid grid-cols-1 gap-3.5 sm:grid-cols-2 xl:grid-cols-3">
          {(data?.status_breakdown ?? [])
            .filter((s) => STATUS_META[s.name] || s.count >= 1)
            .slice(0, 9)
            .map((s) => {
              const meta = STATUS_META[s.name] ?? {
                oneLine: `Vendor-classified remediation status: ${s.name}.`,
                practical: 'Review the linked vendor advisory note to justify handling.',
                icon: Clock,
                tone: 'border-border-button-default bg-background-tertiary-default text-text-secondary',
              }
              const Icon = meta.icon
              const active = fixState === s.name
              return (
                <button
                  key={s.name}
                  type="button"
                  onClick={() => setFixState(active ? '' : s.name)}
                  className={`flex flex-col justify-between rounded-xl border p-4 text-left transition-colors ${
                    active
                      ? 'border-accent-solid/60 bg-background-tertiary-default'
                      : 'border-border-button-default bg-background-secondary-default hover:border-border-button-hover hover:bg-background-tertiary-default'
                  }`}
                >
                  <div>
                    <div className="flex items-center justify-between gap-2">
                      <span className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 font-mono text-xs font-semibold ${meta.tone}`}>
                        <Icon aria-hidden="true" className="h-3 w-3 shrink-0" />
                        {s.name}
                      </span>
                      <span className="font-mono text-sm font-semibold text-text-primary tabular-nums">
                        {s.count.toLocaleString()} CVEs
                      </span>
                    </div>
                    <p className="mt-2.5 text-[13px] font-medium text-text-primary">{meta.oneLine}</p>
                  </div>
                  <p className="mt-2.5 border-t border-border-button-default/75 pt-2.5 text-xs leading-relaxed text-text-prose">
                    <span className="font-semibold text-text-primary">Audit meaning:</span> {meta.practical}
                  </p>
                </button>
              )
            })}
        </div>
      </section>

      {/* All-Vendor Dynamic Directory + Category Groups */}
      <section className="glass-card rounded-2xl p-6 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="font-display text-base font-semibold text-text-primary">
              All Vendors Directory &amp; Domain Breakdown
            </h3>
            <p className="text-[13px] text-text-secondary">
              All {data ? data.vendor_count.toLocaleString() : ''} vendors across OS, Firmware, BIOS, Hardware, Drivers, and Software — click any vendor to isolate its remediation records.
            </p>
          </div>
          {selectedVendor && (
            <button
              type="button"
              onClick={() => setSelectedVendor('')}
              className="rounded-lg border border-accent-solid/45 bg-accent-solid/14 px-3 py-1 text-[13px] text-accent-ink hover:bg-accent-solid/24"
            >
              Vendor: {selectedVendor} ×
            </button>
          )}
        </div>

        <div className="flex flex-wrap gap-1.5">
          {(data?.vendor_breakdown ?? []).slice(0, 32).map((v) => {
            const active = selectedVendor.toLowerCase() === v.name.toLowerCase()
            return (
              <button
                key={v.name}
                type="button"
                onClick={() => setSelectedVendor(active ? '' : v.name)}
                className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1 text-[13px] transition-colors ${
                  active
                    ? 'border-accent-solid/60 bg-accent-solid/16 text-text-primary'
                    : 'border-border-button-default bg-background-secondary-default text-text-secondary hover:border-border-button-hover hover:bg-background-tertiary-default hover:text-text-primary'
                }`}
              >
                <span className="text-left break-words">{v.name}</span>
                <span className="font-mono text-[11px] text-text-tertiary tabular-nums">{v.count.toLocaleString()}</span>
              </button>
            )
          })}
        </div>

        <div aria-label="Vendor remediation categories" className="grid grid-cols-1 gap-3.5 pt-2 md:grid-cols-2 xl:grid-cols-5">
          {(data?.categories ?? []).map((cat) => {
            const meta = CATEGORY_META[cat.category] ?? CATEGORY_META.Other
            const Icon = meta.icon
            const selected = vendorCategory === cat.category
            return (
              <div
                key={cat.category}
                className={`glass-card-subtle flex flex-col justify-between rounded-xl p-4 transition-colors ${
                  selected ? 'border-accent-solid/60 bg-background-tertiary-default' : 'hover:border-border-button-hover'
                }`}
              >
                <div>
                  <div className="flex items-start justify-between gap-2">
                    <span className={`inline-flex h-9 w-9 items-center justify-center rounded-lg border ${meta.accent}`}>
                      <Icon aria-hidden="true" className="h-4 w-4" />
                    </span>
                    <button
                      type="button"
                      onClick={() => {
                        setVendorCategory(selected ? '' : cat.category)
                        setAdvisoryType('')
                      }}
                      className={`rounded-lg border px-2.5 py-0.5 text-xs font-medium transition-colors ${
                        selected
                          ? 'border-accent-solid/55 bg-accent-solid/15 text-accent-ink'
                          : 'border-border-button-default bg-background-primary-default text-text-secondary hover:text-text-primary'
                      }`}
                    >
                      {selected ? 'Filtered' : 'Filter'}
                    </button>
                  </div>
                  <h4 className="mt-3 text-sm font-semibold text-text-primary">{meta.label}</h4>
                  <p className="mt-1 text-xs leading-snug text-text-prose">{meta.subtitle}</p>
                </div>

                <div className="mt-4 flex flex-1 flex-col justify-between gap-2.5 border-t border-border-button-default/75 pt-2.5">
                  {cat.advisory_types.length > 0 && (
                    <div className="flex flex-wrap content-start gap-1">
                      {cat.advisory_types.slice(0, 3).map((at) => (
                        <button
                          key={at.name}
                          type="button"
                          onClick={() => onExploreAdvisoryType(at.name)}
                          className="rounded-md border border-border-button-default bg-background-tertiary-default px-1.5 py-0.5 font-mono text-[11px] text-text-secondary hover:border-accent-solid/45 hover:text-accent-ink"
                        >
                          {at.name} ({at.count})
                        </button>
                      ))}
                    </div>
                  )}
                  <div className="mt-auto space-y-1.5 pt-1">
                    <div className="flex items-baseline justify-between font-mono text-[13px] tabular-nums">
                      <span className="text-text-secondary">Linked CVEs</span>
                      <span className="font-semibold text-text-primary">{cat.cve_count.toLocaleString()}</span>
                    </div>
                    <div className="flex items-baseline justify-between font-mono text-xs tabular-nums">
                      <span className="text-text-secondary">Records</span>
                      <span className="text-text-secondary">{cat.advisory_record_count.toLocaleString()}</span>
                    </div>
                  </div>
                </div>
              </div>
            )
          })}
        </div>
      </section>

      {/* Filterable & Sortable Evidence Ledger */}
      <section className="glass-card rounded-2xl p-6">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="font-display text-base font-semibold text-text-primary">
              Verifiable Remediation, Build &amp; Status Evidence Ledger
            </h3>
            <p className="text-[13px] text-text-secondary">
              Sort and inspect advisory IDs, RPM/DEB backport builds, firmware/BIOS versions, affected/unaffected streams, and verified patch release dates.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <InputBase
              size="small"
              aria-label="Search remediation ledger by vendor, CVE IDs, advisory ID, or build"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="CVE ID, vendor, RHSA, or build..."
              fieldClassName="w-64 sm:w-72 border border-border-button-default bg-background-secondary-default"
              className="text-body-2-regular text-text-primary"
              leadingAddon={<Search aria-hidden="true" className="ms-0.5 size-3.5 shrink-0 text-text-tertiary" />}
              trailingAddon={
                (detectedCves.length > 1 || query) ? (
                  <div className="flex shrink-0 items-center gap-1">
                    {detectedCves.length > 1 && (
                      <Chip variant="caption" color="cyan" className="rounded-full px-2 py-0.5 font-mono">
                        {detectedCves.length} CVEs
                      </Chip>
                    )}
                    {query && (
                      <button
                        type="button"
                        onClick={() => setQuery('')}
                        aria-label="Clear remediation search"
                        className="rounded p-0.5 text-text-secondary hover:bg-background-tertiary-default hover:text-text-primary"
                      >
                        <X aria-hidden="true" className="size-3.5" />
                      </button>
                    )}
                  </div>
                ) : undefined
              }
            />

            <GlassSelect
              value={fixState}
              options={statusFilterOptions}
              onChange={(v) => setFixState(v)}
              placeholder="All Statuses"
              ariaLabel="Filter ledger by fix status"
              menuClassName="min-w-[200px]"
            />

            <GlassSelect
              value={sort}
              options={LEDGER_SORT_OPTIONS}
              onChange={(v) => setSort(v)}
              prefix="Sort:"
              ariaLabel="Sort ledger records"
              menuClassName="min-w-[180px]"
            />

            <button
              type="button"
              aria-pressed={backportOnly}
              onClick={() => setBackportOnly((v) => !v)}
              className={`inline-flex h-8 items-center rounded-lg border px-3 text-[13px] font-medium transition-colors ${
                backportOnly
                  ? 'border-rose-500/45 bg-status-rose-background text-status-rose-ink'
                  : 'border-border-button-default bg-background-secondary-default text-text-secondary hover:border-border-button-hover hover:text-text-primary'
              }`}
            >
              Backports
            </button>

            <button
              type="button"
              aria-pressed={hasReleaseDate}
              onClick={() => setHasReleaseDate((v) => !v)}
              className={`inline-flex h-8 items-center rounded-lg border px-3 text-[13px] font-medium transition-colors ${
                hasReleaseDate
                  ? 'border-status-emerald-ink/40 bg-status-lime-background text-status-emerald-ink'
                  : 'border-border-button-default bg-background-secondary-default text-text-secondary hover:border-border-button-hover hover:text-text-primary'
              }`}
            >
              Patch Date
            </button>

            {(vendorCategory || selectedVendor || advisoryType || fixState || backportOnly || hasReleaseDate || query) && (
              <button
                type="button"
                onClick={resetLedgerFilters}
                className="inline-flex h-8 items-center rounded-lg border border-accent-solid/45 bg-accent-solid/12 px-3 text-[13px] font-medium text-accent-ink hover:bg-accent-solid/22 hover:text-text-primary"
              >
                Clear All Filters
              </button>
            )}
          </div>
        </div>

        <div className="glass-scroll overflow-x-auto rounded-xl border border-border-button-default bg-background-secondary-default">
          <table className="w-full text-left text-[13px]">
            <thead className="border-b border-border-button-default bg-background-secondary-default text-[11.5px] uppercase tracking-[0.05em] text-text-tertiary">
              <tr>
                <th className="px-3.5 py-2.5">CVE &amp; Severity</th>
                <th className="px-3.5 py-2.5">Vendor &amp; Type</th>
                <th className="px-3.5 py-2.5">Advisory / Reference</th>
                <th className="px-3.5 py-2.5">Patch Date</th>
                <th className="px-3.5 py-2.5">Product, Fixed Version / Build</th>
                <th className="px-3.5 py-2.5">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border-table/75">
              {loading && !data ? (
                <tr>
                  <td colSpan={6} className="px-4 py-10 text-center text-text-tertiary">
                    Loading all-vendor remediation records...
                  </td>
                </tr>
              ) : (data?.recent_remediations ?? []).length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-10 text-center text-text-tertiary">
                    No remediation records match the selected filters.
                  </td>
                </tr>
              ) : (
                (data?.recent_remediations ?? []).map((row, idx) => (
                  <tr
                    key={`${row.cve_id}-${row.advisory_id}-${row.fix_state}-${idx}`}
                    tabIndex={0}
                    onClick={() => onSelectCve(row.cve_id)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault()
                        onSelectCve(row.cve_id)
                      }
                    }}
                    className="cursor-pointer transition-colors hover:bg-background-tertiary-default"
                  >
                    <td className="px-3.5 py-3 align-top">
                      <div className="font-mono font-semibold text-accent-ink">{row.cve_id}</div>
                      <span
                        className={`mt-1 inline-block rounded-full border px-2 py-0.5 font-mono text-[11px] ${severityBadgeClass(
                          row.severity
                        )}`}
                      >
                        {row.cvss_score !== null ? row.cvss_score.toFixed(1) : '—'} · {row.severity}
                      </span>
                    </td>
                    <td className="px-3.5 py-3 align-top">
                      <div className="font-medium text-text-primary">{row.vendor_name || row.vendor_category}</div>
                      <span className="mt-1 inline-block rounded-full border border-border-button-default bg-background-tertiary-default px-2 py-0.5 font-mono text-[11px] text-text-secondary">
                        {row.advisory_type}
                      </span>
                    </td>
                    <td className="px-3.5 py-3 align-top font-mono">
                      {safeExternalUrl(row.advisory_url) ? (
                        <a
                          href={safeExternalUrl(row.advisory_url)!}
                          target="_blank"
                          rel="noreferrer"
                          onClick={(e) => e.stopPropagation()}
                          className="inline-flex items-center gap-1 text-accent-ink hover:text-accent-solid hover:underline"
                        >
                          {row.advisory_id || 'View Advisory'}
                          <ExternalLink className="h-3 w-3 shrink-0" />
                        </a>
                      ) : (
                        <span className="text-text-tertiary">{row.advisory_id || '—'}</span>
                      )}
                    </td>
                    <td className="whitespace-nowrap px-3.5 py-3 align-top font-mono text-status-emerald-ink">
                      {row.release_date ? formatShortDate(row.release_date) : <span className="text-text-tertiary">Not published</span>}
                    </td>
                    <td className="max-w-sm px-3.5 py-3 align-top">
                      {row.product_or_component && (
                        <div className="break-words leading-snug text-text-primary" title={row.product_or_component}>
                          {row.product_or_component}
                        </div>
                      )}
                      {row.fixed_version && (
                        <div className="mt-0.5 break-all font-mono text-xs text-status-amber-ink">
                          {row.fixed_version}
                        </div>
                      )}
                      {row.summary && (
                        <div className="mt-0.5 break-words text-[11px] leading-snug text-text-prose" title={row.summary}>
                          {summarizeCompleteSentences(row.summary, 115, 165)}
                        </div>
                      )}
                    </td>
                    <td className="whitespace-nowrap px-3.5 py-3 align-top">
                      <span
                        className={`inline-flex items-center gap-1 rounded-full px-2.5 py-0.5 font-mono text-[11px] ${
                          row.is_backport
                            ? 'bg-status-rose-background text-status-rose-ink'
                            : row.fix_state === 'Fixed'
                              ? 'bg-status-lime-background text-status-emerald-ink'
                              : row.fix_state === 'Fixed in a Different Release'
                                ? 'bg-status-orange-background text-status-amber-ink'
                                : row.fix_state === 'Not Affected'
                                  ? 'bg-background-tertiary-hover text-text-secondary'
                                  : row.fix_state === 'Affected'
                                    ? 'bg-status-orange-background text-status-amber-ink'
                                    : 'bg-background-tertiary-default text-text-secondary'
                        }`}
                      >
                        {row.is_backport && <GitBranch className="h-2.5 w-2.5 shrink-0" />}
                        {row.fix_state || 'Advisory'}
                      </span>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  )
}
